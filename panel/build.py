"""Build the fresh controller offline from reviewed sources, never from machine state."""
import argparse
import contextlib
import gzip
import hashlib
import tarfile
import io
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ADDON = ROOT / 'addons/loop-recovery'
QA = ('qa_vpn_probe.py', 'qa_lifecycle.py', 'qa_input_ready.py', 'qa_ui_reader.py',
      'qa_google_reset.py', 'script_runtime.py', 'shared_policy.py', 'script_host.py',
      'qa_device_profile.py', 'qa_profile_runtime.py', 'qa_ui_preferences.py',
      'qa_resource_runtime.py', 'qa_fresh6a.py', 'qa_host_memory.py', 'qa_control_routes.py',
      'identity_reservations.py', 'qa_graphics.py', 'default-bluejay-policy.json')
CONTROL = ('apk_uninstall.py', 'build_seed.py', 'device_enrollment.py', 'first_boot.py',
           'panel_device_create.py', 'upstream_input.py', 'upstream_regeneration.py', 'upstream_worker.py')
COMPANION = ('controller.py', 'debug_attempts.py', 'debug_host.py', 'debug_recovery.py',
             'host.py', 'orphan_app.py', 'play.py', 'sleep_token.py')
DEPLOY = ('fleet-control-launcher', 'xenoid-fleet-control.service', 'xenoid-fleet-panel.service',
          'xenoid-fleet-https.service', 'nginx.conf', 'install.sh', 'limits.conf',
          'xenoid-foxi-network.timer', 'xenoid-foxi-network.service')
UNITS = ('xenoid-qa-recovery.service', 'xenoid-qa-recovery.timer')


def sha(value):
    return hashlib.sha256(value).hexdigest()


def check(value, error):
    if not value:
        raise ValueError(error)


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def paths(directory, names):
    files = {}
    for name in names:
        path = directory / name
        check(not path.is_symlink() and path.resolve().is_relative_to(directory.resolve())
              and path.is_file(), 'Invalid build input ' + name)
        files[name] = path.read_bytes()
    return files


def host_archive(bridge):
    """Build the panel's native Android 15 payload independently of the CLI release."""
    alternate = ('prebuilt/xenoid-arm64.tar.xz', 'scripts/upstream-compatibility.py',
                 'patches/regeneration-compat.json', 'patches/regeneration-compat.patch')
    files = paths(ROOT, bridge['HOST'])
    old = sha(files[alternate[0]])
    files.update(paths(HERE / 'host', alternate))
    files['install.sh'] = files['install.sh'].replace(old.encode(), sha(files[alternate[0]]).encode())
    files['xenoid-fleet'] = files['xenoid-fleet'].replace(
        b'"v1.0.3" if installed_official', b'"v1.0.1" if installed_official')
    # Preserve the host archive's version marker and USTAR layout. The outer
    # controller release has a separate version and an independent manifest.
    target = io.BytesIO()
    with gzip.GzipFile(fileobj=target, mode='wb', mtime=0, compresslevel=9) as stream:
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            for name, raw in files.items():
                entry = bridge['_RegularEntry'](name)
                entry.mode = 0o755 if name.endswith(('.py', '.sh')) or name == 'xenoid-fleet' else 0o644
                entry.size = len(raw)
                archive.addfile(entry, io.BytesIO(raw))
    return target.getvalue()


def official_panel():
    # Keep the Android 15 host adapter, including its current memory and image
    # gates. Replace only the installer with the reviewed session-aware entry.
    source = (ROOT / 'control/upstream_panel.py').read_text()
    start = source.index('def install_apk(')
    end = source.index('def install(ssh, log):', start)
    action = '''def install_apk(ssh, device_id, identity, target, expected, inventory):
    """Use the native installer and verify matching recovery evidence."""
    from panel_apk_installer_c92e913f1cf7dfdcd66c8571e53a7046c65622fa83280c9e0247ab2223756e69 import install
    return install(ssh, device_id, identity, target, expected, inventory)


'''
    return (source[:start] + action + source[end:]).encode()


def native_profiles(files):
    """Compile both native variants without running a worker or contacting SSH."""
    profiles = []
    descriptor = runpy.run_path(str(ROOT / 'scripts/upstream-run.py'))['official_descriptor']
    with tempfile.TemporaryDirectory() as tmp:
        temp = Path(tmp)
        for name in ('fresh_worker.py', 'upstream_panel.py', 'upstream_input.py', 'upstream_worker.py',
                     'upstream_regeneration.py', 'worker_input.py', 'system_anr_close.py',
                     'system_contract.py', 'waiting_input.py'):
            (temp / name).write_bytes(files[name])
        with patch.dict(sys.modules, {'remote': SimpleNamespace(RemoteError=ValueError)}), \
                patch.object(sys, 'path', [str(temp), *sys.path]):
            for name in ('worker_input', 'upstream_input', 'upstream_panel', 'fresh_worker'):
                sys.modules.pop(name, None)
            import upstream_panel
            import fresh_worker
            for memory in (2048, 4096):
                marker = encoded(descriptor(memory_mb=memory))
                local = SimpleNamespace(root=lambda *a, **k: SimpleNamespace(code=0, stdout=marker))
                base = upstream_panel.automation_files(local, {k: files[k].decode() for k in QA})
                result = fresh_worker.compose(base)
                profiles.append({k: sha(v.encode()) for k, v in result.items()})
    return profiles


def render():
    bridge = runpy.run_path(str(ROOT / 'control/install_upstream_panel.py'))
    release = runpy.run_path(str(ADDON / 'build_upstream.py'))
    compat = release['compat']
    worker = release['sources']()
    app = paths(HERE / 'src', json.loads((HERE / 'source-files.json').read_text()))
    app.update(paths(ROOT / 'qa', QA))
    app.update(paths(ROOT / 'control', CONTROL))
    app['static/shared-app-script.py'] = (ROOT / 'qa/shared-app-script.py').read_bytes()
    app['assigned_loop.py'] = (ROOT / 'addons/assigned-vpn/assigned_vpn.py').read_bytes()
    app['vpn_health.py'] = (ROOT / 'addons/foxi-network/health/vpn_health.py').read_bytes()
    app['official-host.tar.gz'] = host_archive(bridge)
    app['official_start_readiness.py'] = bridge['official_readiness']()
    app['upstream_panel.py'] = official_panel()
    app['worker_input.py'] = worker['failed_round_worker_input.py']
    app['system_anr_close.py'] = worker['failed_round_system_anr_close.py']
    for name in ('waiting_input.py', 'system_contract.py'):
        app[name] = worker[name]
    prebuilt = (ROOT / 'addons/prebuilt/panel.py').read_bytes()
    app['panel_prebuilt_' + sha(prebuilt) + '.py'] = prebuilt
    with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
        target = Path(tmp) / 'capacity'
        runpy.run_path(str(ROOT / 'addons/proxy-capacity/build.py'))['build'](target)
        # Reproduce the older controller's capacity transition from the
        # reviewed builder. It requires the legacy reader directory.
        payload = runpy.run_path(str(ROOT / 'addons/proxy-capacity/build.py'))['payload']
        transition = (target / 'engine_update.py').read_bytes()
        start = transition.index(b'        # A v4 source commit')
        end = transition.index(b'        update.directory(folder)', start)
        legacy = transition[:start] + transition[end:]
        capacity = (target / 'panel.py').read_bytes().replace(
            repr(payload(transition)).encode(), repr(payload(legacy)).encode())
    check(sha(capacity) == 'a3d40063a0e6dd5122e1c60ef458ed9e68587e5d38e4c248dd904ae7d35d216d',
          'Capacity adapter mismatch')
    app['panel_capacity_' + sha(capacity) + '.py'] = capacity
    for name, pin in compat.ASSIGNED_BRIDGE_DEPENDENCIES.items():
        check(sha(app[name]) == pin, 'Incompatible controller dependency ' + name)
    profiles = native_profiles(app)
    for profile in profiles:
        check(release['NATIVE'].items() <= profile.items(), 'Recovery bundle mismatch')
    app['native-pins.json'] = encoded(profiles)
    # Bind this installation to one whole controller profile. Existing
    # deployments retain their prior admission maps and registries.
    api = sha(app['device_scripts.py'])
    deps = {k: sha(v) for k, v in sorted(app.items()) if k not in ('device_scripts.py', 'qa_ui_reader.py')}
    source = (ADDON / 'compatibility.py').read_text()
    marker = '\ndef need(condition, reason):'
    check(source.count(marker) == 1 and api not in compat.TRUSTED_PANEL_APIS, 'Controller profile collision')
    profile = '\nTRUSTED_PANEL_APIS[' + repr(api) + '] = ' + json.dumps(deps, indent=4) + '\n'
    recovery = paths(ADDON, COMPANION)
    recovery['compatibility.py'] = source.replace(marker, profile + marker).encode()
    result = {'current/' + k: v for k, v in app.items()}
    result.update({'loop-recovery/' + k: v for k, v in recovery.items()})
    result.update(paths(HERE / 'deploy', DEPLOY))
    result.update(paths(ADDON, UNITS))
    health = ROOT / 'addons/foxi-network/health'
    readers = paths(HERE / 'network', ('inventory.py', 'host.py', 'sync.py'))
    readers.update(paths(ROOT / 'control', ('network_slots.py',)))
    result.update({'network/' + k: v for k, v in readers.items()})
    hooks = paths(health, ('collect.py', 'vpn_health.py', 'routes.py', 'observe.py'))
    result.update({'network/health/' + k: v for k, v in hooks.items()})
    result.update(paths(health, ('xenoid-vpn-health.service', 'xenoid-vpn-health.timer', 'xenoid-vpn-health.conf')))
    legacy = paths(HERE / 'legacy', ('deadline.py', 'deadline_host.py', 'install-deadline.sh',
                                    'xenoid-qa-deadline.service', 'xenoid-qa-deadline.timer'))
    result.update({'loop-recovery/' + k: v for k, v in legacy.items()})
    scoped = sorted((*legacy, 'host.py', 'controller.py'))
    result['loop-recovery/SHA256SUMS.deadline'] = ''.join(
        sha(result['loop-recovery/' + k]) + '  ' + k + '\n' for k in scoped).encode()
    result['requirements.txt'] = (HERE / 'requirements.txt').read_bytes()
    for name, raw in result.items():
        if name.endswith('.py') or name == 'current/fleet-control':
            compile(raw, name, 'exec')
    return result


def build():
    files = render()
    expected = json.loads((HERE / 'release.json').read_text())
    actual = {k: sha(raw) for k, raw in files.items()}
    check(actual == expected, 'Unexpected release contents: ' + ', '.join(
        name for name in sorted(actual.keys() | expected.keys()) if actual.get(name) != expected.get(name)))
    files['SHA256SUMS'] = ''.join(f'{pin}  {name}\n' for name, pin in sorted(actual.items())).encode()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Create a new installation directory')
    args = parser.parse_args()
    files = build()
    if args.output:
        args.output.mkdir(mode=0o755)
        for name, raw in files.items():
            dest = args.output / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            with dest.open('xb') as stream:
                stream.write(raw)
            dest.chmod(0o755 if name in ('install.sh', 'current/fleet-control', 'fleet-control-launcher') else 0o644)
    print('Verified fresh panel, assigned script and both Pixel 6 Pro A15 worker profiles.')


if __name__ == '__main__':
    main()
