"""Install exactly the controller handoff method and its ordinary identity payload.

Run check/apply/rollback using the controller Python -IB after verifying the
package SHA256SUMS. Existing Android workers, APKs and loop sources are untouched.
"""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess

HERE = Path(__file__).resolve().parent
CURRENT = Path('/opt/xenoid-fleet-panel/current')
PRIMITIVES = HERE.parent / 'apk-native-recovery/deploy.py'
PRIMITIVES_SHA = 'c26d8088f2fff63db564716e9c1b646f4f6e91fa940f0daeab9d67168f4c1b4f'
IDENTITY = HERE.parents[1] / 'qa/identity_reservations.py'
BEFORE = {'device_scripts.py': '93546bba1c6eb513d543de0955f25640a27560df3937343b1417988990c9cac1',
          'identity_reservations.py': '23df019e4699d8687401858bf38f4629794637bcc84fb46697f1f6c8d71e7bf3'}
AFTER = {'device_scripts.py': '3ed606deb9ba95f01a1d3f470c21715fa5acafa2d61dbb322545bce010da111a',
         'identity_reservations.py': 'dbb5349342a3a886bfe4528c565f1f210195815961f13b2d1a301bd8a95d3f8e'}
START = 'panel_start_readiness_a5feb661b794d0610b1d9b38730e71e22f1a1cccea621ab1a7fed773ec2a516e.py'
PROTECTED = {'script_host.py': 'e6e3980c8d91179b0c10fcb3caf6f9629d531e1d7100b81c7eced5f6b7ddad6f',
             'qa_ui_reader.py': 'e88c59ad3555aaadb28c061e2eb8d486c3ba3a4d5a108a3a4842eb5dba07354e',
             START: 'a5feb661b794d0610b1d9b38730e71e22f1a1cccea621ab1a7fed773ec2a516e'}
RESOURCE = 'device_profile_transport.py'
SERVICE = 'xenoid-fleet-control.service'
RECOVERY = Path('/opt/xenoid-fleet-panel/loop-recovery')
RECOVERY_PINS = {
    'compatibility.py': '6973588bc53181300a499ea1c8fc14024e68c7597f21fa38f088c8da8c08843b',
    'host.py': '05896aa0a3f431f4599e2df52a6d77c79c7dec85c29b537301d020593bdf48ff',
}
SCHEMA = 'dev.xenoid.controller-pre-owner-handoff-deployment/v1'


def need(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def module(path, expected=None):
    path = Path(path)
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
         and info.st_uid == os.geteuid() and info.st_nlink == 1
         and not info.st_mode & 0o022, 'untrusted_dependency')
    raw = path.read_bytes()
    need(expected is None or sha(raw) == expected, 'dependency_changed')
    scope = {'__name__': '_native_handoff_' + path.stem, '__file__': str(path)}
    exec(compile(raw, str(path), 'exec'), scope)
    return scope


def primitives():
    return module(PRIMITIVES, PRIMITIVES_SHA)


def payloads(base):
    patched = module(HERE / 'patch.py')['render'](base['device_scripts.py'])
    identity = IDENTITY.read_bytes()
    result = {'device_scripts.py': patched, 'identity_reservations.py': identity}
    need({name: sha(raw) for name, raw in result.items()} == AFTER, 'candidate_changed')
    for name, raw in result.items():
        compile(raw, name, 'exec')
    return result


def service_state():
    result = subprocess.run(['/usr/bin/systemctl', 'show', SERVICE,
        '--property=ActiveState,SubState,MainPID,ControlPID,Job'],
        capture_output=True, timeout=15, check=True, text=True)
    return dict(line.split('=', 1) for line in result.stdout.splitlines())


def quiet():
    state = service_state()
    need(state.get('ActiveState') in ('inactive', 'failed')
         and state.get('MainPID') == state.get('ControlPID') == '0'
         and state.get('Job', '') == '', 'controller_not_quiet')


def recovery_ready(layer, panel, paused=False):
    for name, pin in RECOVERY_PINS.items():
        layer['read'](RECOVERY / name, pin, 0o644)
    module(RECOVERY / 'compatibility.py', RECOVERY_PINS['compatibility.py'])['validate_panel'](panel)
    if paused:
        result = subprocess.run(['/usr/bin/systemctl', 'show', 'xenoid-qa-recovery.timer',
            'xenoid-qa-recovery.service', '--property=Id,ActiveState,MainPID,ControlPID,Job'],
            capture_output=True, timeout=15, check=True, text=True)
        states = {}
        for section in result.stdout.strip().split('\n\n'):
            values = dict(line.split('=', 1) for line in section.splitlines())
            states[values.pop('Id')] = values
        timer = states.get('xenoid-qa-recovery.timer', {})
        service = states.get('xenoid-qa-recovery.service', {})
        need(timer.get('ActiveState') == 'inactive' and timer.get('Job', '') == ''
             and service.get('ActiveState') in ('inactive', 'failed')
             and service.get('MainPID') == service.get('ControlPID') == '0'
             and service.get('Job', '') == '', 'recovery_not_quiet')
    return True


def deploy(action):
    need(action in ('check', 'apply', 'rollback'), 'bad_action')
    layer = primitives()
    read, trusted, publish = (layer[k] for k in ('read', 'trusted', 'publish'))
    panel = CURRENT.resolve(strict=True)
    before_dir = trusted(panel, directory=True)
    fd = os.open(panel, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        need(os.path.samestat(before_dir, os.fstat(fd)), 'release_changed')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        history = panel / '.native-owner-handoff-history'
        has_history = os.path.lexists(history)
        if has_history:
            trusted(history, directory=True, mode=0o700)
        original = {name: read(panel / name) for name in BEFORE}
        modes = {name: stat.S_IMODE(trusted(panel / name).st_mode) for name in BEFORE}
        need(all(mode in (0o644, 0o755) for mode in modes.values()), 'source_mode_changed')
        base = {name: read(history / (name + '.before'), pin, 0o600) if has_history
                else original[name] for name, pin in BEFORE.items()}
        need({name: sha(raw) for name, raw in base.items()} == BEFORE, 'unsupported_baseline')
        target = payloads(base)
        protected = {name: read(panel / name, pin) for name, pin in PROTECTED.items()}
        protected[RESOURCE] = read(panel / RESOURCE)
        manifest = {'schema': SCHEMA, 'baseline': BEFORE, 'target': AFTER,
                    'modes': modes, 'protected': {name: sha(raw) for name, raw in protected.items()},
                    'primitives_sha256': PRIMITIVES_SHA}
        encoded = (json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n').encode()
        state = None
        if has_history:
            need(read(history / 'manifest.json', mode=0o600) == encoded, 'deployment_history_changed')
            state = json.loads(read(history / 'state.json', mode=0o600))
            need(state in ({'phase': 'applied'}, {'phase': 'rolled-back'}), 'partial_deployment_requires_review')
        need(original in (base, target), 'mixed_or_unknown_sources')
        if original == target:
            need(has_history and state == {'phase': 'applied'}, 'missing_applied_history')
        elif has_history:
            need(state == {'phase': 'rolled-back'}, 'deployment_state_changed')
        layer['check_cache'](panel, list(BEFORE))
        occupied = layer['busy']()
        layer['health'](panel)
        desired = base if action == 'rollback' else target
        if action == 'check' or original == desired:
            try:
                compatible = recovery_ready(layer, panel)
            except (OSError, RuntimeError):
                compatible = False
            if action == 'apply':
                need(compatible, 'recovery_incompatible')
            return {'ok': True, 'changed': False, 'current': original == target,
                    'busy': occupied, 'recovery_compatible': compatible,
                    'target': AFTER, 'files': {n: sha(v) for n, v in original.items()}}
        need(not occupied, 'controller_busy')
        need(service_state().get('ActiveState') == 'active', 'controller_not_active')
        recovery_ready(layer, panel, paused=True)
        if not has_history:
            history.mkdir(mode=0o700)
            trusted(history, directory=True, mode=0o700)
            os.fsync(fd)
            for name in BEFORE:
                publish(history / (name + '.before'), base[name], mode=0o600)
            publish(history / 'manifest.json', encoded, mode=0o600)
        publish(history / 'state.json', b'{"phase":"prepared"}\n',
                expected=read(history / 'state.json', mode=0o600) if has_history else None, mode=0o600)

        def verify(found):
            need(CURRENT.resolve(strict=True) == panel and
                 {name: read(panel / name) for name in BEFORE} == found, 'release_or_sources_changed')
            need(all(stat.S_IMODE(trusted(panel / name).st_mode) == modes[name] for name in BEFORE),
                 'source_metadata_changed')
            need(all(read(panel / name) == raw for name, raw in protected.items()), 'protected_source_changed')
            layer['check_cache'](panel, list(BEFORE))

        starting = False
        try:
            layer['control']('stop')
            quiet()
            need(not layer['busy'](), 'controller_busy')
            verify(original)
            recovery_ready(layer, panel, paused=True)
            # The service remains down across both publications. Each is an
            # exact-preimage atomic rename; no worker/source files are updated.
            for name in ('identity_reservations.py', 'device_scripts.py'):
                publish(panel / name, desired[name], expected=original[name], mode=modes[name])
            verify(desired)
            recovery_ready(layer, panel, paused=True)
            starting = True
            layer['control']('start')
            layer['health'](panel)
            verify(desired)
            complete = {'phase': 'applied' if desired == target else 'rolled-back'}
            publish(history / 'state.json', (json.dumps(complete) + '\n').encode(),
                    expected=read(history / 'state.json', mode=0o600), mode=0o600)
        except BaseException:
            if starting:
                need(not layer['busy'](), 'rollback_busy')
                layer['control']('stop')
            quiet()
            found = {name: read(panel / name) for name in BEFORE}
            need(all(found[name] in (original[name], desired[name]) for name in BEFORE), 'rollback_source_changed')
            for name in reversed(('identity_reservations.py', 'device_scripts.py')):
                if found[name] != original[name]:
                    publish(panel / name, original[name], expected=found[name], mode=modes[name])
            verify(original)
            layer['control']('start')
            layer['health'](panel)
            restored = {'phase': 'applied' if original == target else 'rolled-back'}
            publish(history / 'state.json', (json.dumps(restored) + '\n').encode(),
                    expected=read(history / 'state.json', mode=0o600), mode=0o600)
            raise
        return {'ok': True, 'changed': True, 'current': desired == target, 'busy': False,
                'files': {name: sha(raw) for name, raw in desired.items()}}
    finally:
        os.close(fd)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('action', choices=['check', 'apply', 'rollback'])
    need(os.geteuid() == 0, 'root_required')
    print(json.dumps(deploy(parser.parse_args().action), sort_keys=True))
