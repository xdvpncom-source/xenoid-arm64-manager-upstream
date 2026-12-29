"""Install the official host bridge on an existing Fleet controller, offline."""
import argparse
import ast
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BOOT = ('deploy/xenoid-qa-zram', 'deploy/xenoid-qa-zram.default', 'deploy/xenoid-qa-zram.service')
BASE_HELPERS = ('first_boot.py', 'device_enrollment.py', 'build_seed.py')
CONTROLLER_HELPERS = ('upstream_input.py', 'apk_uninstall.py')
HELPERS = BASE_HELPERS + CONTROLLER_HELPERS
HOST = BOOT + ('control/build_seed.py', 'install.sh', 'install-toolchain.sh', 'prebuilt/xenoid-arm64.tar.xz',
        'scripts/repair-merged-lib64.py',
        'scripts/upstream-run.py', 'scripts/package-upstream-build.py',
        'scripts/upstream-compatibility.py', 'patches/regeneration-compat.json',
        'patches/regeneration-compat.patch',
        'control/android_tun.py', 'control/android_webview.py', 'control/upstream_lifecycle.py', 'xenoid-fleet')
# The optional recovery companion is controller-only. Keep the payload explicit
# so local files in the add-on directory can never enter a public release.
RECOVERY = tuple('addons/loop-recovery/' + name for name in (
    'README.md', 'SHA256SUMS', 'install.sh', 'controller.py', 'compatibility.py',
    'host.py', 'orphan_app.py', 'play.py', 'sleep_token.py',
    'debug_attempts.py', 'debug_host.py', 'debug_recovery.py',
    'build_upstream.py', 'worker_controller_patch.py', 'worker_input.py', 'waiting_input.py',
    'system-anr-close/controller_patch.py', 'system-anr-close/install_branch.py.txt',
    'system-anr-close/system_contract.py', 'system-anr-close/system_worker_input.py',
    'system-anr-close/system_anr_close.py',
    'orphan-permission-task/controller_patch.py', 'orphan-permission-task/predecessor.py.txt',
    'orphan-permission-task/distribution.py', 'orphan-permission-task/orphan_worker_input.py',
    'orphan-permission-task/system_anr_close.py',
    'failed-round-close/build_package.py', 'failed-round-close/release.json',
    'failed-round-close/command.py', 'failed-round-close/stage.py.txt',
    'failed-round-close/interim_stage.py.txt', 'failed-round-close/interim_install.py.txt',
    'failed-round-close/native_install.py.txt',
    'xenoid-qa-recovery.service', 'xenoid-qa-recovery.timer'))
# Reviewed sources only. Packaging never saves a script or selects a host.
ASSIGNED = tuple('addons/assigned-vpn/' + name for name in (
    'README.md', 'SHA256SUMS', 'assigned_vpn.py', 'stuck_cleanup.py'))
RELEASE = HOST + tuple('control/' + x for x in HELPERS if x != 'build_seed.py') + ('install-controller.sh', 'control/install_upstream_panel.py',
                  'control/upstream_panel.py', 'control/upstream_worker.py',
                  'control/apk_upload_progress.py', 'control/apk_progress/upload.js',
                  'control/apk_progress/upload.css',
                  'control/official_start.py', 'addons/start-readiness/controller.py',
                  'addons/start-readiness/device.py',
                  'control/upstream_regeneration.py', 'README.md', 'LICENSE') + RECOVERY + ASSIGNED
ORIGINAL = ('jobs.py', 'preview_remote.py', 'device_scripts.py')
ADDED = ('upstream_panel.py', 'official-host.tar.gz', 'upstream_worker.py', 'upstream_regeneration.py')
PREVIOUS_ADDED = ('upstream_panel.py', 'official-host.tar.gz', 'upstream_worker.py')
BRIDGE_ADDED = ADDED
ADDED += HELPERS
READINESS_SHA256 = 'a5feb661b794d0610b1d9b38730e71e22f1a1cccea621ab1a7fed773ec2a516e'
READINESS_IMPORT = f'import panel_start_readiness_{READINESS_SHA256} as readiness'
READINESS_FILE = 'official_start_readiness.py'
PREPARE = '        result = ssh.root(["python3", "-c", INSTALL], stdin=json.dumps(files).encode(), timeout=35, capture=4096)'
BACKUP = '.xenoid-upstream-v1'
GRAPHICS_SHA256 = "311aef17df2d13d20d8a1edb5155b3f1caa6565d7206e6fb0c288cf56d8eaefb"
OPERATE = '    def _operate(self, host, ssh, action, ids, parameters, log):\n'
ROUTE = '''        if action == "apk_uninstall":
            from apk_uninstall import uninstall
            return uninstall(self.storage, host, ssh, ids, parameters, log)
        import upstream_panel
        if upstream_panel.dispatch(self, host, ssh, action, ids, parameters, log):
            return
'''
APKMETHOD = '    def _install_apk(self, host, ssh, ids, parameters, log):\n'
TRANSFER = '    def _transfer_apk(self, ssh, host_id, devices, parameters, log):\n'
OLD = '''                    proof, verified = install_apk_with_readback(
                        self, ssh, host_id, device_id, identity, previous, old_apk,
                        new_apk, parameters, target, log)
'''
BINDING = '                    previous = self.storage.installed_apk_binding(host_id, device_id)\n'
ENROLLMENT = '''                    if parameters.get("enrollment_only"):
                        expected = parameters["identities"][host_id][device_id]
                        prior = parameters.get("retired_bindings", {}).get(device_id)
                        if (not official_runtime or previous != prior or not expected.get("container_id")
                                or expected["container_id"] != identity.get("container_id")):
                            raise RemoteError("Android runtime or APK binding changed before enrollment")
'''
NEW = '''                    import upstream_panel
                    if upstream_panel.official(ssh) != official_runtime:
                        raise RemoteError("Host runtime changed during APK deployment")
                    if official_runtime:
                        def live_devices():
                            rows = native_registry(ssh)
                            containers = owned_containers(ssh)
                            return [basic_device(row, containers, None) for row in rows
                                    if DEVICE_NAME.fullmatch(row["instanceName"])]
                        proof, verified = upstream_panel.install_apk(
                            ssh, device_id, identity, target, new_apk, live_devices)
                    else:
''' + ''.join('    ' + line for line in OLD.splitlines(keepends=True))
WORKERS = '    with ThreadPoolExecutor(max_workers=3) as executor:'
EDGE = 'def thumbnail(raw, max_edge=480):'
BOUNDS = 'if not (1 <= width <= 480 and 1 <= height <= 480):'
ECO = '''    from pathlib import Path
    eco = Path("/opt/xenoid-fleet/official-upstream.json").is_file()
    if eco:
        converter = converter.replace("def thumbnail(raw, max_edge=480):", "def thumbnail(raw, max_edge=640):")
    with ThreadPoolExecutor(max_workers=1 if eco else 3) as executor:'''


def need(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    need(path.is_file() and not path.is_symlink(), f'Expected a regular file at {path}')
    return path.read_bytes()


class _RegularEntry(tarfile.TarInfo):
    """Use the same regular-file USTAR header on Python 3.8 and newer."""

    def tobuf(self, *args, **kwargs):
        block = super().tobuf(*args, **kwargs)
        # Python 3.8 writes octal zeroes in both unused device fields.
        # Newer Python leaves those 16 bytes empty. Match the latter layout.
        if self.isreg() and block[329:345] == b'0000000\0' * 2:
            block = block[:148] + b' ' * 8 + block[156:329] + bytes(16) + block[345:]
            block = block[:148] + b'%06o\0 ' % sum(block[:512]) + block[156:]
        return block


def archive(files=HOST):
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode='wb', mtime=0, compresslevel=9) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.USTAR_FORMAT) as package:
            for name in files:
                data = read(ROOT/name)
                info = _RegularEntry(name)
                info.size = len(data)
                info.mode = 0o755 if name.endswith(('.sh', '.py')) or name == 'xenoid-fleet' else 0o644
                package.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def once(source, before, after):
    need(source.count(before) == 1, 'Controller revision mismatch at ' + before.strip()[:55])
    return source.replace(before, after)


def official_readiness() -> bytes:
    """Inject boot readiness and the owned restart on the explicit reboot branch."""
    addon = ROOT/'addons/start-readiness'
    controller = read(addon/'controller.py').decode()
    device = read(addon/'device.py').decode()

    def render(controller, device):
        return (controller + '\nDEVICE_SOURCE = ' + repr(device) + '\n').encode()

    need(hashlib.sha256(render(controller, device)).hexdigest() == READINESS_SHA256,
         'Unexpected manual Start readiness sources')
    start = device.index('    def reboot(self):')
    end = device.index('    def open_app(self):', start)
    device = device[:start] + '    def reboot(self):\n        reboot_owned(self)\n\n' + device[end:]
    device = once(device, '        if guest.protected():\n            return "protected_before"',
                  '        if _start_foreground(guest):\n            return "protected_before"')
    adapter = read(ROOT/'control/official_start.py').decode()
    device = once(device, 'class Android:', adapter.rstrip() + '\n\n\nclass Android:')
    compile(device, 'official_start_device.py', 'exec')
    # Allow a slow boot plus bounded recovery on the same guest. Leave room
    # within the controller's 30-minute admission window for final checks.
    controller = once(controller, 'timeout=360,', 'timeout=1440 if request["action"] == "reboot" else 360,')
    return render(controller, device)


def has_manual_start(scripts):
    prefix = 'panel_start_readiness_'
    if prefix not in scripts:
        return False
    imports = [node for node in ast.walk(ast.parse(scripts, 'device_scripts.py'))
               if (isinstance(node, ast.Import) and any(alias.name.startswith(prefix) for alias in node.names))
               or (isinstance(node, ast.ImportFrom) and (node.module or '').startswith(prefix))]
    if not imports:
        return False
    need(len(imports) == 1 and scripts.splitlines()[imports[0].lineno - 1] == READINESS_IMPORT,
         'Unsupported manual Start readiness import')
    return True


def persist_stop_intent(scripts):
    """Keep operator Stop visible between a terminal result and a recovery pass."""
    # Internal replacement requests must not suppress a new manual Start.
    terminal = ("UPDATE device_script_runs SET desired='stop' WHERE is_current=1 "
                "AND shared_app=1 AND version=87 AND desired='run' AND phase='done' "
                "AND state IN ('failed','completed')")
    disable = '            db.execute("UPDATE device_script_shared SET enabled=0 WHERE id=1")'
    scripts = once(scripts, disable, disable + '\n            db.execute("' + terminal + '")')
    start = scripts.index('    def stop(self, data):')
    end = scripts.index('\n    def ', start + 5)
    stop = scripts[start:end]
    stop = once(stop, '            if fleet_wide:\n',
                '            if fleet_wide:\n                db.execute("' + terminal + '")\n')
    point = '                self._request_stop(db, row)'
    stop = once(stop, point, '                db.execute("' + terminal +
                ' AND run_id=?", (row["run_id"],))\n' + point)
    return scripts[:start] + stop + scripts[end:]


def build(originals, converter):
    need(converter.count(EDGE.encode()) == 1, 'Unexpected thumbnail converter')
    jobs = once(originals['jobs.py'].decode(), OPERATE, OPERATE + ROUTE)
    if 'def _execute_host(' in jobs:
        jobs = once(jobs, '        if task.action == "apk_install":\n            if error is not None:',
                    '        if task.action in {"apk_install", "apk_uninstall"}:\n            if error is not None:')
    jobs = once(jobs, APKMETHOD, APKMETHOD.replace('log):', 'log, *, official_runtime=False):'))
    call = 'self._transfer_apk(ssh, host["id"], {device_id: current[device_id] for device_id in eligible}, parameters, log)'
    after_install = """
        if official_runtime and parameters.get("enrollment_only"):
            from device_enrollment import warm_network
            warm_network(self, host["id"], ssh, parameters, log)"""
    jobs = once(jobs, call, call[:-1] + ', official_runtime=official_runtime)' + after_install)
    jobs = once(jobs, TRANSFER, TRANSFER.replace('log):', 'log, *, official_runtime=False):'))
    # Validate enrollment against the original binding before deriving the superseded APK.
    jobs = once(jobs, BINDING, BINDING + ENROLLMENT)
    jobs = once(jobs, OLD, NEW)
    preview = once(originals['preview_remote.py'].decode(), WORKERS, ECO)
    preview = once(preview, BOUNDS, BOUNDS.replace('480', '640'))
    scripts = once(originals['device_scripts.py'].decode(), PREPARE,
                   '        import upstream_panel\n        files = upstream_panel.automation_files(ssh, files)\n' + PREPARE)
    has_readiness = has_manual_start(scripts)
    if has_readiness:
        scripts = once(scripts, READINESS_IMPORT, 'import official_start_readiness as readiness')
        if '    def stop(self, data):' in scripts:
            scripts = persist_stop_intent(scripts)
    files = {'jobs.py': jobs.encode(), 'preview_remote.py': preview.encode(), 'device_scripts.py': scripts.encode(),
             'upstream_worker.py': read(ROOT/'control/upstream_worker.py'),
             'upstream_regeneration.py': read(ROOT/'control/upstream_regeneration.py'),
             'upstream_panel.py': read(ROOT/'control/upstream_panel.py'),
             'official-host.tar.gz': archive()}
    files.update({name: read(ROOT/'control'/name) for name in HELPERS})
    if has_readiness:
        files[READINESS_FILE] = official_readiness()
    for name in files:
        if name.endswith('.py'):
            compile(files[name], name, 'exec')
    return files


def digests(files):
    return {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}


def replace(path, data, reference):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            if os.geteuid() == 0:
                os.fchown(fd, reference.st_uid, reference.st_gid)
            os.fchmod(fd, stat.S_IMODE(reference.st_mode) & 0o777)
            os.fsync(fd)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def copy_state(source, target):
    result = shutil.copy2(source, target, follow_symlinks=False)
    if os.geteuid() == 0:
        info = Path(source).lstat()
        os.chown(result, info.st_uid, info.st_gid, follow_symlinks=False)
    return result


def publish(root, files, previous, preserved=()):
    # Publish dependencies before the controller files that import them.
    added = ADDED + ((READINESS_FILE,) if READINESS_FILE in files else ())
    for key in (*added, 'preview_remote.py', 'device_scripts.py', 'jobs.py'):
        if key in preserved:
            need(read(root/key) == files[key], 'Existing helper changed during publication')
            continue
        reference = root/(key if key in previous else 'jobs.py')
        replace(root/key, files[key], reference.stat())


def upgrade(root, backup, manifest, files, preserved):
    """Keep the verified installed revision recoverable until publication."""
    previous = manifest['after']
    with tempfile.TemporaryDirectory(prefix='.controller-upgrade-', dir=root) as temporary:
        stage = Path(temporary)
        installed = stage/'installed'
        installed.mkdir()
        for key in previous:
            copy_state(root/key, installed/key)
        saved_backup = stage/'backup'
        shutil.copytree(backup, saved_backup, symlinks=True, copy_function=copy_state)
        need(digests({key: read(installed/key) for key in previous}) == previous,
             'Controller changed during upgrade preparation')
        need(all(read(root/key) == read(installed/key) for key in previous)
             and all(read(backup/key) == read(saved_backup/key) for key in (*ORIGINAL, 'manifest.json')),
             'Controller changed during upgrade preparation')
        try:
            publish(root, files, previous, preserved)
            updated = {**manifest, 'after': digests(files), 'preserved': sorted(preserved)}
            replace(backup/'manifest.json', json.dumps(updated).encode(), (backup/'manifest.json').stat())
        except BaseException:
            # Rename already-staged bytes rather than allocating another copy
            # while recovering from a failed replacement or exhausted storage.
            for key in previous:
                if key not in preserved:
                    os.replace(installed/key, root/key)
            for key in set(files) - set(previous) - preserved:
                (root/key).unlink(missing_ok=True)
            os.replace(saved_backup/'manifest.json', backup/'manifest.json')
            raise


def apply(root, *, check=False, rollback=False):
    root = root.resolve(strict=True)
    backup = root/BACKUP
    need(not backup.is_symlink(), 'Refusing a linked backup')
    installed = backup.exists()
    converter = read(root/'preview_capture.py')
    old = {key: read((backup if installed else root)/key) for key in ORIGINAL}
    managed_added = set()
    preserved = set()
    if installed:
        manifest = json.loads(read(backup/'manifest.json'))
        need(digests(old) == manifest['before'], 'Backup content changed')
        after = manifest['after']
        prior = BRIDGE_ADDED + BASE_HELPERS
        variants = (PREVIOUS_ADDED, BRIDGE_ADDED, PREVIOUS_ADDED + BASE_HELPERS,
                    PREVIOUS_ADDED + HELPERS, prior, ADDED)
        if READINESS_IMPORT.encode() in old['device_scripts.py'].splitlines():
            variants += (prior + (READINESS_FILE,), ADDED + (READINESS_FILE,))
        allowed = tuple(set(ORIGINAL + variant) for variant in variants)
        need(set(after) in allowed, 'Invalid backup manifest')
        managed_added = after.keys() - ORIGINAL
        retained = manifest.get('preserved', [])
        need(isinstance(retained, list) and all(k in CONTROLLER_HELPERS and k in after for k in retained),
             'Invalid preserved helper manifest')
        preserved.update(retained)
        for key in after:
            path = root/key
            if key in managed_added and not path.exists() and not path.is_symlink():
                need(rollback, 'Partial installation. Run --rollback first')
                continue
            digest = hashlib.sha256(read(path)).hexdigest()
            need(digest == after[key] or rollback and digest == manifest['before'].get(key),
                 'Controller content changed. Inspect ' + key)
        if rollback:
            if not check:
                for key in ORIGINAL:
                    replace(root/key, old[key], (root/key).stat())
                for key in managed_added - preserved:
                    (root/key).unlink(missing_ok=True)
                for key in (*ORIGINAL, 'manifest.json'):
                    (backup/key).unlink()
                backup.rmdir()
            return 'Restored controller files'
    else:
        need(not rollback, 'No controller backup exists')
    need(hashlib.sha256(read(root/'qa_graphics.py')).hexdigest() == GRAPHICS_SHA256,
         'Unsupported graphics helper. Check the Fleet controller version before installing')
    files = build(old, converter)
    # Existing controller-owned helpers must match exactly. Keep their ownership
    # and contents intact across installation, upgrades and rollback.
    for key in CONTROLLER_HELPERS:
        if key in preserved or (key not in managed_added and os.path.lexists(root/key)):
            need(read(root/key) == files[key], 'Unrecognized existing controller helper ' + key)
            preserved.add(key)
    for key in files.keys() - ORIGINAL - managed_added - preserved:
        need(not os.path.lexists(root/key), 'An unmanaged file already exists at ' + key)
    if installed:
        if digests(files) == after:
            return 'Verified existing bridge'
        if check:
            return 'Controller bridge upgrade validated'
        upgrade(root, backup, manifest, files, preserved)
        return 'Upgraded the controller bridge'
    if check:
        return 'Controller and host package validated'
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        stage = Path(tmp)/'backup'
        stage.mkdir(mode=0o700)
        for key in ORIGINAL:
            (stage/key).write_bytes(old[key])
        (stage/'manifest.json').write_text(json.dumps({'before': digests(old), 'after': digests(files),
                                                    'preserved': sorted(preserved)}))
        need(all(read(root/key) == old[key] for key in ORIGINAL), 'Controller was updated concurrently')
        stage.rename(backup)
    try:
        publish(root, files, ORIGINAL, preserved)
    except BaseException:
        apply(root, rollback=True)
        raise
    return 'Installed the controller bridge'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--controller-root', type=Path, default=Path('/opt/xenoid-fleet-panel/current'))
    options = parser.add_mutually_exclusive_group()
    options.add_argument('--check', action='store_true')
    options.add_argument('--rollback', action='store_true')
    options.add_argument('--release-archive', type=Path, help='Create a standalone installer package')
    args = parser.parse_args()
    if args.release_archive:
        with args.release_archive.open('xb') as f:
            f.write(archive(RELEASE))
        return
    fd = os.open(args.controller_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        progress = runpy.run_path(str(ROOT/'control/apk_upload_progress.py'))['managed']
        with progress(args.controller_root, replace, check=args.check, rollback=args.rollback) as ui:
            result = apply(args.controller_root, check=args.check, rollback=args.rollback)
        print(result)
        print(ui)
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, SyntaxError, KeyError) as error:
        raise SystemExit(str(error)) from None
