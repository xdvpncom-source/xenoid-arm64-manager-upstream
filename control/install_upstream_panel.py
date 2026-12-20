"""Install the official host bridge on an existing Fleet controller, offline."""
import argparse
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HOST = ('install.sh', 'install-toolchain.sh', 'scripts/repair-merged-lib64.py',
        'scripts/upstream-run.py', 'scripts/package-upstream-build.py',
        'control/upstream_lifecycle.py', 'xenoid-fleet')
RELEASE = HOST + ('install-controller.sh', 'control/install_upstream_panel.py',
                  'control/upstream_panel.py', 'control/upstream_worker.py', 'README.md', 'LICENSE')
ORIGINAL = ('jobs.py', 'preview_remote.py', 'device_scripts.py')
ADDED = ('upstream_panel.py', 'official-host.tar.gz', 'upstream_worker.py')
PREPARE = '        result = ssh.root(["python3", "-c", INSTALL], stdin=json.dumps(files).encode(), timeout=35, capture=4096)'
BACKUP = '.xenoid-upstream-v1'
GRAPHICS_SHA256 = "311aef17df2d13d20d8a1edb5155b3f1caa6565d7206e6fb0c288cf56d8eaefb"
OPERATE = '    def _operate(self, host, ssh, action, ids, parameters, log):\n'
ROUTE = '''        import upstream_panel
        if upstream_panel.dispatch(self, host, ssh, action, ids, parameters, log):
            return
'''
APKMETHOD = '    def _install_apk(self, host, ssh, ids, parameters, log):\n'
TRANSFER = '    def _transfer_apk(self, ssh, host_id, devices, parameters, log):\n'
OLD = '''                    proof, verified = install_apk_with_readback(
                        self, ssh, host_id, device_id, identity, previous, old_apk,
                        new_apk, parameters, target, log)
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
ECO = '''    from pathlib import Path
    eco = Path("/opt/xenoid-fleet/official-upstream.json").is_file()
    if eco:
        converter = converter.replace("def thumbnail(raw, max_edge=480):", "def thumbnail(raw, max_edge=320):")
    with ThreadPoolExecutor(max_workers=1 if eco else 3) as executor:'''


def need(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    need(path.is_file() and not path.is_symlink(), f'Expected a regular file at {path}')
    return path.read_bytes()


def archive(files=HOST):
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode='wb', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w') as package:
            for name in files:
                data = read(ROOT/name)
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name.endswith(('.sh', '.py')) or name == 'xenoid-fleet' else 0o644
                package.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def once(source, before, after):
    need(source.count(before) == 1, 'Controller revision mismatch at ' + before.strip()[:55])
    return source.replace(before, after)


def build(originals, converter):
    need(converter.count(EDGE.encode()) == 1, 'Unexpected thumbnail converter')
    jobs = once(originals['jobs.py'].decode(), OPERATE, OPERATE + ROUTE)
    jobs = once(jobs, APKMETHOD, APKMETHOD.replace('log):', 'log, *, official_runtime=False):'))
    call = 'self._transfer_apk(ssh, host["id"], {device_id: current[device_id] for device_id in eligible}, parameters, log)'
    jobs = once(jobs, call, call[:-1] + ', official_runtime=official_runtime)')
    jobs = once(jobs, TRANSFER, TRANSFER.replace('log):', 'log, *, official_runtime=False):'))
    jobs = once(jobs, OLD, NEW)
    preview = once(originals['preview_remote.py'].decode(), WORKERS, ECO)
    scripts = once(originals['device_scripts.py'].decode(), PREPARE,
                   '        import upstream_panel\n        files = upstream_panel.automation_files(ssh, files)\n' + PREPARE)
    files = {'jobs.py': jobs.encode(), 'preview_remote.py': preview.encode(), 'device_scripts.py': scripts.encode(),
             'upstream_worker.py': read(ROOT/'control/upstream_worker.py'),
             'upstream_panel.py': read(ROOT/'control/upstream_panel.py'),
             'official-host.tar.gz': archive()}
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


def apply(root, *, check=False, rollback=False):
    root = root.resolve(strict=True)
    backup = root/BACKUP
    need(not backup.is_symlink(), 'Refusing a linked backup')
    installed = backup.exists()
    converter = read(root/'preview_capture.py')
    old = {key: read((backup if installed else root)/key) for key in ORIGINAL}
    if installed:
        manifest = json.loads(read(backup/'manifest.json'))
        need(digests(old) == manifest['before'], 'Backup content changed')
        after = manifest['after']
        need(set(after) == set(ORIGINAL + ADDED), 'Invalid backup manifest')
        for key in ORIGINAL + ADDED:
            path = root/key
            if key in ADDED and not path.exists() and not path.is_symlink():
                need(rollback, 'Partial installation. Run --rollback first')
                continue
            digest = hashlib.sha256(read(path)).hexdigest()
            need(digest == after[key] or rollback and digest == manifest['before'].get(key),
                 'Controller content changed. Inspect ' + key)
        if rollback:
            if not check:
                for key in ORIGINAL:
                    replace(root/key, old[key], (root/key).stat())
                for key in ADDED:
                    (root/key).unlink(missing_ok=True)
                for key in (*ORIGINAL, 'manifest.json'):
                    (backup/key).unlink()
                backup.rmdir()
            return 'Restored controller files'
    else:
        need(not rollback, 'No controller backup exists')
        for key in ADDED:
            need(not os.path.lexists(root/key), 'An unmanaged file already exists at ' + key)
    need(hashlib.sha256(read(root/'qa_graphics.py')).hexdigest() == GRAPHICS_SHA256,
         'Unsupported graphics helper. Check the Fleet controller version before installing')
    files = build(old, converter)
    if installed:
        need(digests(files) == after, 'Roll back the previous installer version before upgrading')
        return 'Verified existing bridge'
    if check:
        return 'Controller and host package validated'
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        stage = Path(tmp)/'backup'
        stage.mkdir(mode=0o700)
        for key in ORIGINAL:
            (stage/key).write_bytes(old[key])
        (stage/'manifest.json').write_text(json.dumps({'before': digests(old), 'after': digests(files)}))
        need(all(read(root/key) == old[key] for key in ORIGINAL), 'Controller was updated concurrently')
        stage.rename(backup)
    try:
        for key in (*ADDED, 'preview_remote.py', 'device_scripts.py', 'jobs.py'):
            ref = root/(key if key in ORIGINAL else 'jobs.py')
            replace(root/key, files[key], ref.stat())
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
        print(apply(args.controller_root, check=args.check, rollback=args.rollback))
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, SyntaxError, KeyError) as error:
        raise SystemExit(str(error)) from None
