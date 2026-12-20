#!/usr/bin/env python3
"""Verify or apply the exact manager compatibility patch to the pinned core."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile

BASE_COMMIT = '0a76ed95c3555cce945873b9591fba7e3ea2eb36'
MANIFEST_SHA256 = '748301ce2fbf9715bb93676b624f28eb25c1e9cc2ca08b7888601f6329208488'
SCHEMA = 'dev.xenoid.regeneration-compat/v1'
GENERATED = 'native/xenoid-proxy-sandbox/xenoid-proxy-sandbox'
SHA = re.compile(r'[0-9a-f]{64}')


def need(condition, reason):
    if not condition:
        raise RuntimeError('regeneration_compat_' + reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def regular(path, *, mode=None, limit=8 * 1024 * 1024):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path, 'file_symlink')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
             and before.st_nlink == 1 and not before.st_mode & 0o022
             and 0 <= before.st_size <= limit, 'unsafe_file')
        if mode is not None:
            need(stat.S_IMODE(before.st_mode) == mode, 'file_mode')
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_nlink',
              'st_mtime_ns', 'st_ctime_ns')
    current = path.lstat()
    need(len(raw) == before.st_size and all(
        getattr(before, name) == getattr(after, name) == getattr(current, name)
        for name in fields), 'file_changed')
    return raw


def release_paths():
    here = Path(__file__).absolute().parent
    if here.name == 'scripts':
        here = here.parent / 'patches'
    return here / 'regeneration-compat.json', here / 'regeneration-compat.patch'


def load_manifest(manifest_path=None, patch_path=None):
    default_manifest, default_patch = release_paths()
    raw = regular(manifest_path or default_manifest, limit=256 * 1024)
    need(digest(raw) == MANIFEST_SHA256, 'manifest_digest')
    value = json.loads(raw)
    need(isinstance(value, dict) and set(value) ==
         {'schema', 'base_commit', 'patch_sha256', 'files'}
         and value['schema'] == SCHEMA and value['base_commit'] == BASE_COMMIT
         and raw == canonical(value), 'manifest_invalid')
    patch = regular(patch_path or default_patch)
    need(isinstance(value['patch_sha256'], str) and SHA.fullmatch(value['patch_sha256'])
         and digest(patch) == value['patch_sha256'], 'patch_digest')
    need(isinstance(value['files'], list) and 1 <= len(value['files']) <= 64,
         'manifest_files')
    paths = []
    for row in value['files']:
        need(isinstance(row, dict) and set(row) == {'path', 'before', 'after', 'mode'},
             'manifest_file')
        name = row['path']
        need(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_./-]+', name)
             and not name.startswith('/') and PurePosixPath(name).as_posix() == name
             and not any(part in ('', '.', '..', '.git') for part in name.split('/'))
             and name != GENERATED, 'manifest_path')
        need(row['before'] is None or isinstance(row['before'], str)
             and SHA.fullmatch(row['before']), 'manifest_before')
        need(isinstance(row['after'], str) and SHA.fullmatch(row['after'])
             and row['after'] != row['before'] and row['mode'] in ('0644', '0755'),
             'manifest_after')
        paths.append(name)
    need(paths == sorted(set(paths)), 'manifest_order')
    return value, patch


def git(root, *args, check=True):
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null')
    result = subprocess.run(['/usr/bin/git', '--no-optional-locks', '-C', str(root),
                             '-c', 'core.fsmonitor=false', *args], env=env,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                            umask=0o022)
    if check:
        need(result.returncode == 0, 'git_failed')
    return result


def source_state(root, manifest, generated_output):
    root = Path(root).absolute()
    need(root.resolve(strict=True) == root and root.is_dir(), 'source_symlink')
    info = root.lstat()
    need(info.st_uid == os.geteuid() and not info.st_mode & 0o022, 'source_owner')
    need(git(root, 'rev-parse', 'HEAD').stdout.decode().strip() == BASE_COMMIT, 'source_commit')
    need(not git(root, 'diff', '--cached', '--name-only', '-z', 'HEAD').stdout, 'source_index')
    flags = git(root, 'ls-files', '-v', '-z').stdout.split(b'\0')
    need(all(entry.startswith(b'H ') for entry in flags if entry), 'source_index_flags')
    status = git(root, 'status', '--porcelain=v1', '-z', '--untracked-files=all',
                 '--ignore-submodules=none').stdout
    changes = {}
    for item in status.split(b'\0'):
        if not item:
            continue
        need(item[:3] in (b' M ', b'?? '), 'source_status')
        name = item[3:].decode('utf-8')
        need(name not in changes, 'source_status_duplicate')
        changes[name] = item[:3]
    before_matches, after_matches = [], []
    expected_changes = {}
    for row in manifest['files']:
        name, mode = row['path'], int(row['mode'], 8)
        tracked = git(root, 'ls-tree', '-z', 'HEAD', '--', name).stdout
        if row['before'] is None:
            need(not tracked, 'added_file_tracked')
            expected_changes[name] = b'?? '
        else:
            need(tracked.startswith((b'100644 blob ', b'100755 blob ')), 'source_entry')
            need(tracked.split(b' ', 1)[0].decode() == '100' + row['mode'][-3:], 'source_mode')
            original = git(root, 'show', 'HEAD:' + name).stdout
            need(digest(original) == row['before'], 'source_preimage')
            expected_changes[name] = b' M '
        path = root / name
        exists = os.path.lexists(path)
        actual = digest(regular(path, mode=mode)) if exists else None
        before_matches.append(actual == row['before'])
        after_matches.append(actual == row['after'])
    generated_changed = generated_output in changes if generated_output else False
    if generated_changed:
        need(changes.pop(generated_output) == b' M ', 'generated_status')
    if all(before_matches):
        need(not changes, 'source_changed')
        state = 'stock'
    else:
        need(all(after_matches), 'partial_patch')
        need(changes == expected_changes, 'source_changed')
        state = 'compat'
    return {'state': state,
            'compatibility_sha256': MANIFEST_SHA256 if state == 'compat' else None,
            'generated_changed': generated_changed}


def verify_source(root, *, generated_output=None, manifest_path=None, patch_path=None):
    manifest, _ = load_manifest(manifest_path, patch_path)
    return source_state(root, manifest, generated_output)


def replace_file(path, data, mode):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    need(path.parent.resolve() == path.parent, 'target_parent_symlink')
    fd, temporary = tempfile.mkstemp(prefix='.regeneration-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def apply(root):
    root = Path(root).absolute()
    manifest, patch = load_manifest()
    source_state(root, manifest, GENERATED)
    git_dir = Path(git(root, 'rev-parse', '--absolute-git-dir').stdout.decode().strip())
    need(git_dir.resolve(strict=True) == git_dir, 'git_directory_symlink')
    lock = git_dir / 'regeneration-compat.lock'
    with os.fdopen(os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'r+b') as guard:
        info = os.fstat(guard.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe_lock')
        fcntl.flock(guard, fcntl.LOCK_EX)
        initial = source_state(root, manifest, GENERATED)
        if initial['state'] == 'compat':
            return initial
        with tempfile.TemporaryDirectory(prefix='regeneration-compat-', dir=root.parent) as name:
            stage = Path(name)
            previous = {}
            for row in manifest['files']:
                path = root / row['path']
                data = regular(path, mode=int(row['mode'], 8)) if row['before'] is not None else None
                previous[row['path']] = data
                if data is not None:
                    replace_file(stage / row['path'], data, int(row['mode'], 8))
            patch_file = stage / 'approved.patch'
            try:
                patch_file.write_bytes(patch)
                git(stage, 'apply', '--no-index', '--whitespace=error-all', str(patch_file))
            finally:
                patch_file.unlink(missing_ok=True)
            expected_paths = {row['path'] for row in manifest['files']}
            need({str(path.relative_to(stage)) for path in stage.rglob('*') if path.is_file()}
                 == expected_paths, 'patch_paths')
            updates = {}
            for row in manifest['files']:
                data = regular(stage / row['path'], mode=int(row['mode'], 8))
                need(digest(data) == row['after'], 'patch_result')
                updates[row['path']] = data
            need(source_state(root, manifest, GENERATED) == initial, 'changed_before_apply')
            written = []
            try:
                for row in manifest['files']:
                    path = root / row['path']
                    actual = regular(path, mode=int(row['mode'], 8)) if os.path.lexists(path) else None
                    need(actual == previous[row['path']], 'changed_during_apply')
                    replace_file(path, updates[row['path']], int(row['mode'], 8))
                    written.append(row)
                result = source_state(root, manifest, GENERATED)
                need(result['state'] == 'compat', 'apply_incomplete')
                return result
            except BaseException:
                for row in reversed(written):
                    path = root / row['path']
                    need(regular(path, mode=int(row['mode'], 8)) == updates[row['path']],
                         'changed_during_rollback')
                    data = previous[row['path']]
                    if data is None:
                        path.unlink()
                    else:
                        replace_file(path, data, int(row['mode'], 8))
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check', 'apply'))
    parser.add_argument('--upstream', type=Path, required=True)
    args = parser.parse_args()
    value = apply(args.upstream) if args.action == 'apply' else verify_source(
        args.upstream, generated_output=GENERATED)
    print(json.dumps(value, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(json.dumps({'ok': False, 'error': str(error) if type(error) is RuntimeError
                          else type(error).__name__}), file=sys.stderr)
        raise SystemExit(1)
