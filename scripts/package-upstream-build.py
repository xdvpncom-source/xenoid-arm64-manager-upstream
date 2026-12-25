#!/usr/bin/env python3
"""Package/import only genuine upstream artifact records and immutable objects.

Run with the installation's canonical environment. Importing never installs
public outputs or starts Android: the subsequent original ALL_TARGETS ensure
must validate/materialize the cache. No source, environment or host state is
included in the archive.
"""
import argparse
import contextlib
import hashlib
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

COMMIT = '0a76ed95c3555cce945873b9591fba7e3ea2eb36'
SCHEMA = 'dev.xenoid.upstream-build/v1'
GENERATED = 'native/xenoid-proxy-sandbox/xenoid-proxy-sandbox'
MAX_FILE = 256 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024
SHA = re.compile(r'[0-9a-f]{64}')


def require(ok, code):
    if not ok:
        raise RuntimeError('upstream_build_' + code)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def beneath(path, root):
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def regular(path, *, mode=None, limit=MAX_FILE):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                and before.st_nlink == 1 and not before.st_mode & 0o022
                and 0 <= before.st_size <= limit, 'unsafe_file')
        if mode is not None:
            require(stat.S_IMODE(before.st_mode) == mode, 'file_mode')
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    keys = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_nlink',
            'st_mtime_ns', 'st_ctime_ns')
    require(len(data) == before.st_size and all(
        getattr(before, k) == getattr(after, k) == getattr(Path(path).lstat(), k)
        for k in keys), 'file_changed')
    return data


def git(root, *args):
    result = subprocess.run(['git', '--no-optional-locks', '-C', str(root),
                             '-c', 'core.fsmonitor=false', *args],
                            capture_output=True, timeout=30)
    require(result.returncode == 0, 'git_failed')
    return result.stdout


def source_fence(root):
    require(root.resolve(strict=True) == root, 'source_symlink')
    require(git(root, 'rev-parse', 'HEAD').decode().strip() == COMMIT, 'source_commit')
    path = Path(__file__).absolute().with_name('upstream-compatibility.py')
    regular(path)
    spec = importlib.util.spec_from_file_location('upstream_build_compatibility', path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper.verify_source(root, generated_output=GENERATED)


def load_upstream(root):
    require('xenoid' not in sys.modules, 'foreign_upstream_import')
    sys.path.insert(0, str(root / 'src'))
    module = importlib.import_module('xenoid.artifacts')
    require(beneath(Path(module.__file__).resolve(), root / 'src'), 'foreign_upstream_import')
    require(len(module.ALL_TARGETS) == len(set(module.ALL_TARGETS)) == 25, 'target_catalog')
    return module


def builder_for(root, module):
    return module.ArtifactBuilder(root, environment=dict(os.environ), read_only=True)


class IncompatibleBuildTools(RuntimeError):
    """The pinned inputs match, but the receiving toolchain differs."""


def inspect_records(builder, names):
    """Validate every source and object, and retain host tool hashes for drift checks."""
    records = {}
    tools_changed = {}
    for name in sorted(names):
        record = builder._load_record(name, validate_objects=True)
        require(record is not None, 'original_record_invalid')
        require(re.fullmatch(r'\d{4}-\d\d-\d\dT[0-9:.+Z-]{8,48}',
                             record.as_dict().get('completedAt', '')) is not None,
                'record_timestamp')
        inputs, tools = builder._identity(builder.catalog[name])
        require(inputs == record.input_sha256, 'input_or_tool_mismatch')
        if tools != record.tool_sha256:
            tools_changed[name] = tools
        records[name] = record
    return records, tools_changed


def validate(builder, names):
    records, tools_changed = inspect_records(builder, names)
    require(not tools_changed, 'input_or_tool_mismatch')
    return records


def generated_fence(root, status, records):
    if status['generated_changed']:
        matches = [o for r in records.values() for o in r.outputs if o.path == GENERATED]
        require(len(matches) == 1, 'generated_output_unowned')
        output = matches[0]
        data = regular(root / GENERATED, mode=output.mode)
        require(len(data) == output.size and digest(data) == output.sha256,
                'generated_output_changed')


@contextlib.contextmanager
def output_locks(builder):
    with contextlib.ExitStack() as stack:
        seen = set()
        for name in sorted(builder.catalog):
            target = builder.catalog[name]
            if target.output_directory not in seen:
                stack.enter_context(builder._output_lock(target))
                seen.add(target.output_directory)
        yield


def write_tar(archive, manifest, payload):
    require(not os.path.lexists(archive), 'archive_exists')
    created = False
    try:
        with os.fdopen(os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                               | os.O_NOFOLLOW, 0o600), 'wb') as stream:
            created = True
            with tarfile.open(fileobj=stream, mode='w:xz', format=tarfile.USTAR_FORMAT) as tar:
                for name, data in [('manifest.json', canonical(manifest))] + sorted(payload.items()):
                    member = tarfile.TarInfo(name)
                    member.size, member.mode, member.mtime = len(data), 0o600, 0
                    member.uid = member.gid = 0
                    member.uname = member.gname = ''
                    tar.addfile(member, io.BytesIO(data))
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        if created:
            archive.unlink()
        raise


def create(upstream, archive):
    root, archive = Path(upstream).absolute(), Path(archive).absolute()
    require(not beneath(archive, root), 'archive_inside_source')
    initial = source_fence(root)
    module = load_upstream(root)
    builder = builder_for(root, module)
    with output_locks(builder):
        records = validate(builder, module.ALL_TARGETS)
        generated_fence(root, initial, records)
        payload = {}
        for name, record in records.items():
            raw = regular(builder._record_root / (name + '.json'), mode=0o600, limit=65536)
            require(json.loads(raw) == record.as_dict(), 'record_changed')
            payload['records/' + name + '.json'] = raw
            for output in record.outputs:
                path = 'objects/' + output.sha256
                data = regular(builder._object_root / output.sha256, mode=0o600)
                require(len(data) == output.size and digest(data) == output.sha256, 'object_changed')
                if path in payload:
                    require(payload[path] == data, 'object_conflict')
                payload[path] = data
        require(sum(map(len, payload.values())) <= MAX_TOTAL, 'archive_too_large')
        manifest = {'schema': SCHEMA, 'commit': COMMIT, 'architecture': 'arm64',
                    'targets': sorted(module.ALL_TARGETS), 'files': [
                        {'path': name, 'size': len(data), 'sha256': digest(data), 'mode': '0600'}
                        for name, data in sorted(payload.items())]}
        if initial['state'] == 'compat':
            manifest['regeneration_compatibility'] = initial['compatibility_sha256']
        require(validate(builder, module.ALL_TARGETS) == records
                and source_fence(root) == initial, 'build_changed')
        write_tar(archive, manifest, payload)
    data = regular(archive, mode=0o600, limit=MAX_TOTAL)
    return {'ok': True, 'sha256': digest(data), 'bytes': len(data), 'targets': 25,
            'objects': len([p for p in payload if p.startswith('objects/')])}


def unpack(archive, expected_sha, stage):
    require(SHA.fullmatch(expected_sha) is not None, 'archive_pin')
    data = regular(archive, limit=MAX_TOTAL)
    require(digest(data) == expected_sha, 'archive_digest')
    seen, total, manifest, expected = set(), 0, None, {}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:xz') as tar:
        for member in tar:
            name = member.name
            parts = PurePosixPath(name).parts
            require(member.isreg() and not member.issym() and name not in seen
                    and parts and not name.startswith('/') and '..' not in parts
                    and '.' not in parts and member.mode == 0o600
                    and member.uid == member.gid == member.mtime == 0,
                    'unsafe_archive_member')
            require(0 <= member.size <= MAX_FILE and len(seen) < 512, 'archive_limit')
            total += member.size
            require(total <= MAX_TOTAL, 'archive_limit')
            content = tar.extractfile(member).read(MAX_FILE + 1)
            require(len(content) == member.size, 'archive_truncated')
            if not seen:
                require(name == 'manifest.json', 'manifest_first')
                manifest = json.loads(content)
                required = {'schema', 'commit', 'architecture', 'targets', 'files'}
                require(content == canonical(manifest) and set(manifest) in
                        (required, required | {'regeneration_compatibility'})
                        and manifest['schema'] == SCHEMA and manifest['commit'] == COMMIT
                        and manifest['architecture'] == 'arm64', 'manifest_invalid')
                if 'regeneration_compatibility' in manifest:
                    require(isinstance(manifest['regeneration_compatibility'], str)
                            and SHA.fullmatch(manifest['regeneration_compatibility']) is not None,
                            'manifest_compatibility')
                for row in manifest['files']:
                    require(isinstance(row, dict) and set(row) == {'path', 'size', 'sha256', 'mode'}
                            and isinstance(row['path'], str) and row['path'] not in expected
                            and re.fullmatch(r'(?:records/[A-Za-z0-9]+\.json|objects/[0-9a-f]{64})', row['path'])
                            and SHA.fullmatch(row['sha256']) and row['mode'] == '0600'
                            and type(row['size']) is int and 0 <= row['size'] <= MAX_FILE,
                            'manifest_file_invalid')
                    expected[row['path']] = row
            else:
                require(name in expected, 'undeclared_archive_member')
                row = expected[name]
                require(len(content) == row['size'] and digest(content) == row['sha256'],
                        'member_digest')
                path = stage / name
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                       | os.O_NOFOLLOW, 0o600), 'wb') as stream:
                    stream.write(content)
            seen.add(name)
    require(manifest is not None and seen == set(expected) | {'manifest.json'}, 'archive_incomplete')
    return manifest


def consume(upstream, archive, expected_sha, *, install=False, panel_prebuilt=False):
    require(not panel_prebuilt or install, 'panel_requires_install')
    root = Path(upstream).absolute()
    initial = source_fence(root)
    module = load_upstream(root)
    with tempfile.TemporaryDirectory(prefix='upstream-build-') as temporary:
        stage = Path(temporary)
        manifest = unpack(Path(archive), expected_sha, stage)
        require(manifest.get('regeneration_compatibility') == initial['compatibility_sha256'],
                'source_compatibility_mismatch')
        require(manifest['targets'] == sorted(module.ALL_TARGETS), 'archive_targets')
        reader = builder_for(root, module)
        # Select isolated cache file roots only. All upstream catalog, source/
        # tool identity, record and ELF/object validation functions stay intact.
        reader._record_root, reader._object_root = stage / 'records', stage / 'objects'
        records, rebuild = inspect_records(reader, module.ALL_TARGETS)
        required = {'records/' + n + '.json' for n in records}
        required |= {'objects/' + o.sha256 for r in records.values() for o in r.outputs}
        require({r['path'] for r in manifest['files']} == required, 'unreferenced_payload')
        generated_fence(root, initial, records)
        require(source_fence(root) == initial, 'source_changed_during_verification')
        if not install:
            require(not rebuild, 'input_or_tool_mismatch')
            return {'ok': True, 'verified': True, 'targets': 25, 'installed': False}
        if rebuild and not panel_prebuilt:
            raise IncompatibleBuildTools('upstream_build_input_or_tool_mismatch')
        # A panel archive may seed the exact matches only. Recheck the whole
        # archive under lock, including the records we will leave to the builder.
        selected = {name: record for name, record in records.items() if name not in rebuild}
        publisher = module.ArtifactBuilder(root, environment=dict(os.environ))
        with output_locks(publisher):
            require(inspect_records(reader, module.ALL_TARGETS) == (records, rebuild)
                    and source_fence(root) == initial, 'inputs_changed_before_install')
            for name, record in selected.items():
                previous = publisher._load_record(name, validate_objects=True)
                if previous is not None and (previous.input_sha256, previous.tool_sha256) == (
                        record.input_sha256, record.tool_sha256):
                    require(previous.outputs == record.outputs, 'artifact_nondeterministic')
            for record in selected.values():
                for output in record.outputs:
                    publisher._import_object(output, stage / 'objects' / output.sha256)
            with publisher._manifest_lock():
                for record in selected.values():
                    require(publisher._identity(publisher.catalog[record.target]) ==
                            (record.input_sha256, record.tool_sha256), 'inputs_changed_during_install')
                    publisher._publish_record(record)
            require(validate(publisher, selected) == selected
                    and source_fence(root) == initial, 'installed_verification_failed')
        return {'ok': True, 'verified': True, 'targets': len(selected), 'installed': bool(selected),
                'rebuild': sorted(rebuild),
                'public_outputs_installed': False, 'original_ensure_required': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    for action in ('create', 'verify', 'install'):
        child = sub.add_parser(action)
        child.add_argument('--upstream', type=Path, required=True)
        child.add_argument('--archive', type=Path, required=True)
        if action != 'create':
            child.add_argument('--sha256', required=True)
        if action == 'install':
            child.add_argument('--panel-prebuilt', action='store_true',
                               help='Seed matching targets and exit 3 if a tool change requires a build.')
    args = parser.parse_args()
    result = create(args.upstream, args.archive) if args.action == 'create' else consume(
        args.upstream, args.archive, args.sha256, install=args.action == 'install',
        panel_prebuilt=getattr(args, 'panel_prebuilt', False))
    print(json.dumps(result, sort_keys=True))
    return 3 if result.get('rebuild') else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except IncompatibleBuildTools as error:
        print(json.dumps({'ok': False, 'error': str(error)}), file=sys.stderr)
        sys.exit(3)
    except Exception as error:
        print(json.dumps({'ok': False, 'error': str(error) if type(error) is RuntimeError
                          else type(error).__name__}), file=sys.stderr)
        sys.exit(1)
