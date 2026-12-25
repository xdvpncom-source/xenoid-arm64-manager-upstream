"""Archive boundary tests; a small SDK double isolates host/archive behavior.

These do not qualify Android ELF builds. Production always loads the pinned
upstream ArtifactBuilder and its original validators, with no custom catalog.
"""
import contextlib
from dataclasses import dataclass
import functools
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('package_upstream_build', ROOT/'scripts/package-upstream-build.py')
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)
spec = importlib.util.spec_from_file_location(
    'package_fixture_compatibility', ROOT/'scripts/upstream-compatibility.py')
compatibility = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compatibility)


@dataclass(frozen=True)
class Output:
    path: str
    mode: int
    size: int
    sha256: str

    def as_dict(self):
        return {'path': self.path, 'mode': '%04o' % self.mode,
                'size': self.size, 'sha256': self.sha256}


@dataclass(frozen=True)
class Record:
    target: str
    input_sha256: str
    tool_sha256: str
    outputs: tuple

    def as_dict(self):
        return {'schema': 'dev.xenoid.artifact/v1', 'target': self.target,
                'inputSha256': self.input_sha256, 'toolSha256': self.tool_sha256,
                'outputs': [o.as_dict() for o in self.outputs],
                'completedAt': '2026-12-20T00:00:00+00:00'}


class SDK:
    """Observable original-SDK boundary double, never selected by the CLI."""
    names = tuple('target%02d' % i for i in range(25))
    tool = 'tool-v1'
    imported = 0
    published = 0

    def __init__(self, root, environment=None, read_only=False):
        self.root = Path(root)
        self.catalog = {n: SimpleNamespace(output_directory='native/'+n) for n in self.names}
        cache = self.root/'.xenoid/cache/artifacts'
        self._record_root, self._object_root = cache/'v1', cache/'objects/sha256'
        if not read_only:
            for path in (self._record_root, self._object_root):
                path.mkdir(parents=True, exist_ok=True, mode=0o700)

    def _identity(self, target):
        name = target.output_directory
        return package.digest((self.root/'source.txt').read_bytes()+name.encode()), package.digest(self.tool.encode())

    def _load_record(self, name, validate_objects):
        try:
            path = self._record_root/(name+'.json')
            value = json.loads(package.regular(path, mode=0o600))
            assert value['target'] == name
            outputs = tuple(Output(o['path'], int(o['mode'], 8), o['size'], o['sha256']) for o in value['outputs'])
            assert len(outputs) == 1 and outputs[0].path == 'native/'+name+'/binary'
            if validate_objects:
                for output in outputs:
                    blob = package.regular(self._object_root/output.sha256, mode=0o600)
                    assert len(blob) == output.size and package.digest(blob) == output.sha256
            return Record(name, value['inputSha256'], value['toolSha256'], outputs)
        except (OSError, ValueError, KeyError, AssertionError, RuntimeError):
            return None

    @contextlib.contextmanager
    def _output_lock(self, target):
        yield

    @contextlib.contextmanager
    def _manifest_lock(self):
        yield

    def _import_object(self, output, source):
        SDK.imported += 1
        data = package.regular(source, mode=0o600)
        assert package.digest(data) == output.sha256
        path = self._object_root/output.sha256
        path.write_bytes(data)
        path.chmod(0o600)

    def _publish_record(self, record):
        SDK.published += 1
        path = self._record_root/(record.target+'.json')
        path.write_bytes(package.canonical(record.as_dict()))
        path.chmod(0o600)


class UpstreamBuildPackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base/'upstream'
        self.root.mkdir()
        (self.root/'.gitignore').write_text('.xenoid/\nnative/\n')
        (self.root/'source.txt').write_text('official input\n')
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        self.git('add', '.')
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'fixture')
        commit = self.git('rev-parse', 'HEAD').strip()
        self.addCleanup(patch.stopall)
        patch.object(package, 'COMMIT', commit).start()
        # Use the real source guard with this disposable repository's commit
        # and manifest. Production keeps its independent release pins.
        ignore = (self.root/'.gitignore').read_bytes()
        fixture_patch = (b'diff --git a/.gitignore b/.gitignore\n'
                         b'--- a/.gitignore\n+++ b/.gitignore\n'
                         b'@@ -1,2 +1,3 @@\n .xenoid/\n native/\n+# fixture compatibility\n')
        manifest = {'schema': compatibility.SCHEMA, 'base_commit': commit,
                    'patch_sha256': package.digest(fixture_patch),
                    'files': [{'path': '.gitignore', 'before': package.digest(ignore),
                               'after': package.digest(ignore+b'# fixture compatibility\n'),
                               'mode': '0644'}]}
        manifest_path = self.private_file('fixture-compatibility.json', package.canonical(manifest))
        patch_path = self.private_file('fixture-compatibility.patch', fixture_patch)
        patch.object(compatibility, 'BASE_COMMIT', commit).start()
        patch.object(compatibility, 'MANIFEST_SHA256', package.digest(manifest_path.read_bytes())).start()
        patch.object(compatibility, 'release_paths', return_value=(manifest_path, patch_path)).start()
        patch.object(package, 'source_fence', side_effect=functools.partial(
            compatibility.verify_source, generated_output=package.GENERATED)).start()
        patch.object(package, 'load_upstream', return_value=SimpleNamespace(
            ArtifactBuilder=SDK, ALL_TARGETS=SDK.names)).start()
        SDK.tool, SDK.imported, SDK.published = 'tool-v1', 0, 0
        self.builder = SDK(self.root)
        for name in SDK.names:
            body = ('compiled:'+name).encode()
            output = Output('native/'+name+'/binary', 0o755, len(body), package.digest(body))
            self.builder._import_object(output, self.private_file(name, body))
            inputs, tool = self.builder._identity(self.builder.catalog[name])
            self.builder._publish_record(Record(name, inputs, tool, (output,)))
        SDK.imported = SDK.published = 0
        self.archive = self.base/'build.tar.xz'

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], text=True)

    def private_file(self, name, body):
        path = self.base/name
        path.write_bytes(body)
        path.chmod(0o600)
        return path

    def create(self):
        return package.create(self.root, self.archive)['sha256']

    def mutate_tar(self, transform):
        with tarfile.open(self.archive, 'r:xz') as tar:
            rows = [(m, tar.extractfile(m).read()) for m in tar]
        with tarfile.open(self.archive, 'w:xz') as tar:
            for member, body in transform(rows):
                tar.addfile(member, io.BytesIO(body))
        self.archive.chmod(0o600)
        return package.digest(self.archive.read_bytes())

    def test_reproducible_archive_only_allowlisted_records_and_objects(self):
        (self.root/'.xenoid/credentials').write_text('private sentinel')
        first = self.create()
        other = self.base/'second.tar.xz'
        self.assertEqual(package.create(self.root, other)['sha256'], first)
        with tarfile.open(self.archive, 'r:xz') as tar:
            names = tar.getnames()
            self.assertEqual(len(names), 51)
            self.assertTrue(all(n == 'manifest.json' or n.startswith(('records/', 'objects/')) for n in names))
            self.assertFalse(any(b'private sentinel' in tar.extractfile(m).read() for m in tar))

    def test_verify_uses_current_input_tool_and_original_object_validation(self):
        pin = self.create()
        self.assertTrue(package.consume(self.root, self.archive, pin)['verified'])
        SDK.tool = 'tool-v2'
        with self.assertRaisesRegex(RuntimeError, 'input_or_tool_mismatch'):
            package.consume(self.root, self.archive, pin)

    def test_only_toolchain_drift_can_select_source_before_import(self):
        pin = self.create()
        SDK.tool = 'tool-v2'
        with self.assertRaises(package.IncompatibleBuildTools):
            package.consume(self.root, self.archive, pin, install=True)
        with self.assertRaisesRegex(RuntimeError, 'archive_digest') as damaged:
            package.consume(self.root, self.archive, '0' * 64, install=True)
        self.assertNotIsInstance(damaged.exception, package.IncompatibleBuildTools)
        def changed_last(builder, target, original=SDK._identity):
            if target.output_directory.endswith(SDK.names[-1]):
                return '0' * 64, '1' * 64
            return original(builder, target)

        with patch.object(SDK, '_identity', changed_last):
            with self.assertRaisesRegex(RuntimeError, 'input_or_tool_mismatch') as source:
                package.consume(self.root, self.archive, pin, install=True)
        self.assertNotIsInstance(source.exception, package.IncompatibleBuildTools)
        self.assertEqual((SDK.imported, SDK.published), (0, 0))

    def test_successful_import_publishes_cache_only_then_requires_original_ensure(self):
        pin = self.create()
        shutil.rmtree(self.root/'.xenoid/cache/artifacts')
        result = package.consume(self.root, self.archive, pin, install=True)
        self.assertTrue(result['original_ensure_required'])
        self.assertFalse(result['public_outputs_installed'])
        self.assertEqual((SDK.imported, SDK.published), (25, 25))
        self.assertFalse((self.root/'native').exists())

    def panel_install(self, pin):
        argv = ['helper', 'install', '--archive', str(self.archive), '--sha256', pin,
                '--upstream', str(self.root), '--panel-prebuilt']
        output = io.StringIO()
        with patch.object(sys, 'argv', argv), contextlib.redirect_stdout(output):
            code = package.main()
        return code, json.loads(output.getvalue())

    def test_panel_cli_reuses_only_exact_targets_then_requests_original_ensure(self):
        pin = self.create()
        shutil.rmtree(self.root/'.xenoid/cache/artifacts')
        changed = SDK.names[7]

        def one_change(builder, target, original=SDK._identity):
            inputs, tools = original(builder, target)
            return inputs, ('1' * 64 if target.output_directory == 'native/'+changed else tools)

        with patch.object(SDK, '_identity', one_change):
            with self.assertRaises(package.IncompatibleBuildTools):
                package.consume(self.root, self.archive, pin, install=True)
            self.assertEqual((SDK.imported, SDK.published), (0, 0))
            code, result = self.panel_install(pin)
            self.assertEqual((code, result['targets'], result['rebuild']), (3, 24, [changed]))
            self.assertTrue(result['original_ensure_required'])
            self.assertFalse(result['public_outputs_installed'])
            self.assertEqual((SDK.imported, SDK.published), (24, 24))
            self.assertIsNone(self.builder._load_record(changed, validate_objects=True))
            skipped_digest = package.digest(('compiled:'+changed).encode())
            self.assertFalse((self.builder._object_root/skipped_digest).exists())
            for name in set(SDK.names) - {changed}:
                self.assertIsNotNone(self.builder._load_record(name, validate_objects=True))
        code, result = self.panel_install(pin)
        self.assertEqual((code, result['targets'], result['rebuild']), (0, 25, []))

    def test_panel_all_tools_changed_publishes_nothing(self):
        pin = self.create()
        SDK.tool = 'tool-v2'
        code, result = self.panel_install(pin)
        self.assertEqual((code, result['targets'], result['rebuild']), (3, 0, list(SDK.names)))
        self.assertFalse(result['installed'])
        self.assertEqual((SDK.imported, SDK.published), (0, 0))

    def test_panel_must_validate_even_objects_on_targets_with_new_tools(self):
        self.create()
        SDK.tool = 'tool-v2'

        def break_object(rows):
            first, data = rows[0]
            manifest = json.loads(data)
            member, data = rows[1]
            self.assertTrue(member.name.startswith('objects/'))
            changed = b'X' + data[1:]
            entry = next(r for r in manifest['files'] if r['path'] == member.name)
            entry['sha256'] = package.digest(changed)
            return [(first, package.canonical(manifest)), (member, changed)] + rows[2:]

        with self.assertRaisesRegex(RuntimeError, 'original_record_invalid'):
            self.panel_install(self.mutate_tar(break_object))
        self.assertEqual((SDK.imported, SDK.published), (0, 0))

    def test_panel_with_tool_drift_still_rejects_unreferenced_objects(self):
        self.create()
        SDK.tool = 'tool-v2'

        def append(rows):
            first, data = rows[0]
            manifest = json.loads(data)
            body = b'not a target output'
            sha = package.digest(body)
            member = tarfile.TarInfo('objects/'+sha)
            member.mode, member.size = 0o600, len(body)
            manifest['files'].append(dict(path=member.name, size=len(body), sha256=sha, mode='0600'))
            body_manifest = package.canonical(manifest)
            first.size = len(body_manifest)
            return [(first, body_manifest)] + rows[1:] + [(member, body)]

        with self.assertRaisesRegex(RuntimeError, 'unreferenced_payload'):
            self.panel_install(self.mutate_tar(append))
        self.assertEqual((SDK.imported, SDK.published), (0, 0))

    def test_panel_rechecks_all_inputs_and_tool_hashes_before_publication(self):
        pin = self.create()
        SDK.tool = 'tool-v2'
        for field in ('source', 'tools'):
            count = 0

            def change(builder, target, original=SDK._identity):
                nonlocal count
                count += 1
                inputs, tools = original(builder, target)
                if count == len(SDK.names) and field == 'source':
                    return '0' * 64, tools
                if count > len(SDK.names) and field == 'tools':
                    return inputs, '1' * 64
                return inputs, tools

            with self.subTest(field=field), patch.object(SDK, '_identity', change):
                error = 'input_or_tool_mismatch' if field == 'source' else 'inputs_changed_before_install'
                with self.assertRaisesRegex(RuntimeError, error) as failure:
                    self.panel_install(pin)
                self.assertNotIsInstance(failure.exception, package.IncompatibleBuildTools)
                self.assertEqual((SDK.imported, SDK.published), (0, 0))

    def test_archive_sha_rejection_does_not_create_cache_or_publish(self):
        self.create()
        shutil.rmtree(self.root/'.xenoid/cache/artifacts')
        with self.assertRaisesRegex(RuntimeError, 'archive_digest'):
            package.consume(self.root, self.archive, '0'*64, install=True)
        self.assertFalse((self.root/'.xenoid/cache/artifacts').exists())
        self.assertEqual((SDK.imported, SDK.published), (0, 0))

    def test_unknown_host_state_even_with_recomputed_archive_pin_is_refused(self):
        self.create()
        def append(rows):
            member = tarfile.TarInfo('secrets/daemon.token')
            member.mode, member.size = 0o600, 6
            return rows+[(member, b'secret')]
        pin = self.mutate_tar(append)
        with self.assertRaisesRegex(RuntimeError, 'undeclared_archive_member'):
            package.consume(self.root, self.archive, pin, install=True)
        self.assertEqual(SDK.published, 0)

    def test_links_duplicates_and_traversal_refused(self):
        for kind in ('link', 'duplicate', 'traversal'):
            with self.subTest(kind=kind):
                self.archive.unlink(missing_ok=True)
                self.create()
                def change(rows):
                    member, data = rows[1]
                    if kind == 'duplicate':
                        return rows+[(member, data)]
                    member.name = '../escape' if kind == 'traversal' else 'objects/link'
                    if kind == 'link':
                        member.type, member.linkname, member.size = tarfile.SYMTYPE, '/etc/passwd', 0
                        data = b''
                    return rows[:1]+[(member, data)]+rows[2:]
                pin = self.mutate_tar(change)
                with self.assertRaises(RuntimeError):
                    package.consume(self.root, self.archive, pin, install=True)
                self.assertEqual(SDK.published, 0)

    def test_member_tamper_with_archive_repin_still_rejects_manifest_digest(self):
        self.create()
        def change(rows):
            member, data = rows[1]
            return rows[:1]+[(member, b'X'+data[1:])]+rows[2:]
        pin = self.mutate_tar(change)
        with self.assertRaisesRegex(RuntimeError, 'member_digest'):
            package.consume(self.root, self.archive, pin, install=True)

    def test_source_edit_refused_before_import(self):
        pin = self.create()
        (self.root/'source.txt').write_text('modified source\n')
        with self.assertRaisesRegex(RuntimeError, 'source_changed'):
            package.consume(self.root, self.archive, pin, install=True)
        self.assertEqual(SDK.published, 0)

    def test_staged_source_edit_refused_before_import(self):
        pin = self.create()
        (self.root/'source.txt').write_text('staged modified source\n')
        self.git('add', 'source.txt')
        with self.assertRaisesRegex(RuntimeError, 'source_index'):
            package.consume(self.root, self.archive, pin, install=True)
        self.assertEqual((SDK.imported, SDK.published), (0, 0))

    def test_changed_generated_output_still_requires_an_owning_record(self):
        records = {name: self.builder._load_record(name, validate_objects=True)
                   for name in SDK.names}
        with self.assertRaisesRegex(RuntimeError, 'generated_output_unowned'):
            package.generated_fence(self.root, {'generated_changed': True}, records)
        self.assertEqual((SDK.imported, SDK.published), (0, 0))

    def test_nondeterministic_same_input_output_conflict_refused(self):
        pin = self.create()
        name = SDK.names[0]
        body = b'different valid compiled bytes'
        output = Output('native/'+name+'/binary', 0o755, len(body), package.digest(body))
        self.builder._import_object(output, self.private_file('different', body))
        inputs, tool = self.builder._identity(self.builder.catalog[name])
        self.builder._publish_record(Record(name, inputs, tool, (output,)))
        SDK.imported = SDK.published = 0
        with self.assertRaisesRegex(RuntimeError, 'artifact_nondeterministic'):
            package.consume(self.root, self.archive, pin, install=True)
        self.assertEqual((SDK.imported, SDK.published), (0, 0))


if __name__ == '__main__':
    unittest.main()
