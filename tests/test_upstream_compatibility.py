"""Offline source provenance tests. Never build or launch an Android runtime."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CompatibilityGuard(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name).resolve()
        self.root = self.folder / 'source'
        self.root.mkdir()
        self.guard = load('compat_fixture', 'upstream-compatibility.py')
        self.git('init', '-q')
        self.git('config', 'user.name', 'Local QA')
        self.git('config', 'user.email', 'qa@example.invalid')
        self.original = b'original source\n'
        self.updated = b'compatible source\n'
        (self.root / 'native.txt').write_bytes(self.original)
        (self.root / 'unrelated.txt').write_bytes(b'unchanged source\n')
        generated = self.root / self.guard.GENERATED
        generated.parent.mkdir(parents=True)
        generated.write_bytes(b'original generated output\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'fixture')
        self.guard.BASE_COMMIT = self.git('rev-parse', 'HEAD').decode().strip()
        (self.root / 'native.txt').write_bytes(self.updated)
        patch_bytes = self.git('diff', '--binary', 'HEAD')
        added = 'new-helper.txt'
        patch_bytes += (f'diff --git a/{added} b/{added}\nnew file mode 100644\n'
                        f'--- /dev/null\n+++ b/{added}\n@@ -0,0 +1 @@\n+helper source\n').encode()
        (self.root / 'native.txt').write_bytes(self.original)
        self.manifest = {
            'schema': self.guard.SCHEMA, 'base_commit': self.guard.BASE_COMMIT,
            'patch_sha256': self.guard.digest(patch_bytes),
            'files': [
                {'path': 'native.txt', 'before': self.guard.digest(self.original),
                 'after': self.guard.digest(self.updated), 'mode': '0644'},
                {'path': added, 'before': None, 'after': self.guard.digest(b'helper source\n'),
                 'mode': '0644'}]}
        self.manifest_path = self.folder / 'regeneration-compat.json'
        self.patch_path = self.folder / 'regeneration-compat.patch'
        self.patch_path.write_bytes(patch_bytes)
        self.write_manifest()
        paths = patch.object(self.guard, 'release_paths', return_value=(self.manifest_path, self.patch_path))
        paths.start()
        self.addCleanup(paths.stop)

    def git(self, *args):
        return subprocess.check_output(['/usr/bin/git', '-C', str(self.root), *args],
                                       stderr=subprocess.PIPE)

    def write_manifest(self):
        raw = self.guard.canonical(self.manifest)
        self.manifest_path.write_bytes(raw)
        self.guard.MANIFEST_SHA256 = self.guard.digest(raw)

    def check(self):
        return self.guard.verify_source(self.root, generated_output=self.guard.GENERATED)

    def test_pristine_source_and_exact_applied_source(self):
        self.assertEqual(self.check(), {'state': 'stock', 'compatibility_sha256': None,
                                      'generated_changed': False})
        actual = self.guard.apply(self.root)
        self.assertEqual(actual, self.check())
        self.assertEqual(actual['state'], 'compat')
        self.assertEqual(actual['compatibility_sha256'], self.guard.MANIFEST_SHA256)
        self.assertEqual((self.root / 'new-helper.txt').read_bytes(), b'helper source\n')
        self.assertEqual(self.git('diff', '--cached', '--name-only'), b'')
        self.assertEqual(self.guard.apply(self.root), actual)

    def test_restrictive_caller_umask_preserves_approved_file_modes(self):
        previous = os.umask(0o077)
        try:
            self.assertEqual(self.guard.apply(self.root)['state'], 'compat')
            self.assertEqual(os.umask(0o077), 0o077)
            for row in self.manifest['files']:
                path = self.root / row['path']
                self.assertEqual(path.stat().st_mode & 0o777, int(row['mode'], 8))
        finally:
            os.umask(previous)

    def test_restrictive_umask_publication_failure_preserves_stock_source(self):
        replace_file = self.guard.replace_file

        def fail_second_publication(path, data, mode):
            if path == self.root / 'new-helper.txt':
                raise OSError('fixture publication failure')
            return replace_file(path, data, mode)

        previous = os.umask(0o077)
        try:
            with patch.object(self.guard, 'replace_file', side_effect=fail_second_publication):
                with self.assertRaisesRegex(OSError, 'fixture publication failure'):
                    self.guard.apply(self.root)
            self.assertEqual(os.umask(0o077), 0o077)
            self.assertEqual(self.check()['state'], 'stock')
            self.assertEqual((self.root / 'native.txt').read_bytes(), self.original)
            self.assertEqual((self.root / 'native.txt').stat().st_mode & 0o777, 0o644)
            self.assertFalse((self.root / 'new-helper.txt').exists())
        finally:
            os.umask(previous)

    def test_unknown_edit_is_rejected_without_overwrite(self):
        data = b'unknown local changes\n'
        (self.root / 'native.txt').write_bytes(data)
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.guard.apply(self.root)
        self.assertEqual((self.root / 'native.txt').read_bytes(), data)

    def test_partial_patch_is_rejected_without_completing_it(self):
        (self.root / 'native.txt').write_bytes(self.updated)
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.guard.apply(self.root)
        self.assertFalse((self.root / 'new-helper.txt').exists())

    def test_staged_changes_are_rejected(self):
        (self.root / 'native.txt').write_bytes(self.updated)
        self.git('add', 'native.txt')
        with self.assertRaisesRegex(RuntimeError, 'source_index'):
            self.guard.apply(self.root)

    def test_unrelated_untracked_file_is_rejected(self):
        (self.root / 'unexpected.py').write_text('unexpected\n')
        with self.assertRaisesRegex(RuntimeError, 'source_changed'):
            self.guard.apply(self.root)
        self.assertEqual((self.root / 'native.txt').read_bytes(), self.original)

    def test_index_flags_cannot_hide_unrelated_source_edits(self):
        self.git('update-index', '--assume-unchanged', 'unrelated.txt')
        (self.root / 'unrelated.txt').write_bytes(b'hidden source change\n')
        with self.assertRaisesRegex(RuntimeError, 'source_index_flags'):
            self.guard.apply(self.root)

    def test_generated_output_change_is_recorded_separately(self):
        output = self.root / self.guard.GENERATED
        output.write_bytes(b'built output\n')
        self.assertTrue(self.check()['generated_changed'])
        self.assertEqual(self.guard.apply(self.root)['state'], 'compat')
        self.assertTrue(self.check()['generated_changed'])

    def test_changed_manifest_or_patch_is_rejected(self):
        raw = self.manifest_path.read_bytes()
        self.manifest_path.write_bytes(raw + b' ')
        with self.assertRaisesRegex(RuntimeError, 'manifest_digest'):
            self.check()
        self.manifest_path.write_bytes(raw)
        self.patch_path.write_bytes(self.patch_path.read_bytes() + b'\n')
        with self.assertRaisesRegex(RuntimeError, 'patch_digest'):
            self.check()

    def test_preimage_must_match_pinned_git_head(self):
        self.manifest['files'][0]['before'] = '0' * 64
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, 'source_preimage'):
            self.guard.apply(self.root)

    def test_source_file_symlink_is_rejected(self):
        original = self.root / 'native.txt'
        original.unlink()
        original.symlink_to(self.manifest_path)
        with self.assertRaisesRegex(RuntimeError, 'file_symlink|source_status'):
            self.guard.apply(self.root)

    def test_file_mode_drift_is_rejected(self):
        os.chmod(self.root / 'native.txt', 0o755)
        with self.assertRaisesRegex(RuntimeError, 'file_mode'):
            self.check()

    def test_failed_publication_rolls_back_only_own_updates(self):
        replace_file = self.guard.replace_file

        def fail_second_publication(path, data, mode):
            if path == self.root / 'new-helper.txt':
                raise OSError('fixture publication failure')
            return replace_file(path, data, mode)

        with patch.object(self.guard, 'replace_file', side_effect=fail_second_publication):
            with self.assertRaises(OSError):
                self.guard.apply(self.root)
        self.assertEqual(self.check()['state'], 'stock')
        self.assertEqual((self.root / 'native.txt').read_bytes(), self.original)


class BuildCompatibility(unittest.TestCase):
    def setUp(self):
        self.package = load('package_fixture', 'package-upstream-build.py')
        self.runner = load('runner_fixture', 'upstream-run.py')

    def test_descriptor_reports_verified_compatibility_only(self):
        stock = self.runner.official_descriptor()
        state = {'state': 'compat', 'compatibility_sha256': '1' * 64}
        self.assertEqual(self.runner.official_descriptor(state),
                         {**stock, 'regen_compatibility': '1' * 64})
        self.assertEqual(self.runner.official_descriptor({'state': 'stock'}), stock)

    def test_compatibility_diff_does_not_count_as_generated_binary(self):
        self.package.generated_fence(Path('/unused'), {'generated_changed': False}, {})

    def test_stock_archive_schema_remains_supported(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            archive = root / 'build.tar.xz'
            manifest = {'schema': self.package.SCHEMA, 'commit': self.package.COMMIT,
                        'architecture': 'arm64', 'targets': [], 'files': []}
            self.package.write_tar(archive, manifest, {})
            stage = root / 'stage'
            stage.mkdir()
            self.assertEqual(self.package.unpack(archive, self.package.digest(archive.read_bytes()), stage),
                             manifest)

    def test_stock_cache_is_rejected_for_compatibility_source(self):
        source = {'state': 'compat', 'compatibility_sha256': '1' * 64,
                  'generated_changed': False}
        with patch.object(self.package, 'source_fence', return_value=source), \
             patch.object(self.package, 'load_upstream', return_value=SimpleNamespace(ALL_TARGETS=[])), \
             patch.object(self.package, 'unpack', return_value={'targets': []}), \
             patch.object(self.package, 'builder_for') as builder:
            with self.assertRaisesRegex(RuntimeError, 'source_compatibility_mismatch'):
                self.package.consume('/unused', '/unused.tar.xz', '0' * 64)
        builder.assert_not_called()


if __name__ == '__main__':
    unittest.main()
