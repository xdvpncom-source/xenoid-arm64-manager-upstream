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

    def previous_release_fixture(self, *, interim=False, preboot=False):
        """Use small real Git files for the exact predecessor extension path."""
        self.additions = {'build.txt': (b'stock build\n', b'compatible build\n'),
                          'gpu.txt': (b'stock renderer\n', b'compatible renderer\n'),
                          'image.txt': (b'stock image parser\n', b'compatible image parser\n'),
                          'protection.txt': (b'stock readiness\n', b'compatible readiness\n')}
        active = ({'build.txt', 'gpu.txt', 'image.txt'} if preboot else
                  {'build.txt', 'gpu.txt'} if interim else set())
        for name, (before, _after) in self.additions.items():
            (self.root / name).write_bytes(before)
        self.git('add', *self.additions)
        self.git('commit', '-qm', 'stock resource fixture')
        self.guard.BASE_COMMIT = self.git('rev-parse', 'HEAD').decode().strip()
        self.manifest['base_commit'] = self.guard.BASE_COMMIT
        self.write_manifest()
        previous_raw = self.manifest_path.read_bytes()
        previous_patch = self.patch_path.read_bytes()
        self.guard.apply(self.root)
        self.previous_bytes = {row['path']: (self.root / row['path']).read_bytes()
                               for row in self.manifest['files']}
        for name, (_before, after) in self.additions.items():
            (self.root / name).write_bytes(after)
        interim_patch = previous_patch + self.git('diff', '--binary', 'HEAD', '--', 'build.txt', 'gpu.txt')
        interim_manifest = json.loads(previous_raw)
        preboot_patch = previous_patch + self.git('diff', '--binary', 'HEAD', '--',
                                                  'build.txt', 'gpu.txt', 'image.txt')
        preboot_manifest = json.loads(previous_raw)
        current_patch = previous_patch + self.git('diff', '--binary', 'HEAD', '--', *self.additions)
        for name, (before, after) in self.additions.items():
            row = {'path': name, 'before': self.guard.digest(before),
                   'after': self.guard.digest(after), 'mode': '0644'}
            if name in ('build.txt', 'gpu.txt'):
                interim_manifest['files'].append(row)
            if name != 'protection.txt':
                preboot_manifest['files'].append(row)
            if name in active:
                self.previous_bytes[name] = after
            (self.root / name).write_bytes(after if name in active else before)
            self.manifest['files'].append(row)
        interim_manifest['files'].sort(key=lambda row: row['path'])
        interim_manifest['patch_sha256'] = self.guard.digest(interim_patch)
        preboot_manifest['files'].sort(key=lambda row: row['path'])
        preboot_manifest['patch_sha256'] = self.guard.digest(preboot_patch)
        self.manifest['files'].sort(key=lambda row: row['path'])
        self.patch_path.write_bytes(current_patch)
        self.manifest['patch_sha256'] = self.guard.digest(current_patch)
        self.write_manifest()
        # Production constants contain the literal hash-pinned eight-file
        # predecessor. Only this fixture substitutes its smaller signed input.
        self.guard.PREVIOUS_MANIFEST_RAW = previous_raw
        self.guard.PREVIOUS_MANIFEST_SHA256 = self.guard.digest(previous_raw)
        self.guard.PREVIOUS_ADDITIONS = frozenset(self.additions)
        self.guard.INTERIM_MANIFEST_RAW = self.guard.canonical(interim_manifest)
        self.guard.INTERIM_MANIFEST_SHA256 = self.guard.digest(self.guard.INTERIM_MANIFEST_RAW)
        self.guard.INTERIM_ADDITIONS = frozenset(('image.txt', 'protection.txt'))
        self.guard.PREBOOT_MANIFEST_RAW = self.guard.canonical(preboot_manifest)
        self.guard.PREBOOT_MANIFEST_SHA256 = self.guard.digest(self.guard.PREBOOT_MANIFEST_RAW)
        self.guard.PREBOOT_ADDITIONS = frozenset(('protection.txt',))
        self.full_additions = dict(self.additions)
        self.additions = {name: values for name, values in self.additions.items() if name not in active}

    def migration_state(self):
        return self.guard.source_state(self.root, self.manifest, self.guard.GENERATED,
                                       allow_previous=True)

    def parent_git(self, *args):
        return subprocess.check_output(['/usr/bin/git', '-C', str(self.folder), *args],
                                       stderr=subprocess.PIPE)

    def initialize_parent_repository(self):
        self.parent_git('init', '-q')
        self.parent_git('config', 'user.name', 'Local QA')
        self.parent_git('config', 'user.email', 'qa@example.invalid')
        (self.folder / 'parent.txt').write_bytes(b'unrelated parent source\n')
        self.parent_git('add', 'parent.txt')
        self.parent_git('commit', '-qm', 'parent checkout')
        return self.parent_git('status', '--porcelain=v1', '-z')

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

    def test_stock_apply_inside_parent_repository_preserves_exact_stage_and_parent(self):
        parent_status = self.initialize_parent_repository()
        result = self.guard.apply(self.root)
        self.assertEqual(result, self.check())
        self.assertEqual(result['state'], 'compat')
        self.assertEqual((self.root / 'native.txt').read_bytes(), self.updated)
        self.assertEqual((self.root / 'new-helper.txt').read_bytes(), b'helper source\n')
        self.assertEqual(self.parent_git('status', '--porcelain=v1', '-z'), parent_status)
        self.assertEqual(self.parent_git('diff', '--cached', '--name-only'), b'')
        self.assertEqual(self.git('diff', '--cached', '--name-only'), b'')
        self.assertEqual((self.folder / 'parent.txt').read_bytes(), b'unrelated parent source\n')

    def test_predecessor_apply_inside_parent_repository_keeps_native_and_parent_indexes(self):
        self.previous_release_fixture(preboot=True)
        parent_status = self.initialize_parent_repository()
        self.assertEqual(self.migration_state()['compatibility_sha256'], self.guard.PREBOOT_MANIFEST_SHA256)
        result = self.guard.apply(self.root)
        self.assertEqual(result, self.check())
        self.assertEqual(result['state'], 'compat')
        for name, data in self.previous_bytes.items():
            self.assertEqual((self.root / name).read_bytes(), data)
        self.assertEqual((self.root / 'protection.txt').read_bytes(), self.additions['protection.txt'][1])
        self.assertEqual(self.parent_git('status', '--porcelain=v1', '-z'), parent_status)
        self.assertEqual(self.parent_git('diff', '--cached', '--name-only'), b'')
        self.assertEqual(self.git('diff', '--cached', '--name-only'), b'')

    def test_inherited_git_discovery_and_configuration_cannot_redirect_native_apply(self):
        parent_status = self.initialize_parent_repository()
        injected_config = self.folder / 'attacker-git-config'
        injected_config.write_text('[core]\n\tbare = true\n')
        fake_index = self.folder / 'attacker-index'
        inherited = {'GIT_DIR': str(self.folder / '.git'), 'GIT_WORK_TREE': str(self.folder),
                     'GIT_INDEX_FILE': str(fake_index), 'GIT_CEILING_DIRECTORIES': '/',
                     'GIT_OBJECT_DIRECTORY': str(self.folder / 'missing-objects'),
                     'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.bare',
                     'GIT_CONFIG_VALUE_0': 'true', 'GIT_CONFIG_GLOBAL': str(injected_config),
                     'GIT_CONFIG_NOSYSTEM': '0'}
        injected_status = self.parent_git('status', '--porcelain=v1', '-z')
        with patch.dict(os.environ, inherited):
            self.assertEqual(self.guard.apply(self.root)['state'], 'compat')
            self.assertEqual(self.check()['state'], 'compat')
        self.assertFalse(fake_index.exists())
        self.assertEqual(self.parent_git('status', '--porcelain=v1', '-z'), injected_status)
        injected_config.unlink()
        self.assertEqual(self.parent_git('status', '--porcelain=v1', '-z'), parent_status)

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

    def test_exact_previous_release_is_apply_only_then_upgrades_idempotently(self):
        self.previous_release_fixture()
        self.assertEqual(self.migration_state(),
                         {'state': 'previous', 'compatibility_sha256': self.guard.PREVIOUS_MANIFEST_SHA256,
                          'generated_changed': False})
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.check()
        result = self.guard.apply(self.root)
        self.assertEqual(result, self.check())
        self.assertEqual(result['state'], 'compat')
        self.assertEqual(result['compatibility_sha256'], self.guard.MANIFEST_SHA256)
        for name, data in self.previous_bytes.items():
            self.assertEqual((self.root / name).read_bytes(), data)
        for name, (_before, after) in self.additions.items():
            self.assertEqual((self.root / name).read_bytes(), after)
        with patch.object(self.guard, 'replace_file', side_effect=AssertionError('idempotence wrote a file')):
            self.assertEqual(self.guard.apply(self.root), result)
        self.assertEqual(self.git('diff', '--cached', '--name-only'), b'')

    def test_upgrade_rollback_restores_previous_compatibility_and_existing_added_helper(self):
        self.previous_release_fixture()
        replace_file = self.guard.replace_file
        def fail_final_publication(path, data, mode):
            if path == self.root / 'new-helper.txt':
                raise OSError('fixture upgrade publication failure')
            return replace_file(path, data, mode)
        with patch.object(self.guard, 'replace_file', side_effect=fail_final_publication):
            with self.assertRaisesRegex(OSError, 'fixture upgrade publication failure'):
                self.guard.apply(self.root)
        self.assertEqual(self.migration_state()['state'], 'previous')
        for name, data in self.previous_bytes.items():
            self.assertEqual((self.root / name).read_bytes(), data)
        for name, (before, _after) in self.additions.items():
            self.assertEqual((self.root / name).read_bytes(), before)
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.check()

    def test_failed_upgrade_verification_restores_an_already_published_old_added_helper(self):
        self.previous_release_fixture()
        source_state = self.guard.source_state
        def fail_final_verification(root, manifest, generated, **options):
            observed = source_state(root, manifest, generated, **options)
            if not options.get('allow_previous') and observed['state'] == 'compat':
                raise OSError('fixture final verification failure')
            return observed
        with patch.object(self.guard, 'source_state', side_effect=fail_final_verification):
            with self.assertRaisesRegex(OSError, 'fixture final verification failure'):
                self.guard.apply(self.root)
        self.assertEqual(self.migration_state()['state'], 'previous')
        self.assertEqual((self.root / 'new-helper.txt').read_bytes(), self.previous_bytes['new-helper.txt'])
        for name, (before, _after) in self.additions.items():
            self.assertEqual((self.root / name).read_bytes(), before)

    def test_previous_release_requires_all_four_new_preimages_to_remain_stock(self):
        self.previous_release_fixture()
        for name, (before, after) in self.additions.items():
            path = self.root / name
            for data in (after, b'unknown new source\n'):
                path.write_bytes(data)
                with self.subTest(name=name, data=data):
                    with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
                        self.guard.apply(self.root)
                    self.assertEqual(path.read_bytes(), data)
            path.write_bytes(before)
        for name, data in self.previous_bytes.items():
            self.assertEqual((self.root / name).read_bytes(), data)

    def test_previous_release_cannot_accept_changed_or_missing_old_file(self):
        self.previous_release_fixture()
        for name, data in (('native.txt', b'unknown local edit\n'), ('new-helper.txt', None)):
            path = self.root / name
            if data is None:
                path.unlink()
            else:
                path.write_bytes(data)
            with self.subTest(name=name):
                with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
                    self.guard.apply(self.root)
            path.write_bytes(self.previous_bytes[name])

    def test_upgrade_requires_exact_unchanged_previous_manifest_subset(self):
        self.previous_release_fixture()
        native = next(row for row in self.manifest['files'] if row['path'] == 'native.txt')
        native['after'] = self.guard.digest(b'a different later release\n')
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.guard.apply(self.root)
        self.assertEqual((self.root / 'native.txt').read_bytes(), self.previous_bytes['native.txt'])

    def test_upgrade_does_not_accept_other_additional_manifest_paths(self):
        self.previous_release_fixture()
        self.guard.PREVIOUS_ADDITIONS = frozenset(('build.txt', 'other.txt'))
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.guard.apply(self.root)

    def test_upgrade_keeps_unknown_source_index_and_generated_output_guards(self):
        self.previous_release_fixture()
        output = self.root / self.guard.GENERATED
        output.write_bytes(b'locally built output\n')
        self.assertTrue(self.migration_state()['generated_changed'])
        unknown = self.root / 'unexpected.py'
        unknown.write_text('unknown\n')
        with self.assertRaisesRegex(RuntimeError, 'source_changed'):
            self.guard.apply(self.root)
        unknown.unlink()
        self.git('add', 'native.txt')
        with self.assertRaisesRegex(RuntimeError, 'source_index'):
            self.guard.apply(self.root)
        self.git('reset', '-q', 'HEAD', '--', 'native.txt')
        result = self.guard.apply(self.root)
        self.assertTrue(result['generated_changed'])
        self.assertEqual(output.read_bytes(), b'locally built output\n')

    def test_embedded_previous_manifest_has_an_independent_digest(self):
        self.previous_release_fixture()
        self.guard.PREVIOUS_MANIFEST_RAW += b' '
        with self.assertRaisesRegex(RuntimeError, 'previous_manifest_digest'):
            self.guard.apply(self.root)

    def test_exact_interim_release_is_apply_only_then_upgrades_idempotently(self):
        self.previous_release_fixture(interim=True)
        self.assertEqual(self.migration_state(),
                         {'state': 'previous', 'compatibility_sha256': self.guard.INTERIM_MANIFEST_SHA256,
                          'generated_changed': False})
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.check()
        result = self.guard.apply(self.root)
        self.assertEqual(result, self.check())
        self.assertEqual(result['state'], 'compat')
        self.assertEqual(result['compatibility_sha256'], self.guard.MANIFEST_SHA256)
        for name, data in self.previous_bytes.items():
            self.assertEqual((self.root / name).read_bytes(), data)
        self.assertEqual((self.root / 'image.txt').read_bytes(), self.additions['image.txt'][1])
        with patch.object(self.guard, 'replace_file', side_effect=AssertionError('idempotence wrote a file')):
            self.assertEqual(self.guard.apply(self.root), result)

    def test_interim_upgrade_rollback_restores_exact_interim_source_and_digest(self):
        self.previous_release_fixture(interim=True)
        source_state = self.guard.source_state
        def fail_final_verification(root, manifest, generated, **options):
            observed = source_state(root, manifest, generated, **options)
            if not options.get('allow_previous') and observed['state'] == 'compat':
                raise OSError('fixture interim upgrade failure')
            return observed
        with patch.object(self.guard, 'source_state', side_effect=fail_final_verification):
            with self.assertRaisesRegex(OSError, 'fixture interim upgrade failure'):
                self.guard.apply(self.root)
        self.assertEqual(self.migration_state()['compatibility_sha256'], self.guard.INTERIM_MANIFEST_SHA256)
        for name, data in self.previous_bytes.items():
            self.assertEqual((self.root / name).read_bytes(), data)
        self.assertEqual((self.root / 'image.txt').read_bytes(), self.additions['image.txt'][0])

    def test_interim_upgrade_requires_exact_unchanged_interim_subset(self):
        self.previous_release_fixture(interim=True)
        graphics = next(row for row in self.manifest['files'] if row['path'] == 'gpu.txt')
        graphics['after'] = self.guard.digest(b'a different renderer version\n')
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.guard.apply(self.root)
        self.assertEqual((self.root / 'gpu.txt').read_bytes(), self.previous_bytes['gpu.txt'])

    def test_interim_upgrade_rejects_unknown_new_source_and_unrelated_files(self):
        self.previous_release_fixture(interim=True)
        image = self.root / 'image.txt'
        image.write_bytes(b'unknown image parser\n')
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.guard.apply(self.root)
        image.write_bytes(self.additions['image.txt'][0])
        (self.root / 'unknown.txt').write_bytes(b'unknown\n')
        with self.assertRaisesRegex(RuntimeError, 'source_changed'):
            self.guard.apply(self.root)

    def test_mixed_old_and_interim_files_cannot_be_adopted_as_either_release(self):
        self.previous_release_fixture(interim=True)
        path = self.root / 'gpu.txt'
        path.write_bytes(self.full_additions['gpu.txt'][0])
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.guard.apply(self.root)
        self.assertEqual(path.read_bytes(), self.full_additions['gpu.txt'][0])
        self.assertEqual((self.root / 'build.txt').read_bytes(), self.previous_bytes['build.txt'])

    def test_embedded_interim_manifest_has_an_independent_digest(self):
        self.previous_release_fixture(interim=True)
        self.guard.INTERIM_MANIFEST_RAW += b' '
        with self.assertRaisesRegex(RuntimeError, 'previous_manifest_digest'):
            self.guard.apply(self.root)

    def test_exact_preboot_release_is_apply_only_then_upgrades_idempotently(self):
        self.previous_release_fixture(preboot=True)
        self.assertEqual(self.migration_state(),
                         {'state': 'previous', 'compatibility_sha256': self.guard.PREBOOT_MANIFEST_SHA256,
                          'generated_changed': False})
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.check()
        result = self.guard.apply(self.root)
        self.assertEqual(result, self.check())
        self.assertEqual(result['state'], 'compat')
        self.assertEqual(result['compatibility_sha256'], self.guard.MANIFEST_SHA256)
        for name, data in self.previous_bytes.items():
            self.assertEqual((self.root / name).read_bytes(), data)
        self.assertEqual((self.root / 'protection.txt').read_bytes(), self.additions['protection.txt'][1])
        with patch.object(self.guard, 'replace_file', side_effect=AssertionError('idempotence wrote a file')):
            self.assertEqual(self.guard.apply(self.root), result)

    def test_preboot_upgrade_rollback_restores_exact_eleven_file_predecessor(self):
        self.previous_release_fixture(preboot=True)
        source_state = self.guard.source_state
        def fail_final_verification(root, manifest, generated, **options):
            observed = source_state(root, manifest, generated, **options)
            if not options.get('allow_previous') and observed['state'] == 'compat':
                raise OSError('fixture readiness upgrade failure')
            return observed
        with patch.object(self.guard, 'source_state', side_effect=fail_final_verification):
            with self.assertRaisesRegex(OSError, 'fixture readiness upgrade failure'):
                self.guard.apply(self.root)
        self.assertEqual(self.migration_state()['compatibility_sha256'], self.guard.PREBOOT_MANIFEST_SHA256)
        for name, data in self.previous_bytes.items():
            self.assertEqual((self.root / name).read_bytes(), data)
        self.assertEqual((self.root / 'protection.txt').read_bytes(), self.additions['protection.txt'][0])

    def test_preboot_upgrade_requires_exact_unchanged_eleven_file_subset(self):
        self.previous_release_fixture(preboot=True)
        image = next(row for row in self.manifest['files'] if row['path'] == 'image.txt')
        image['after'] = self.guard.digest(b'a different image parser version\n')
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.guard.apply(self.root)
        self.assertEqual((self.root / 'image.txt').read_bytes(), self.previous_bytes['image.txt'])

    def test_preboot_upgrade_rejects_unknown_new_source_and_unrelated_files(self):
        self.previous_release_fixture(preboot=True)
        protection = self.root / 'protection.txt'
        protection.write_bytes(b'unknown readiness implementation\n')
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.guard.apply(self.root)
        protection.write_bytes(self.additions['protection.txt'][0])
        (self.root / 'unknown.txt').write_bytes(b'unknown\n')
        with self.assertRaisesRegex(RuntimeError, 'source_changed'):
            self.guard.apply(self.root)

    def test_mixed_old_interim_and_preboot_source_cannot_match_an_approved_release(self):
        self.previous_release_fixture(preboot=True)
        gpu = self.root / 'gpu.txt'
        gpu.write_bytes(self.full_additions['gpu.txt'][0])
        with self.assertRaisesRegex(RuntimeError, 'partial_patch'):
            self.guard.apply(self.root)
        self.assertEqual(gpu.read_bytes(), self.full_additions['gpu.txt'][0])
        self.assertEqual((self.root / 'image.txt').read_bytes(), self.previous_bytes['image.txt'])

    def test_embedded_preboot_manifest_has_an_independent_digest(self):
        self.previous_release_fixture(preboot=True)
        self.guard.PREBOOT_MANIFEST_RAW += b' '
        with self.assertRaisesRegex(RuntimeError, 'previous_manifest_digest'):
            self.guard.apply(self.root)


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

    def test_embedded_predecessor_remains_the_exact_eight_file_release(self):
        guard = load('compat_predecessor_fixture', 'upstream-compatibility.py')
        raw = guard.PREVIOUS_MANIFEST_RAW
        previous = json.loads(raw)
        self.assertEqual(guard.digest(raw), '748301ce2fbf9715bb93676b624f28eb25c1e9cc2ca08b7888601f6329208488')
        self.assertEqual(guard.PREVIOUS_MANIFEST_SHA256, guard.digest(raw))
        self.assertEqual(raw, guard.canonical(previous))
        self.assertEqual(len(previous['files']), 8)
        self.assertFalse({row['path'] for row in previous['files']} & guard.PREVIOUS_ADDITIONS)

    def test_embedded_interim_remains_the_exact_ten_file_release(self):
        guard = load('compat_interim_fixture', 'upstream-compatibility.py')
        raw = guard.INTERIM_MANIFEST_RAW
        interim = json.loads(raw)
        self.assertEqual(guard.digest(raw), '1049ab59fd6d3822db16e9cf53e021ccb25c8f08224158f2072a2f61cf284730')
        self.assertEqual(guard.INTERIM_MANIFEST_SHA256, guard.digest(raw))
        self.assertEqual(raw, guard.canonical(interim))
        self.assertEqual(len(interim['files']), 10)
        self.assertFalse({row['path'] for row in interim['files']} & guard.INTERIM_ADDITIONS)

    def test_embedded_preboot_remains_the_exact_eleven_file_release(self):
        guard = load('compat_preboot_fixture', 'upstream-compatibility.py')
        raw = guard.PREBOOT_MANIFEST_RAW
        preboot = json.loads(raw)
        self.assertEqual(guard.digest(raw), 'b69a21becae305a4618ab7775648d608fa2a8b8a474049c2a0461afada021ded')
        self.assertEqual(guard.PREBOOT_MANIFEST_SHA256, guard.digest(raw))
        self.assertEqual(raw, guard.canonical(preboot))
        self.assertEqual(len(preboot['files']), 11)
        self.assertFalse({row['path'] for row in preboot['files']} & guard.PREBOOT_ADDITIONS)

    def test_compatibility_diff_does_not_count_as_generated_binary(self):
        self.package.generated_fence(Path('/unused'), {'generated_changed': False}, {})

    def test_exact_graphics_and_underlay_releases_upgrade_only_as_complete_sets(self):
        guard = load('proxy_predecessor', 'upstream-compatibility.py')
        current, _ = guard.load_manifest()
        for raw, pin, paths in (
                (guard.GRAPHICS_MANIFEST_RAW, guard.GRAPHICS_MANIFEST_SHA256, guard.PROXY_ADDITIONS),
                (guard.UNDERLAY_MANIFEST_RAW, guard.UNDERLAY_MANIFEST_SHA256, guard.PROOF_ADDITIONS)):
            previous = json.loads(raw)
            actual = {row['path']: row['after'] for row in previous['files']}
            additions = [r for r in current['files'] if r['path'] not in actual]
            self.assertEqual({r['path'] for r in additions}, paths | guard.RECOVERY_ADDITIONS)
            actual.update({r['path']: r['before'] for r in additions})
            self.assertEqual(guard.previous_files(current, actual)[1], pin)
            for row in additions:
                self.assertIsNone(guard.previous_files(current, {**actual, row['path']: row['after']}))

    def test_recovery_upgrade_requires_exact_parent_and_stock_new_inputs(self):
        guard = load('recovery_predecessor', 'upstream-compatibility.py')
        current, _ = guard.load_manifest()
        parent = guard.recovery_parent(current)
        expected = 'd579bb7c1d967342be5603fd9bd880967f61989a44d072edc2cee823471d25a0'
        self.assertEqual(guard.digest(guard.canonical(parent)), expected)
        actual = {r['path']: r['before'] for r in current['files']}
        actual.update({r['path']: r['after'] for r in parent['files']})
        self.assertEqual(guard.previous_files(current, actual)[1], expected)
        for row in current['files']:
            path = row['path']
            self.assertIsNone(guard.previous_files(current, {**actual, path: '0' * 64}))
            if row['after'] != actual[path]:
                self.assertIsNone(guard.previous_files(current, {**actual, path: row['after']}))

    def test_proxy_proof_predecessor_requires_both_exact_original_sources(self):
        guard = load('profile_predecessor', 'upstream-compatibility.py')
        current, _ = guard.load_manifest()
        client = 'src/xenoid/daemon_client.py'
        controller = 'src/xenoid/proxy_controller.py'
        actual = {row['path']: row['before'] for row in current['files']}
        actual.update({r['path']: r['after'] for r in guard.recovery_parent(current)['files']})
        actual[controller] = '572b6fc27399bf4559b411d2c7a350b96c4d800087e641c840cc800f7855dd43'
        actual[client] = '9b09063219bbe7705dd73f8e943103f0780947b77fa697002be52c6dc6023005'
        self.assertEqual(guard.previous_files(current, actual)[1],
                         '9221c638b24de9e45d95290df933122456d851d24fc6e6d5c7f83e5e1752702f')
        for row in current['files']:
            self.assertIsNone(guard.previous_files(current, {**actual, row['path']: '0' * 64}))
            if row['path'] in (controller, client):
                self.assertIsNone(guard.previous_files(current, {**actual, row['path']: row['after']}))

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
