"""Synthetic local source publication: no service or network calls."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_recovery import HERE, load

publisher = load('failed_round_publisher_tests', HERE / 'publish.py')


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.stage = self.root / 'stage'
        self.controller = self.root / 'controller'; self.bridge = self.root / 'bridge'
        for path in (self.stage, self.controller, self.bridge):
            path.mkdir(mode=0o700)
        (self.stage / 'controller').mkdir(mode=0o700)
        old = {}; after = {}; self.guards = {}
        for name in publisher.build.BEFORE:
            directory = self.bridge if name in ('compatibility.py', 'host.py') else self.controller
            data = ('# synthetic old ' + name + '\n').encode()
            (directory / name).write_bytes(data); (directory / name).chmod(0o755)
            old[name] = publisher.build.sha(data); self.guards[str(directory / name)] = old[name]
        handle = patch.object(publisher.build, 'BEFORE', old); handle.start(); self.addCleanup(handle.stop)
        for name in [*old, *publisher.build.ALIASES.values()]:
            data = ('# synthetic new ' + name + '\n').encode()
            (self.stage / 'controller' / name).write_bytes(data); after[name] = publisher.build.sha(data)
        for index in range(12):
            name = '.orphan-permission-config.json' if index == 0 else 'protected-' + str(index)
            data = publisher.encoded({'schema': 'dev.xenoid.orphan-permission-distribution/v1',
                                      'package_sha256': publisher.build.OLD_PACKAGE, 'hosts': [25, 11]}) if index == 0 else b'protected\n'
            p = self.controller / name; p.write_bytes(data); p.chmod(0o600)
            self.guards[str(p)] = publisher.build.sha(data)
        for name in [*publisher.build.ALIASES.values(), publisher.build.REGISTRY]:
            self.guards[str(self.controller / name)] = None
        pins = dict(publisher.build.OLD_PINS, **{'system_anr_close.py': 'a' * 64})
        package = publisher.build.sha(publisher.build.encoded({'before_package': publisher.build.OLD_PACKAGE,
                                      'before': publisher.build.OLD_PINS, 'after': pins,
                                      'purpose': 'completed_failed_round_cleanup_v1'}))
        manifest = {'schema': 'dev.xenoid.failed-round-close-source-release/v1',
                    'controller_before': old, 'controller_after': after,
                    'native_before': publisher.build.OLD_PINS, 'native_after': pins,
                    'prior_package_sha256': publisher.build.OLD_PACKAGE, 'package_sha256': package}
        (self.stage / 'source-release.json').write_bytes(publisher.encoded(manifest))

    def plan(self, hosts=None):
        return publisher.plan(self.stage, self.controller, self.bridge, hosts or [25], self.guards, owner=os.getuid())

    def test_read_only_plan_then_atomic_source_and_registry_expansion(self):
        doc, contents = self.plan(); self.assertEqual(len(doc['changed']), 7)
        self.assertEqual(doc['after'][str(self.controller / publisher.build.REGISTRY)]['mode'], '0o644')
        self.assertFalse((self.controller / publisher.build.REGISTRY).exists())
        with patch.object(publisher, 'quiet') as quiet:
            result = publisher.apply(doc, contents, self.root / 'archive', owner=os.getuid())
        self.assertTrue(result['ok']); self.assertFalse(result['native_actions']); self.assertGreater(quiet.call_count, 1)
        self.guards = {p: info.get('sha256') for p, info in result['files_after'].items()}
        expanded, _ = self.plan([11, 25])
        self.assertEqual(expanded['changed'], [str(self.controller / publisher.build.REGISTRY)])

    def test_new_source_or_same_byte_inode_change_after_plan_refused(self):
        doc, contents = self.plan(); p = self.controller / 'protected-1'; data = p.read_bytes()
        p.unlink(); p.write_bytes(data); p.chmod(0o600)
        with patch.object(publisher, 'quiet'), self.assertRaisesRegex(ValueError, 'source_preimage_changed'):
            publisher.apply(doc, contents, self.root / 'archive', owner=os.getuid())
        self.assertFalse((self.root / 'archive').exists())

    def test_existing_archive_is_not_replayed(self):
        doc, contents = self.plan(); archive = self.root / 'archive'; archive.mkdir(mode=0o700)
        with patch.object(publisher, 'quiet'), self.assertRaisesRegex(ValueError, 'publication_archive_already_exists'):
            publisher.apply(doc, contents, archive, owner=os.getuid())

    def test_mixed_code_preimage_and_outside_enrollment_refused(self):
        with self.assertRaisesRegex(ValueError, 'prior_enrollment_changed'):
            self.plan([30])
        p = self.controller / 'device_scripts.py'; data = (self.stage / 'controller/device_scripts.py').read_bytes()
        p.write_bytes(data); self.guards[str(p)] = publisher.build.sha(data)
        with self.assertRaisesRegex(ValueError, 'mixed_controller_preimage'):
            self.plan()

    def test_root_owned_release_link_is_bound_and_replacement_refused(self):
        releases = self.root / 'releases'; releases.mkdir(mode=0o700)
        actual = releases / 'reviewed'; self.controller.rename(actual)
        self.controller.symlink_to(actual, target_is_directory=True)
        doc, contents = self.plan(); self.assertEqual(doc['roots'][str(self.controller)]['target'], str(actual.resolve()))
        self.controller.unlink(); self.controller.symlink_to(actual, target_is_directory=True)
        with patch.object(publisher, 'quiet'), self.assertRaisesRegex(ValueError, 'destination_root_changed'):
            publisher.apply(doc, contents, self.root / 'archive', owner=os.getuid())

    def test_physical_existing_paths_and_logical_new_paths_share_one_bound_root(self):
        releases = self.root / 'releases'; releases.mkdir(mode=0o700)
        actual = releases / 'reviewed'; self.controller.rename(actual)
        self.controller.symlink_to(actual, target_is_directory=True)
        self.guards = {str(actual / Path(p).name) if Path(p).parent == self.controller and pin is not None else p: pin
                       for p, pin in self.guards.items()}
        doc, _ = self.plan(); self.assertEqual(len(doc['changed']), 7)
        self.guards[str(self.controller / 'device_scripts.py')] = self.guards[str(actual / 'device_scripts.py')]
        with self.assertRaisesRegex(ValueError, 'duplicate_source_guard_alias'):
            self.plan()

    def test_complete_apply_through_current_release_link_preserves_link(self):
        releases = self.root / 'releases'; releases.mkdir(mode=0o700)
        actual = releases / 'reviewed'; self.controller.rename(actual)
        self.controller.symlink_to(actual, target_is_directory=True)
        link = self.controller.lstat()
        self.guards = {str(actual / Path(p).name) if Path(p).parent == self.controller and pin is not None else p: pin
                       for p, pin in self.guards.items()}
        doc, contents = self.plan()
        with patch.object(publisher, 'quiet'):
            result = publisher.apply(doc, contents, self.root / 'archive', owner=os.getuid())
        self.assertTrue(result['ok']); self.assertEqual(self.controller.lstat().st_ino, link.st_ino)
        self.assertTrue((actual / publisher.build.REGISTRY).is_file())
        self.assertFalse(any(p.name.startswith('.failed-round-source-') for p in actual.iterdir()))


if __name__ == '__main__':
    unittest.main()
