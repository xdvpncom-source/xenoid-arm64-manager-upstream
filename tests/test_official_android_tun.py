"""Simulate guest node publication without root or changes to the host /dev."""
import importlib.util
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    'official_tun', Path(__file__).resolve().parents[1] / 'control/android_tun.py')
tun = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tun)


def meta(ino):
    return SimpleNamespace(st_dev=7, st_ino=ino, st_rdev=tun.DEVICE,
                           st_uid=1000, st_gid=1016, st_mode=stat.S_IFCHR | 0o660)


class AndroidTunTests(unittest.TestCase):
    def setUp(self):
        self.os = self.enterContext(patch.object(tun, 'os'))
        self.node = self.enterContext(patch.object(tun, 'node'))
        self.own = meta(1)
        self.os.stat.return_value = self.own
        self.node.side_effect = [None, (self.own, tun.LABEL), (self.own, tun.LABEL)]

    def test_create_only_private_tun(self):
        result = tun.ensure_node(7, checkpoint=Mock())
        self.assertTrue(result['created'])
        name = self.os.mknod.call_args.args[0]
        self.assertTrue(name.startswith('.xenoid-tun-'))
        self.os.mknod.assert_called_once_with(name, stat.S_IFCHR | 0o600, tun.DEVICE, dir_fd=7)
        self.os.chown.assert_called_once_with(name, 1000, 1016, dir_fd=7, follow_symlinks=False)
        self.os.chmod.assert_called_once_with(name, 0o660, dir_fd=7, follow_symlinks=False)
        self.os.setxattr.assert_called_once_with('/proc/self/fd/7/' + name, 'security.selinux',
                                                  tun.LABEL, follow_symlinks=False)
        self.os.link.assert_called_once_with(name, 'tun', src_dir_fd=7, dst_dir_fd=7,
                                             follow_symlinks=False)

    def test_existing_node_is_validated_without_replacement(self):
        self.node.side_effect = [(self.own, tun.LABEL), (self.own, b'wrong')]
        self.assertFalse(tun.ensure_node(7, checkpoint=Mock())['created'])
        with self.assertRaisesRegex(RuntimeError, 'label_conflict'):
            tun.ensure_node(7, checkpoint=Mock())
        self.assertEqual(self.os.mock_calls, [])

    def test_replacement_is_never_unlinked_on_rollback(self):
        other = meta(2)
        self.os.stat.side_effect = [self.own, other, self.own, other]
        with self.assertRaisesRegex(RuntimeError, 'publication_changed'):
            tun.ensure_node(7, checkpoint=Mock())
        self.os.unlink.assert_called_once_with(self.os.mknod.call_args.args[0], dir_fd=7)

    def test_failed_runtime_recheck_removes_own_publication(self):
        self.os.stat.side_effect = [self.own, self.own, FileNotFoundError(), self.own]
        checkpoint = Mock(side_effect=[None, None, RuntimeError('runtime_changed')])
        with self.assertRaisesRegex(RuntimeError, 'runtime_changed'):
            tun.ensure_node(7, checkpoint=checkpoint)
        self.os.unlink.assert_any_call('tun', dir_fd=7)

    def test_wrong_device_or_world_writable_node_is_rejected(self):
        for attr, value in [('st_rdev', 0), ('st_mode', stat.S_IFCHR | 0o666),
                            ('st_mode', stat.S_IFLNK | 0o777), ('st_uid', 0), ('st_gid', 0)]:
            entry = meta(1)
            setattr(entry, attr, value)
            with self.subTest(attr=attr), self.assertRaises(RuntimeError):
                tun.validate_node(entry, tun.LABEL)

    def test_wrong_phone_stops_before_docker(self):
        with patch.object(tun.subprocess, 'run') as inspect:
            with self.assertRaisesRegex(RuntimeError, 'instance_mismatch'):
                tun.ensure('1', {'instance': {'instanceName': 'phone-2'}})
            inspect.assert_not_called()
