"""Offline tests for reclaim on a verified Docker cgroup during manual Start."""
import os
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
headroom = runpy.run_path(str(ROOT / 'control/official_start.py'))['_memory_headroom']
CID = 'a' * 64
MIB = 1024 ** 2
HARD = 2048 * MIB
TARGET = 1728 * MIB


class StartMemoryPressureTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.proc, self.groups = root / 'proc', root / 'cgroup'
        self.guest = SimpleNamespace(cid=CID, pid=123, guard=Mock())
        self.current = {'Id': CID, 'State': {'Pid': 123, 'Running': True},
                        'HostConfig': {'Memory': HARD, 'MemorySwap': 2 * HARD}}
        self.scope = self.groups / 'system.slice' / f'docker-{CID}.scope'
        self.scope.mkdir(parents=True)
        (self.groups / 'cgroup.controllers').write_text('cpu memory\n')
        self.membership = self.proc / '123/cgroup'
        self.membership.parent.mkdir(parents=True)
        self.membership.write_text(f'0::/system.slice/{self.scope.name}\n')
        self.high = self.scope / 'memory.high'
        self.hard = self.scope / 'memory.max'
        self.high.write_text('max\n')
        self.hard.write_text(f'{HARD}\n')
        (self.scope / 'memory.swap.max').write_text(f'{HARD}\n')
        (self.scope / 'cpu.max').write_text('200000 100000\n')
        self.unit_high = 'infinity'
        self.reload = True
        self.updates = []
        self.fields = 'ActiveState,LoadState,Transient,ControlGroup,MemoryMax,MemoryHigh'
        fake = patch('subprocess.run', side_effect=self.systemd)
        fake.start()
        self.addCleanup(fake.stop)

    def systemd(self, args, **kwargs):
        if args[:2] == ['systemctl', 'show']:
            self.assertEqual(args, ['systemctl', 'show', '-p', self.fields, self.scope.name])
            return SimpleNamespace(returncode=0, stdout=(
                'LoadState=loaded\nActiveState=active\nTransient=yes\n'
                f'ControlGroup=/system.slice/{self.scope.name}\nMemoryMax={HARD}\n'
                f'MemoryHigh={self.unit_high}\n'))
        self.assertEqual(args, ['systemctl', 'set-property', '--runtime', self.scope.name,
                                f'MemoryHigh={TARGET}'])
        self.updates.append(args)
        self.unit_high = str(TARGET)
        if self.reload:
            self.high.write_text(self.unit_high + '\n')
        return SimpleNamespace(returncode=0)

    def apply(self):
        headroom(self.guest, self.current, proc=self.proc, groups=self.groups)

    def test_only_high_changes_and_repeated_start_does_not_rewrite_it(self):
        original = {p: p.read_bytes() for p in self.scope.iterdir() if p != self.high}
        for high in ('max', str(1900 * MIB)):
            with self.subTest(high=high):
                self.updates.clear()
                self.unit_high = 'infinity' if high == 'max' else high
                self.high.write_text(high + '\n')
                self.apply()
                self.assertEqual(self.high.read_text().strip(), str(TARGET))
                self.assertEqual({p: p.read_bytes() for p in original}, original)
                with patch('os.open', wraps=os.open) as opened:
                    self.apply()
                self.assertFalse(any(c.args[1] & (os.O_WRONLY | os.O_RDWR)
                                     for c in opened.call_args_list))
                self.assertEqual(len(self.updates), 1)
                self.assertEqual(self.unit_high, str(TARGET))

    def test_stricter_admin_policy_is_preserved(self):
        for high in ('0', str(1600 * MIB)):
            with self.subTest(high=high):
                self.high.write_text(high + '\n')
                self.apply()
                self.assertEqual(self.high.read_text(), high + '\n')

    def test_other_profiles_and_missing_docker_limits_are_untouched(self):
        for config in ({'Memory': 4096 * MIB}, {}, None):
            with self.subTest(config=config):
                self.current['HostConfig'] = config
                self.apply()
                self.assertEqual(self.high.read_text(), 'max\n')
                self.guest.guard.assert_not_called()

    def test_malformed_memory_high_never_becomes_a_new_policy(self):
        for high in ('', '-1', '1792M', 'max\n0'):
            with self.subTest(high=high):
                self.high.write_text(high + '\n')
                with self.assertRaisesRegex(RuntimeError, 'memory_scope_changed'):
                    self.apply()
                self.assertEqual(self.high.read_text(), high + '\n')

    def test_custom_parent_and_non_v2_host_are_skipped(self):
        self.membership.write_text(f'0::/custom.slice/{self.scope.name}\n')
        self.apply()
        self.assertEqual(self.high.read_text(), 'max\n')
        (self.groups / 'cgroup.controllers').unlink()
        self.membership.write_text(f'0::/system.slice/{self.scope.name}\n')
        self.apply()
        self.assertEqual(self.high.read_text(), 'max\n')
        self.guest.guard.assert_not_called()

    def test_stale_container_or_pid_cannot_change_pressure(self):
        for changed in ({'Id': 'b' * 64}, {'State': {'Pid': 124, 'Running': True}}):
            with self.subTest(changed=changed), patch.dict(self.current, changed):
                with self.assertRaisesRegex(RuntimeError, 'container_changed'):
                    self.apply()
                self.assertEqual(self.high.read_text(), 'max\n')

    def test_cid_and_pid_must_be_valid_even_when_the_records_agree(self):
        for cid, pid in ((CID[:12], 123), (CID, 1), (CID, '123')):
            with self.subTest(cid=cid, pid=pid):
                self.guest.cid = self.current['Id'] = cid
                self.guest.pid = self.current['State']['Pid'] = pid
                with self.assertRaisesRegex(RuntimeError, 'container_changed'):
                    self.apply()
                self.assertEqual(self.high.read_text(), 'max\n')

    def test_live_hard_limit_must_match_docker(self):
        self.hard.write_text(f'{2 * HARD}\n')
        with self.assertRaisesRegex(RuntimeError, 'memory_limit_changed'):
            self.apply()
        self.assertEqual(self.high.read_text(), 'max\n')

    def test_lost_lease_before_write_aborts(self):
        self.guest.guard.side_effect = [None, RuntimeError('container_changed')]
        with self.assertRaisesRegex(RuntimeError, 'container_changed'):
            self.apply()
        self.assertEqual(self.high.read_text(), 'max\n')

    def test_concurrent_scope_or_policy_change_is_never_overwritten(self):
        for path, changed in ((self.membership, '0::/other.scope\n'), (self.hard, 'max\n'),
                              (self.high, f'{1500 * MIB}\n')):
            with self.subTest(scalar=path.name):
                original = path.read_text()
                self.guest.guard.reset_mock()

                def change():
                    if self.guest.guard.call_count == 2:
                        path.write_text(changed)

                self.guest.guard.side_effect = change
                with self.assertRaisesRegex(RuntimeError, 'memory_scope_changed'):
                    self.apply()
                self.assertEqual(path.read_text(), changed)
                self.assertEqual(self.high.read_text(), changed if path == self.high else 'max\n')
                path.write_text(original)

    def test_unconfirmed_write_is_reported(self):
        self.reload = False
        with self.assertRaisesRegex(RuntimeError, 'memory_headroom_unconfirmed'):
            self.apply()
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(self.high.read_text(), 'max\n')

    def test_kernel_only_setting_must_survive_systemd_reload(self):
        self.high.write_text(str(TARGET))
        self.apply()
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(self.unit_high, str(TARGET))

    def test_stricter_unit_policy_is_not_overridden(self):
        self.unit_high = str(1600 * MIB)
        self.apply()
        self.assertEqual(self.updates, [])

    def test_inactive_or_different_unit_must_not_be_updated(self):
        for marker in ('ActiveState=active', self.scope.name, 'Transient=yes'):
            with self.subTest(marker=marker):
                def changed(args, **kw):
                    result = self.systemd(args, **kw)
                    result.stdout = result.stdout.replace(marker, 'unrelated')
                    return result
                with patch('subprocess.run', side_effect=changed):
                    with self.assertRaisesRegex(RuntimeError, 'memory_scope_changed'):
                        self.apply()
                self.assertEqual(self.updates, [])

    def test_do_not_follow_symlinked_scope_or_control_file(self):
        for path in (self.scope, self.high):
            with self.subTest(name=path.name):
                destination = path.rename(path.with_suffix('.outside'))
                path.symlink_to(destination)
                with self.assertRaises(OSError):
                    self.apply()
                self.assertEqual(self.high.read_text(), 'max\n')
                path.unlink()
                destination.rename(path)


if __name__ == '__main__':
    unittest.main()
