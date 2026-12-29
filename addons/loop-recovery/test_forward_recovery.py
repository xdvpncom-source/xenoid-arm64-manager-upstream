"""A missing leased daemon forward is repaired once without replacing anything."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

import host


class ForwardRecovery(unittest.TestCase):
    def setUp(self):
        self.config = {'expected_container_id': 'a' * 64, 'instance_id': 'instance',
                       'resource_tag': 'tag', 'source': 'reviewed source'}
        self.owned = {'Id': 'a' * 64, 'State': {'Running': True, 'Pid': 12, 'StartedAt': 'start'},
                      'Config': {'Labels': {'dev.xenoid.instance_id': 'instance', 'dev.xenoid.resource_tag': 'tag'}}}
        self.manager = Mock()
        self.manager.lease = SimpleNamespace(host_daemon_port=18770, android_daemon_port=18765, host_adb_port=5556)
        self.manager.adb_target = '127.0.0.1:5556'
        self.manager._owned_container_record.return_value = (self.owned, None)
        self.manager.adb.return_value = {'ok': True}
        self.identity, self.verify = Mock(), Mock()
        self.row = ('run', 'failed', 8, '{}')
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(host, 'verify_forward_primitives'))
        stack.enter_context(patch.object(host, 'check_event'))
        self.mapping = stack.enter_context(patch.object(host, 'forward_mapping', side_effect=['absent', 'absent', 'matching']))
        self.listener = stack.enter_context(patch.object(host, 'host_listener', side_effect=[False, False, True]))
        self.guest = stack.enter_context(patch.object(host, 'guest_daemon_listener'))
        self.claim = stack.enter_context(patch.object(host, 'claim_forward'))

    def run_repair(self):
        return host.restore_missing_forward(self.manager, self.identity, Mock(), Path('fixture'),
                                            self.row, self.config, self.verify)

    def test_exact_missing_forward_uses_one_no_rebind_and_keeps_native_method_untouched(self):
        self.run_repair()
        self.claim.assert_called_once()
        self.guest.assert_called()
        self.manager.forward_daemon_port.assert_not_called()
        self.manager.adb.assert_called_once()
        args, kwargs = self.manager.adb.call_args
        self.assertEqual(args, (['forward', '--no-rebind', 'tcp:18770', 'tcp:18765'],))
        self.assertGreater(kwargs['timeout'], 0)
        self.assertLessEqual(kwargs['timeout'], 5)
        self.assertGreaterEqual(self.verify.call_count, 4)
        self.identity._terminal_worker.assert_called_once()

    def test_matching_forward_needs_no_claim_or_write(self):
        self.mapping.side_effect = None
        self.mapping.return_value = 'matching'
        self.listener.side_effect = None
        self.listener.return_value = True
        self.run_repair()
        self.claim.assert_not_called()
        self.manager.adb.assert_not_called()

    def blocked_without_write(self):
        with self.assertRaises(host.Blocked):
            self.run_repair()
        self.claim.assert_not_called()
        self.manager.adb.assert_not_called()

    def test_listener_conflict_prevents_write(self):
        self.listener.side_effect = [True]
        self.blocked_without_write()

    def test_missing_guest_daemon_prevents_write(self):
        self.guest.side_effect = host.Blocked('forward_guest_daemon_missing')
        self.blocked_without_write()

    def test_worker_reappearing_prevents_write(self):
        self.identity._terminal_worker.side_effect = host.Blocked('worker_active')
        self.blocked_without_write()

    def test_pending_owner_or_reader_prevents_write(self):
        self.verify.side_effect = host.Blocked('reader_live')
        self.blocked_without_write()

    def test_changed_runtime_after_claim_is_not_written(self):
        def claim(*args, **kwargs):
            self.owned['State']['Pid'] = 13
        self.claim.side_effect = claim
        with self.assertRaisesRegex(host.Blocked, 'forward_runtime_changed'):
            self.run_repair()
        self.manager.adb.assert_not_called()

    def test_changed_adb_target_after_claim_is_not_written(self):
        self.claim.side_effect = lambda *a, **k: setattr(self.manager, 'adb_target', '127.0.0.1:5557')
        with self.assertRaisesRegex(host.Blocked, 'forward_runtime_changed|forward_lease_invalid'):
            self.run_repair()
        self.manager.adb.assert_not_called()

    def test_changed_host_adb_port_after_claim_is_not_written(self):
        def claim(*args, **kwargs):
            self.manager.lease.host_adb_port = 5557
            self.manager.adb_target = '127.0.0.1:5557'
        self.claim.side_effect = claim
        with self.assertRaisesRegex(host.Blocked, 'forward_runtime_changed'):
            self.run_repair()
        self.manager.adb.assert_not_called()

    def test_unknown_write_reply_is_not_replayed_on_a_later_pass(self):
        self.mapping.side_effect = None
        self.mapping.return_value = 'absent'
        self.listener.side_effect = None
        self.listener.return_value = False
        self.manager.adb.return_value = None
        self.claim.side_effect = [None, host.Blocked('forward_already_attempted')]
        for reason in ('forward_result_unconfirmed', 'forward_already_attempted'):
            with self.assertRaisesRegex(host.Blocked, reason):
                self.run_repair()
        self.assertEqual(self.manager.adb.call_count, 1)

    def test_expired_write_budget_after_claim_never_sends(self):
        with patch.object(host.time, 'monotonic', side_effect=[0, 20]):
            with self.assertRaisesRegex(host.Blocked, 'forward_timeout'):
                self.run_repair()
        self.claim.assert_called_once()
        self.manager.adb.assert_not_called()

    def test_no_rebind_failure_is_not_retried_or_replaced(self):
        self.mapping.side_effect = ['absent', 'absent', 'absent']
        self.manager.adb.return_value = {'ok': False}
        with self.assertRaisesRegex(host.Blocked, 'forward_result_unconfirmed'):
            self.run_repair()
        self.manager.adb.assert_called_once()
        self.manager.forward_daemon_port.assert_not_called()


class ForwardEvidence(unittest.TestCase):
    def test_mapping_requires_exact_lease_target_and_never_ignores_conflicts(self):
        manager = Mock(adb_target='target')
        for text, expected in (('', 'absent'), ('target tcp:3 tcp:4\n', 'matching')):
            manager.adb.return_value = {'ok': True, 'stdout': text}
            self.assertEqual(host.forward_mapping(manager, (3, 4)), expected)
        for text in ('other tcp:3 tcp:4\n', 'target tcp:3 tcp:5\n', 'malformed\n'):
            manager.adb.return_value = {'ok': True, 'stdout': text}
            with self.assertRaises(host.Blocked):
                host.forward_mapping(manager, (3, 4))

    def test_guest_requires_positive_process_and_actual_listening_port(self):
        manager = Mock()
        line = ' 0: 00000000:494D 00000000:0000 0A rest\n'
        manager.docker_exec.return_value = {'ok': True, 'stdout': '12\n sl local_address rem_address st\n' + line}
        host.guest_daemon_listener(manager, 18765)
        for result in ({'ok': False, 'stdout': '12\n' + line},
                       {'ok': True, 'stdout': ' sl local_address rem_address st\n' + line},
                       {'ok': True, 'stdout': '12\n' + line.replace('0A', '01')}):
            manager.docker_exec.return_value = result
            with self.assertRaises(host.Blocked):
                host.guest_daemon_listener(manager, 18765)

    def test_unknown_native_method_is_rejected(self):
        with patch.object(host.inspect, 'getsource', return_value='unreviewed'):
            with self.assertRaisesRegex(host.Blocked, 'forward_native_api_changed'):
                host.verify_forward_primitives(Mock())

    def test_claim_is_atomic_durable_and_not_removed_or_overwritten(self):
        original_fstat = os.fstat
        def root_stat(fd):
            value = original_fstat(fd)
            return SimpleNamespace(st_uid=0, st_mode=value.st_mode, st_nlink=value.st_nlink)
        with tempfile.TemporaryDirectory() as name, patch.object(host.os, 'fstat', side_effect=root_stat), \
                patch.object(host.os, 'fsync', wraps=os.fsync) as sync:
            folder = Path(name)
            config = {'source': 'source'}
            host.claim_forward(folder, ('run',), config, ('cid', 12, 'start'), (3, 4))
            files = list(folder.iterdir())
            self.assertEqual(len(files), 1)
            before = files[0].read_bytes()
            self.assertEqual(json.loads(before)['decision'], 'attempt_consumed')
            self.assertEqual(files[0].stat().st_mode & 0o777, 0o600)
            self.assertGreaterEqual(sync.call_count, 2)
            with self.assertRaisesRegex(host.Blocked, 'forward_already_attempted'):
                host.claim_forward(folder, ('run',), config, ('cid', 12, 'start'), (3, 4))
            self.assertEqual(files[0].read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
