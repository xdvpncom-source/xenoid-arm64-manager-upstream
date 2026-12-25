"""Offline tests for delayed transport during a single panel Start."""
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


helpers = runpy.run_path(str(Path(__file__).with_name('test_owned_restart.py')))
reboot = helpers['reboot_owned']
READY = helpers['SHELL_READY']
OFFLINE = helpers['SHELL_OFFLINE']
FORWARD_TIMEOUT = dict(ok=False, code='daemon_forward_list_failed')


class DelayedTransportTests(unittest.TestCase):
    def setUp(self):
        case = self.case = helpers['OwnedRestartTests']()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.guest = case.guest
        self.manager = case.manager
        self.manager.adb_disconnect.return_value = dict(ok=True)
        self.manager.adb_connect.return_value = dict(ok=True)

    def test_shell_recovers_after_all_short_probes_without_another_shutdown(self):
        m = self.manager
        m.adb.side_effect = [OFFLINE] * 14 + [READY]
        reboot(self.guest)
        m.adb_disconnect.assert_called_once_with()
        m.adb_wait.assert_called_once_with(timeout_sec=45)
        m.forward_daemon_port.assert_called_once_with(timeout=15)
        m.quiesce_owned_container.assert_called_once()
        m.start_owned_container.assert_called_once()
        self.assertEqual(self.case.executor.run.call_count, 2)
        self.case.tun.assert_called_once()

    def test_recovered_shell_after_connect_errors_needs_no_more_reconnects(self):
        m = self.manager
        m.adb.side_effect = [OFFLINE, READY]
        m.adb_connect.return_value = dict(ok=False, returncode=1)
        reboot(self.guest)
        self.assertEqual(m.adb_connect.call_count, 3)
        m.adb_wait.assert_not_called()
        m.forward_daemon_port.assert_called_once()
        m.quiesce_owned_container.assert_called_once()

    def test_slow_native_wait_recovers_before_continuing_the_same_boot(self):
        m = self.manager
        timeout = dict(helpers['STAGE_FAILURE'], error='adb_wait_timeout')
        self.case.starts = [(self.case.after, timeout), (self.case.after, helpers['RESUMED'])]
        m.adb_wait.side_effect = [dict(ok=False), dict(ok=False), dict(ok=True)]
        reboot(self.guest)
        self.assertEqual(m.adb_wait.call_count, 3)
        first, continuation = m.start_owned_container.call_args_list
        self.assertEqual(first, continuation)
        m.quiesce_owned_container.assert_called_once()
        self.case.tun.assert_called_once()

    def test_lost_forward_returns_without_disconnecting_a_healthy_shell(self):
        m = self.manager
        m.forward_daemon_port.side_effect = [FORWARD_TIMEOUT] * 3 + [dict(ok=True)]
        reboot(self.guest)
        self.assertEqual(m.forward_daemon_port.call_count, 4)
        m.adb_disconnect.assert_not_called()
        m.adb_wait.assert_not_called()
        m.quiesce_owned_container.assert_called_once()

    def test_permanent_forward_failure_is_bounded_and_identifies_the_stage(self):
        m = self.manager
        m.forward_daemon_port.return_value = FORWARD_TIMEOUT
        with self.assertRaisesRegex(RuntimeError, '^transport_unavailable_forward$'):
            reboot(self.guest)
        self.assertEqual(m.forward_daemon_port.call_count, 4)
        m.quiesce_owned_container.assert_called_once()
        self.case.executor.run.assert_not_called()

    def test_late_wait_success_still_needs_shell_readback(self):
        m = self.manager
        m.adb.return_value = OFFLINE
        with self.assertRaisesRegex(RuntimeError, '^transport_unavailable_shell$'):
            reboot(self.guest)
        m.adb_wait.assert_called_once()
        m.adb_disconnect.assert_called_once()
        m.forward_daemon_port.assert_not_called()
        self.case.executor.run.assert_not_called()

    def test_worker_claim_during_backoff_prevents_final_forward(self):
        self.manager.forward_daemon_port.return_value = FORWARD_TIMEOUT

        def claim(seconds):
            if seconds == 5:
                self.case.worker.returncode, self.case.worker.stdout = 0, 'active'

        with patch('time.sleep', side_effect=claim):
            with self.assertRaisesRegex(RuntimeError, '^worker_busy$'):
                reboot(self.guest)
        self.assertEqual(self.manager.forward_daemon_port.call_count, 3)
        self.case.executor.run.assert_not_called()

    def test_reused_pid_during_late_wait_cannot_be_adopted(self):
        m = self.manager
        m.adb.return_value = OFFLINE

        def replaced(timeout_sec):
            self.case.current['State']['StartedAt'] = 'another-boot'
            return dict(ok=True)

        m.adb_wait.side_effect = replaced
        with self.assertRaisesRegex(RuntimeError, '^container_changed$'):
            reboot(self.guest)
        m.forward_daemon_port.assert_not_called()
        self.case.executor.run.assert_not_called()

    def test_lease_change_after_forward_prevents_convergence(self):
        m = self.manager
        m.forward_daemon_port.side_effect = [FORWARD_TIMEOUT] * 3 + [dict(ok=True)]
        m._container_matches_lease.side_effect = lambda *a, **kw: m.forward_daemon_port.call_count < 4
        with self.assertRaisesRegex(RuntimeError, '^runtime_mismatch$'):
            reboot(self.guest)
        self.case.executor.run.assert_not_called()

    def test_lost_lease_during_adb_wait_blocks_forward_creation(self):
        m = self.manager
        m.adb.side_effect = [OFFLINE] * 14 + [READY]
        m._container_matches_lease.side_effect = lambda *a, **kw: not m.adb_wait.called
        with self.assertRaisesRegex(RuntimeError, '^runtime_mismatch$'):
            reboot(self.guest)
        m.forward_daemon_port.assert_not_called()
        self.case.executor.run.assert_not_called()

    def test_journal_phase_cannot_change_during_recovery(self):
        self.case.configure_interrupted_boot()
        m = self.manager
        m.adb_wait.return_value = dict(ok=False)

        def moved(seconds):
            if seconds == 5:
                self.case.executor.journal.load.return_value['phase'] = 'control_ready'

        with patch('time.sleep', side_effect=moved):
            with self.assertRaisesRegex(RuntimeError, '^unconfirmed_recovery$'):
                reboot(self.guest)
        self.assertEqual(m.adb_wait.call_count, 2)
        self.assertEqual(self.case.executor.run.call_count, 2)

    def test_budget_must_allow_the_late_attempt(self):
        m = self.manager
        m.forward_daemon_port.return_value = FORWARD_TIMEOUT
        with patch('time.monotonic', side_effect=lambda: 1200 if m.forward_daemon_port.call_count == 3 else 0):
            with self.assertRaisesRegex(RuntimeError, '^start_budget_exhausted$'):
                reboot(self.guest)
        self.assertEqual(m.forward_daemon_port.call_count, 3)
        self.case.executor.run.assert_not_called()

    def test_authorization_failure_never_disconnects_or_retries(self):
        m = self.manager
        m.adb.return_value = dict(ok=False, stderr='error: device unauthorized. /private/local/path')
        with self.assertRaisesRegex(RuntimeError, '^transport_unavailable_authorization$'):
            reboot(self.guest)
        m.adb_disconnect.assert_not_called()
        m.adb_wait.assert_not_called()
        m.forward_daemon_port.assert_not_called()

    def test_unknown_command_error_does_not_prompt_reconnection(self):
        m = self.manager
        m.adb.return_value = dict(ok=False, error='invalid configuration at /some/path')
        with self.assertRaisesRegex(RuntimeError, '^transport_unavailable_command$'):
            reboot(self.guest)
        m.adb_disconnect.assert_not_called()
        m.adb_wait.assert_not_called()

    def test_native_wait_does_not_mask_an_ownership_error(self):
        wait = dict(ok=False, error='timeout waiting for Android boot',
                    last=dict(ok=False, error='resource_conflict'))
        result = dict(helpers['STAGE_FAILURE'], error='adb_wait_timeout', adbWait=wait)
        self.case.starts = [(self.case.after, result)]
        with self.assertRaisesRegex(RuntimeError, '^transport_unavailable_owner$'):
            reboot(self.guest)
        self.manager.adb_wait.assert_not_called()
        self.manager.start_owned_container.assert_called_once()

    def test_ambiguous_disconnect_is_not_a_recoverable_timeout(self):
        m = self.manager
        m.adb.return_value = OFFLINE
        m.adb_disconnect.return_value = dict(ok=False, stderr='unconfirmed response')
        with self.assertRaisesRegex(RuntimeError, '^transport_unavailable_disconnect$'):
            reboot(self.guest)
        m.adb_disconnect.assert_called_once()
        m.adb_connect.assert_not_called()
        m.adb_wait.assert_not_called()

    def test_nested_forward_conflict_never_enters_recovery(self):
        result = dict(helpers['STAGE_FAILURE'], error='daemon_transport_timeout',
                      daemonTransport=dict(ok=False, error='daemon_forward_conflict'))
        self.case.starts = [(self.case.after, result)]
        with self.assertRaisesRegex(RuntimeError, '^transport_unavailable_daemon_forward_conflict$'):
            reboot(self.guest)
        self.manager.adb_wait.assert_not_called()
        self.manager.start_owned_container.assert_called_once()


if __name__ == '__main__':
    unittest.main()
