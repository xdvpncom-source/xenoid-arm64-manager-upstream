"""Reproduce the boot, transport and journal failures of the 76-device run."""
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


helpers = runpy.run_path(str(Path(__file__).with_name('test_owned_restart.py')))
reboot = helpers['reboot_owned']
CID = helpers['CID']
ready = helpers['SHELL_READY']
offline = helpers['SHELL_OFFLINE']


class Recovery(unittest.TestCase):
    def setUp(self):
        case = self.case = helpers['OwnedRestartTests']()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.guest = case.guest
        self.manager = case.manager
        self.executor = case.executor

    def interrupted(self, code, phase='live_resolved'):
        self.case.configure_interrupted_boot()
        journal = self.executor.journal.load.return_value
        journal.update(phase=phase, completed=['planned', 'quarantined', 'runtime_started', phase])
        self.executor.run.side_effect = [
            self.case.preview, dict(ok=False, error=code), dict(ok=True, resumed=True)]
        return journal

    def proxy_interrupted(self):
        error = 'ipv6_unsupported'
        self.executor.run.reset_mock()
        journal = self.interrupted(error, 'camera_converged')
        # A reused Google binding has no checkpoint between camera and proxy.
        journal.update(operationId='1' * 32, proxyGeneration=7, proxyQuarantined=True,
                       liveResolution=dict(componentActions=dict(google='reuse', proxy='reconcile',
                                                                 protection='reuse')))
        failure = dict(ok=False, resumed=False, error=error,
                       diagnostics=[dict(phase='proxy_converged', code=error)])
        self.executor.run.side_effect = [self.case.preview, failure, dict(ok=True, resumed=True)]
        return journal, failure

    def test_slow_boot_then_stale_adb_resumes_without_second_stop(self):
        case = self.case
        case.starts = [
            (case.after, dict(ok=False, containerId=CID, error='statfs_fsid_runtime_not_running')),
            (case.after, dict(ok=False, containerId=CID, alreadyRunning=True, error='adb_wait_timeout')),
            (case.after, helpers['RESUMED'])]
        m = self.manager
        m.adb.side_effect = [offline, ready]
        m.adb_disconnect.return_value = dict(ok=True)
        m.adb_connect.side_effect = [dict(ok=False), dict(ok=True)]
        m.adb_wait.side_effect = [dict(ok=False), dict(ok=True)]
        reboot(self.guest)
        self.assertEqual(m.adb_connect.call_count, 2)
        self.assertEqual(m.adb_wait.call_count, 2)
        m._ensure_initial_boot_ui_defaults.assert_called_once_with(CID, timeout=30)
        self.assertEqual(m.start_owned_container.call_count, 3)
        m.quiesce_owned_container.assert_called_once()
        case.tun.assert_called_once()

    def test_delayed_boot_ui_defaults_must_pass_on_same_boot(self):
        case = self.case
        case.starts = [(case.after, dict(ok=False, containerId=CID, error='boot_ui_defaults_timeout'))]
        self.manager._ensure_initial_boot_ui_defaults.return_value = dict(ok=False)
        with self.assertRaisesRegex(RuntimeError, 'boot_ui_defaults_unavailable'):
            reboot(self.guest)
        self.manager.start_owned_container.assert_called_once()
        self.executor.run.assert_not_called()

    def test_older_native_has_no_ui_step_and_only_supports_timeout(self):
        case = self.case
        case.starts = [(case.after, helpers['STAGE_FAILURE']), (case.after, helpers['RESUMED'])]
        del self.manager._ensure_initial_boot_ui_defaults
        seen = []

        def forward(timeout):
            seen.append(timeout)
            return dict(ok=True)

        self.manager.forward_daemon_port = forward
        reboot(self.guest)
        self.assertEqual(seen, [15])

    def test_new_native_forward_is_pinned_to_the_restarted_incarnation(self):
        seen = []

        def forward(timeout, *, expected_runtime):
            seen.append((timeout, expected_runtime))
            return dict(ok=True)

        self.manager.forward_daemon_port = forward
        reboot(self.guest)
        self.assertEqual(seen, [(15, (CID, 202, 'new'))])

    def test_legacy_forward_cannot_cross_both_sides_of_a_restart(self):
        def forward(timeout):
            self.case.current['State']['StartedAt'] = 'another'
            return dict(ok=True)

        self.manager.forward_daemon_port = forward
        with self.assertRaisesRegex(RuntimeError, 'container_changed'):
            reboot(self.guest)
        self.executor.run.assert_not_called()

    def test_healthy_shell_recreates_lost_forward_before_native_preview(self):
        self.manager.forward_daemon_port.side_effect = [
            dict(ok=False, code='daemon_forward_list_failed'),
            dict(ok=True, reconciled=True)]
        reboot(self.guest)
        self.assertEqual(self.manager.forward_daemon_port.call_count, 2)
        self.manager.adb_disconnect.assert_not_called()

    def test_conflicting_forward_never_rebound(self):
        self.manager.forward_daemon_port.return_value = dict(ok=False, code='daemon_forward_conflict')
        with self.assertRaisesRegex(RuntimeError, 'transport_unavailable'):
            reboot(self.guest)
        self.manager.forward_daemon_port.assert_called_once()
        self.executor.run.assert_not_called()

    def test_reuse_plan_does_not_have_a_start_checkpoint(self):
        j = self.interrupted('daemon_unreachable', 'graphics_ready')
        self.case.plan['runtimeAction'] = 'reuse'
        j['completed'].remove('runtime_started')
        reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 3)
        self.manager.quiesce_owned_container.assert_called_once()

    def test_interrupted_quarantine_can_recover_the_current_boot(self):
        j = self.interrupted('runtime_started_timeout', 'quarantined')
        j['completed'] = ['planned', 'quarantined']
        reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 3)

    def test_rootd_unavailable_resumes_only_the_pending_control_step(self):
        self.interrupted('rootd_unavailable')
        with patch('time.sleep') as wait:
            reboot(self.guest)
        wait.assert_called_once_with(5)
        self.assertEqual(self.executor.run.call_count, 3)
        self.assertEqual(self.executor.run.call_args_list[-1], self.executor.run.call_args_list[-2])
        self.manager.adb_disconnect.assert_not_called()
        self.manager.adb_wait.assert_not_called()
        self.manager.start_owned_container.assert_called_once()
        self.manager.quiesce_owned_container.assert_called_once()
        self.manager.daemon_client.return_value.health.assert_called_once()

    def test_unacknowledged_daemon_activity_restores_transport_before_resume(self):
        self.interrupted('daemon_activity_launch_failed')
        self.manager.adb.side_effect = [ready, offline, ready]
        self.manager.adb_disconnect.return_value = dict(ok=True)
        self.manager.adb_connect.return_value = dict(ok=True)
        with patch('time.sleep'):
            reboot(self.guest)
        self.manager.adb_connect.assert_called_once_with()
        self.assertEqual(self.manager.forward_daemon_port.call_count, 2)
        self.assertEqual(self.executor.run.call_args_list[-1], self.executor.run.call_args_list[-2])
        self.assertEqual(self.executor.run.call_count, 3)
        self.manager.quiesce_owned_container.assert_called_once()
        self.manager.start_owned_container.assert_called_once()
        self.case.tun.assert_called_once()

    def test_daemon_activity_retry_does_not_reset_a_recovered_shell(self):
        self.interrupted('daemon_activity_launch_failed', 'components_deployed')
        with patch('time.sleep') as wait:
            reboot(self.guest)
        wait.assert_called_once_with(5)
        self.manager.adb_disconnect.assert_not_called()
        self.assertEqual(self.executor.run.call_count, 3)

    def test_late_daemon_activity_failure_is_not_an_initial_bootstrap(self):
        self.interrupted('daemon_activity_launch_failed', 'camera_converged')
        with self.assertRaisesRegex(RuntimeError, '^control_unavailable_daemon_activity_launch_failed$'):
            reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 2)
        self.case.tun.assert_not_called()

    def test_daemon_launch_retry_requires_the_original_instance(self):
        self.interrupted('daemon_activity_launch_failed')
        with patch('time.sleep', side_effect=lambda _: self.case.current['State'].update(StartedAt='newer')):
            with self.assertRaisesRegex(RuntimeError, 'container_changed'):
                reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 2)

    def test_native_deploy_can_settle_after_a_slow_boot(self):
        self.interrupted('rootd_deploy_failed')
        with patch('time.sleep') as wait:
            reboot(self.guest)
        wait.assert_called_once_with(5)
        self.assertEqual(self.executor.run.call_count, 3)
        self.manager.quiesce_owned_container.assert_called_once()
        self.manager.start_owned_container.assert_called_once()

    def test_control_retry_restores_an_offline_transport_only_on_this_guest(self):
        self.interrupted('rootd_unavailable')
        self.manager.adb.side_effect = [ready, offline, ready]
        self.manager.adb_disconnect.return_value = dict(ok=True)
        self.manager.adb_connect.return_value = dict(ok=True)
        with patch('time.sleep'):
            reboot(self.guest)
        self.manager.adb_disconnect.assert_called_once()
        self.manager.adb_connect.assert_called_once()
        self.manager.quiesce_owned_container.assert_called_once()
        self.assertEqual(self.executor.run.call_count, 3)

    def test_native_component_retry_must_precede_component_checkpoint(self):
        self.interrupted('component_deploy_failed')
        with patch('time.sleep'):
            reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 3)
        self.manager.adb_disconnect.assert_not_called()
        self.manager.quiesce_owned_container.assert_called_once()

    def test_never_replay_completed_component_deployment(self):
        self.interrupted('component_deploy_failed', 'components_deployed')
        with self.assertRaisesRegex(RuntimeError, '^control_unavailable_component_deploy_failed$'):
            reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 2)

    def test_rootd_bootstrap_retry_is_bounded_even_if_unavailability_persists(self):
        self.interrupted('rootd_unavailable', 'components_deployed')
        error = dict(ok=False, error='rootd_unavailable')
        self.executor.run.side_effect = [
            self.case.preview, error, dict(error, resumed=True), dict(error, resumed=True)]
        self.executor.journal.exists.side_effect = [False, True, True]
        with self.assertRaisesRegex(RuntimeError, '^control_unavailable_rootd_unavailable$'):
            reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 4)
        self.manager.start_owned_container.assert_called_once()
        self.case.tun.assert_not_called()

    def test_rootd_authentication_and_ownership_errors_do_not_retry(self):
        self.guest.guard()
        for error in ('rootd_auth_failed', 'rootd_resource_conflict', 'daemon_token_unavailable',
                      'rootd_authentication_failed', 'legacy_token_state_invalid'):
            with self.subTest(error=error):
                self.interrupted(error)
                self.executor.run.reset_mock()
                with self.assertRaisesRegex(RuntimeError, '^control_unavailable_' + error + '$'):
                    reboot.__globals__['_converge'](self.guest, self.case.current, float('inf'), None)
                self.assertEqual(self.executor.run.call_count, 2)

    def test_rootd_error_after_control_is_not_a_bootstrap_retry(self):
        self.interrupted('rootd_unavailable', 'camera_converged')
        with self.assertRaisesRegex(RuntimeError, '^control_unavailable_rootd_unavailable$'):
            reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 2)

    def test_replaced_start_during_rootd_retry_never_resumes(self):
        self.interrupted('rootd_unavailable')
        with patch('time.sleep', side_effect=lambda _: self.case.current['State'].update(StartedAt='newer')):
            with self.assertRaisesRegex(RuntimeError, 'container_changed'):
                reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 2)

    def test_rootd_retry_cannot_adopt_another_checkpoint(self):
        journal = self.interrupted('rootd_unavailable')
        self.executor.journal.load.side_effect = [journal, dict(journal, phase='camera_converged')]
        with self.assertRaisesRegex(RuntimeError, 'unconfirmed_recovery'):
            reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 2)

    def test_changed_journal_or_seed_operation_is_not_resumed(self):
        self.interrupted('daemon_unreachable', 'graphics_ready')['seedContainerId'] = '2' * 64
        with self.assertRaisesRegex(RuntimeError, 'unconfirmed_recovery'):
            reboot(self.guest)
        self.manager.adb_wait.assert_not_called()

    def test_worker_started_during_convergence_blocks_resume(self):
        self.interrupted('daemon_unreachable', 'camera_converged')

        def claim(*, dry_run=False, **kwargs):
            if dry_run:
                return self.case.preview
            self.case.worker.returncode, self.case.worker.stdout = 0, 'active'
            return dict(ok=False, error='daemon_unreachable')

        self.executor.run.side_effect = claim
        with self.assertRaisesRegex(RuntimeError, 'worker_busy'):
            reboot(self.guest)
        self.manager.adb_wait.assert_not_called()

    def test_stale_live_package_probe_requires_full_proof_after_reconnect(self):
        self.interrupted('daemon_unreachable', 'camera_converged')
        m = self.manager
        prior = dict(ok=True, match='daemon-only', containerImageSha256=helpers['IMAGE'],
                     desiredImageSha256='sha256:' + '3' * 64)
        stale = dict(prior, ok=False, error='daemon_live_identity_unavailable')
        m._container_effective_image_identity.side_effect = lambda record: (
            prior if record is self.case.current and not m.quiesce_owned_container.called else stale)
        m.adb.side_effect = [ready, offline]
        m.adb_disconnect.return_value = dict(ok=True)
        m.adb_connect.return_value = dict(ok=True)
        with self.assertRaisesRegex(RuntimeError, 'runtime_mismatch'):
            reboot(self.guest)
        m.adb_disconnect.assert_called_once()
        self.assertEqual(self.executor.run.call_count, 2)
        self.case.tun.assert_not_called()

    def test_lease_observation_may_recover_but_may_not_change_boot(self):
        m = self.manager
        unavailable = dict(ok=False, error='daemon_live_identity_unavailable')

        def changed(record):
            self.case.current = dict(record, State=dict(record['State'], StartedAt='moved'))
            return unavailable

        m._container_effective_image_identity.side_effect = changed
        self.case.assert_refused('container_changed')

    def test_transient_lease_failure_is_rechecked_before_shutdown(self):
        self.manager._container_matches_lease.side_effect = [False, True]
        reboot(self.guest)
        self.assertEqual(self.manager._container_matches_lease.call_count, 2)
        self.manager.quiesce_owned_container.assert_called_once()

    def test_google_gate_runs_on_the_scoped_manager_after_forward(self):
        self.interrupted('google_services_runtime_not_ready', 'camera_converged')

        def check(require_runtime):
            self.assertTrue(require_runtime)
            self.assertEqual(self.manager.forward_daemon_port.call_count, 2)
            return dict(ok=True)

        self.executor.manager.google_services_status.side_effect = check
        reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 3)

    def test_persistent_google_failure_preserves_the_native_reason(self):
        self.interrupted('google_services_runtime_not_ready', 'camera_converged')
        self.executor.manager.google_services_status.return_value = dict(ok=False)
        with self.assertRaisesRegex(RuntimeError, 'control_unavailable_google_services_runtime_not_ready'):
            reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 2)

    def test_proxy_resume_uses_same_executor_and_plan_without_renewing_adb(self):
        self.proxy_interrupted()
        reboot(self.guest)
        self.case.helpers['_executor'].assert_called_once()
        self.assertEqual(self.executor.run.call_count, 3)
        self.assertEqual(self.executor.run.call_args_list[1], self.executor.run.call_args_list[2])
        self.executor.manager.google_services_status.assert_not_called()
        self.manager.adb_disconnect.assert_not_called()
        self.manager.adb_connect.assert_not_called()
        self.manager.adb_wait.assert_not_called()
        self.manager.forward_daemon_port.assert_called_once_with(timeout=15)
        self.manager.start_owned_container.assert_called_once()
        self.manager.quiesce_owned_container.assert_called_once()
        self.manager.status.assert_called_once()
        self.case.tun.assert_called_once()

    def test_persistent_proxy_failure_stops_after_one_resume(self):
        _, failure = self.proxy_interrupted()
        self.executor.journal.exists.side_effect = [False, True, True]
        self.executor.run.side_effect = [self.case.preview, failure, dict(failure, resumed=True)]
        with self.assertRaisesRegex(RuntimeError, '^control_unavailable_proxy_ipv_six$'):
            reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 3)
        self.manager.start_owned_container.assert_called_once()
        self.manager.quiesce_owned_container.assert_called_once()
        self.manager.adb_wait.assert_not_called()
        self.manager.status.assert_not_called()
        self.case.tun.assert_not_called()

    def test_proxy_resume_must_confirm_continuation_of_the_existing_run(self):
        _, failure = self.proxy_interrupted()
        self.executor.run.side_effect = [self.case.preview, failure, dict(ok=True, resumed=False)]
        with self.assertRaisesRegex(RuntimeError, '^unconfirmed_recovery$'):
            reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 3)
        self.manager.status.assert_not_called()
        self.case.tun.assert_not_called()

    def test_proxy_retry_requires_exact_diagnostic_and_pending_reconciliation(self):
        self.guest.guard()
        diagnostic = dict(phase='proxy_converged', code='ipv6_unsupported')
        for result, checkpoint in (
                (dict(diagnostics=None), {}),
                (dict(diagnostics=[diagnostic, diagnostic]), {}),
                (dict(diagnostics=[dict(diagnostic, phase='accepted')]), {}),
                (dict(diagnostics=[dict(diagnostic, code='other')]), {}),
                ({}, dict(phase='google_converged')),
                ({}, dict(operationId='')),
                ({}, dict(operationId='   ')),
                ({}, dict(operationId=1)),
                ({}, dict(proxyQuarantined=False)),
                ({}, dict(liveResolution=None)),
                ({}, dict(liveResolution='invalid')),
                ({}, dict(liveResolution=dict(componentActions=['invalid']))),
                ({}, dict(liveResolution=dict(componentActions=dict(google='reconcile', proxy='reconcile')))),
                ({}, dict(liveResolution=dict(componentActions=dict(google='reuse', proxy='reuse'))))):
            with self.subTest(result=result, checkpoint=checkpoint):
                journal, failure = self.proxy_interrupted()
                failure.update(result)
                journal.update(checkpoint)
                with self.assertRaisesRegex(RuntimeError, '^control_unavailable_proxy_ipv_six$'):
                    reboot.__globals__['_converge'](self.guest, self.case.current, float('inf'), None)
                self.assertEqual(self.executor.run.call_count, 2)
        self.manager.status.assert_not_called()
        self.manager.adb_wait.assert_not_called()

    def test_proxy_resume_rejects_replaced_journal_during_wait(self):
        self.guest.guard()
        for change in (dict(operationId='2' * 32), dict(proxyGeneration=8),
                       dict(planDigest='3' * 64), dict(phase='proxy_converged')):
            with self.subTest(change=change):
                journal, _ = self.proxy_interrupted()

                def replace_checkpoint(_):
                    self.executor.journal.load.return_value = dict(journal, **change)

                with patch('time.sleep', side_effect=replace_checkpoint):
                    with self.assertRaisesRegex(RuntimeError, '^unconfirmed_recovery$'):
                        reboot.__globals__['_converge'](self.guest, self.case.current, float('inf'), None)
                self.assertEqual(self.executor.run.call_count, 2)
        self.manager.status.assert_not_called()

    def test_proxy_resume_rechecks_remaining_budget_after_wait(self):
        self.proxy_interrupted()
        self.guest.start_deadline = 123
        now = 0

        def advance(seconds):
            nonlocal now
            now += seconds

        with patch('time.monotonic', side_effect=lambda: now), patch('time.sleep', side_effect=advance):
            with self.assertRaisesRegex(RuntimeError, '^start_budget_exhausted$'):
                reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 2)
        self.case.tun.assert_not_called()

    def test_proxy_resume_requires_same_boot_and_live_lease(self):
        self.guest.guard()
        for reason in ('container_changed', 'runtime_mismatch'):
            with self.subTest(reason=reason):
                self.proxy_interrupted()

                def change_runtime(_):
                    if reason == 'container_changed':
                        self.case.current['State']['StartedAt'] = 'another'
                    else:
                        self.manager._container_matches_lease.return_value = False

                with patch('time.sleep', side_effect=change_runtime):
                    with self.assertRaisesRegex(RuntimeError, reason):
                        reboot.__globals__['_converge'](self.guest, self.case.current, float('inf'), None)
                self.assertEqual(self.executor.run.call_count, 2)
        self.manager.status.assert_not_called()

    def test_native_error_text_is_not_included_in_the_panel(self):
        self.interrupted('unexpected message /path?details')
        with self.assertRaisesRegex(RuntimeError, '^control_unavailable$'):
            reboot(self.guest)

    def test_two_different_transport_failures_resume_without_another_shutdown(self):
        self.interrupted('control_ready_timeout')
        self.executor.journal.exists.side_effect = [False, True, True, False]
        self.executor.run.side_effect = [
            self.case.preview, dict(ok=False, error='control_ready_timeout'),
            dict(ok=False, resumed=True, error='daemon_unreachable'), dict(ok=True, resumed=True)]
        reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 4)
        self.manager.start_owned_container.assert_called_once()
        self.manager.quiesce_owned_container.assert_called_once()

    def test_final_health_transport_is_reverified(self):
        health = self.manager.daemon_client.return_value.health
        health.side_effect = [dict(ok=False, error='daemon_unreachable'), dict(ok=True)]
        reboot(self.guest)
        self.assertEqual(health.call_count, 2)
        self.manager.quiesce_owned_container.assert_called_once()

    def test_budget_does_not_permit_another_late_resume(self):
        self.interrupted('daemon_unreachable')
        with patch('time.monotonic', side_effect=lambda: 1190 if self.executor.run.call_count >= 2 else 0):
            with self.assertRaisesRegex(RuntimeError, 'start_budget_exhausted'):
                reboot(self.guest)
        self.assertEqual(self.executor.run.call_count, 2)


class LateInput(unittest.TestCase):
    def test_separate_late_log_buffers_are_correlated_by_distinct_pid(self):
        case = helpers['InputRecoveryTests']()
        self.addCleanup(case.doCleanups)
        case.setUp()
        polls = 0

        def android(*args):
            nonlocal polls
            if args == case.LOGS:
                polls += 1
                return case.CRASH.format(31 if polls <= 18 else 32)
            return case.android(*args)

        case.guest.android = android
        case.booted(case.guest, repair_input=True)
        self.assertEqual(polls, 19)
        self.assertEqual(case.calls.count(case.RESTART), 1)


if __name__ == '__main__':
    unittest.main()
