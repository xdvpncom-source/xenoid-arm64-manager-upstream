"""Offline checks for manual Start on an assigned official Android runtime."""
from contextlib import ExitStack
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, Mock, call, patch


ROOT = Path(__file__).resolve().parents[1]
Android = runpy.run_path(str(ROOT / 'addons/start-readiness/device.py'))['Android']
reboot_owned = runpy.run_path(str(ROOT / 'control/official_start.py'))['reboot_owned']
CID = 'a' * 64
IMAGE = 'sha256:' + 'b' * 64
INPUT = 'c' * 64
BOOT_INPUT = 'd' * 64
STAGE_FAILURE = dict(ok=False, containerId=CID, error='statfs_fsid_stage_failed')
VERIFY_FAILURE = dict(ok=False, containerId=CID, alreadyRunning=False, error='statfs_fsid_verify_failed')
RESUMED = dict(ok=True, containerId=CID, alreadyRunning=True)
SHELL_READY = dict(ok=True, stdout='1\n')
SHELL_OFFLINE = dict(ok=False, stdout='')


class OwnedRestartTests(unittest.TestCase):
    def setUp(self):
        # Limit the native API to in-place operations. No up, recreate or delete.
        m = self.manager = Mock(spec_set=[
            'adb', 'adb_disconnect', 'adb_connect', '_container_effective_image_identity',
            '_ensure_initial_boot_ui_defaults',
            'context', 'adb_wait', 'forward_daemon_port', '_owned_container_record', '_container_matches_lease',
            '_inspect_docker_object', '_userspace_runtime_epoch', 'quiesce_owned_container',
            'start_owned_container', 'status', 'daemon_client',
        ])
        m.context = SimpleNamespace(instance_id='e' * 32, resource_tag='phone-tag',
                                    state_root=Path('/synthetic'))
        binding = dict(instance_id=m.context.instance_id, resource_tag=m.context.resource_tag,
                       container_id=CID)
        self.guest = Android(m, dict(binding=binding, device_id=42, user='0'))
        self.current = dict(Id=CID, Image=IMAGE, State=dict(Running=True, Pid=101, StartedAt='old'))
        self.after = dict(Id=CID, Image=IMAGE, State=dict(Running=True, Pid=202, StartedAt='new'))
        m._owned_container_record.side_effect = lambda timeout: (self.current, None)
        m._container_matches_lease.return_value = True
        m._container_effective_image_identity.return_value = dict(ok=True, match='exact',
                                                                   containerImageSha256=IMAGE)
        m._ensure_initial_boot_ui_defaults.return_value = dict(ok=True)
        labels = {'dev.xenoid.runtime_schema': '1', 'dev.xenoid.runtime_input_sha256': INPUT,
                  'dev.xenoid.runtime_boot_input_sha256': BOOT_INPUT}
        m._inspect_docker_object.return_value = (dict(Id=IMAGE, Config=dict(Labels=labels)), None)
        m._userspace_runtime_epoch.side_effect = ['first', 'second']
        m.quiesce_owned_container.return_value = dict(ok=True, stopped=True, preserved=True, containerId=CID)
        self.starts = [(self.after, dict(ok=True, containerId=CID))]

        def start(**kwargs):
            self.current, result = self.starts.pop(0)
            return result

        m.start_owned_container.side_effect = start
        m.adb.return_value = SHELL_READY
        m.adb_wait.return_value = dict(ok=True)
        m.forward_daemon_port.return_value = dict(ok=True)
        m.status.return_value = dict(ok=True, running=True, containerContractMatches=True,
                                     recommendedAction='no-op', driftReasons=[], pendingJournalPhase=None)
        m.daemon_client.return_value.health.return_value = dict(ok=True)
        self.plan = dict(resolution='complete', imageAction='reuse-selected', runtimeAction='restart',
                         protectionAction='reuse', bootSeedAction='none', recreateReasons=[])
        self.preview = dict(ok=True, resumed=False, plan=self.plan)
        self.result = dict(ok=True)
        self.executor = Mock(spec_set=['run', 'journal', 'manager'])
        self.executor.journal.exists.return_value = False
        self.executor.run.side_effect = [self.preview, self.result]

        self.replies = {
            ('dumpsys', 'activity', 'activities'): 'topResumedActivity=launcher/.Home',
            ('dumpsys', 'window', 'windows'): 'mCurrentFocus=launcher/.Home',
            ('getprop', 'sys.boot_completed'): '1',
            ('pm', 'list', 'packages', '--user', '0', 'android'): 'package:android',
            ('cmd', 'package', 'path', '--user', '0', 'com.android.permissioncontroller'):
                'package:/apex/com.android.permission/app/PermissionController.apk',
        }
        self.guest.android = lambda *args: self.replies[args]
        self.worker = SimpleNamespace(returncode=3, stdout='inactive')
        self.tun = Mock(return_value=dict(ok=True))
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.helpers = dict(_prerequisites=lambda: self.tun, _executor=Mock(return_value=self.executor))
        stack.enter_context(patch.dict(reboot_owned.__globals__, self.helpers))
        stack.enter_context(patch('os.path.lexists', return_value=False))
        stack.enter_context(patch('time.sleep'))
        stack.enter_context(patch('subprocess.run', side_effect=self.worker_status))

    def worker_status(self, command, **kwargs):
        self.assertEqual(command, ['systemctl', 'is-active', 'xenoid-panel-script@42.service'])
        return self.worker

    def assert_refused(self, reason):
        with self.assertRaisesRegex(RuntimeError, reason):
            reboot_owned(self.guest)
        self.manager.quiesce_owned_container.assert_not_called()
        self.manager.start_owned_container.assert_not_called()

    def test_changed_owner_blocks_shutdown(self):
        self.manager.context.instance_id = 'f' * 32
        self.assert_refused('ownership_changed')

    def test_wrong_lease_blocks_shutdown(self):
        self.manager._container_matches_lease.return_value = False
        self.assert_refused('runtime_mismatch')

    def test_active_worker_blocks_shutdown(self):
        self.worker.returncode, self.worker.stdout = 0, 'active'
        self.assert_refused('worker_busy')

    def test_security_prompt_blocks_shutdown(self):
        self.replies['dumpsys', 'window', 'windows'] = 'mCurrentFocus=com.android.vpndialogs/.Confirm'
        self.assert_refused('security_prompt')

    def test_unconfirmed_preservation_blocks_start(self):
        self.manager.quiesce_owned_container.return_value['preserved'] = False
        with self.assertRaisesRegex(RuntimeError, 'stop_unconfirmed'):
            reboot_owned(self.guest)
        self.manager.start_owned_container.assert_not_called()

    def test_failed_start_is_not_retried_or_reconciled(self):
        self.starts = [(self.after, dict(ok=False, containerId=CID, error='other_failure'))]
        with self.assertRaisesRegex(RuntimeError, 'restart_unconfirmed'):
            reboot_owned(self.guest)
        self.manager.start_owned_container.assert_called_once()
        self.executor.run.assert_not_called()
        self.tun.assert_not_called()

    def test_staging_failure_resumes_same_boot_once_without_another_shutdown(self):
        self.plan['runtimeAction'] = 'reuse'
        self.starts = [(self.after, STAGE_FAILURE), (self.after, RESUMED)]
        reboot_owned(self.guest)
        self.manager.quiesce_owned_container.assert_called_once_with(expected_container_id=CID)
        first, second = self.manager.start_owned_container.call_args_list
        self.assertEqual(second, first)
        self.tun.assert_called_once()

    def test_verify_failure_rechecks_full_native_contract_on_the_same_boot(self):
        self.starts = [(self.after, VERIFY_FAILURE), (self.after, RESUMED)]
        reboot_owned(self.guest)
        m = self.manager
        m.quiesce_owned_container.assert_called_once_with(expected_container_id=CID)
        start = call.start_owned_container(
            wait=True, expected_container_id=CID, expected_image_id=IMAGE,
            expected_image_input_sha256=INPUT, expected_image_boot_input_sha256=BOOT_INPUT)
        calls = [c for c in m.method_calls if c[0] in ('start_owned_container', '_ensure_initial_boot_ui_defaults')]
        self.assertEqual(calls, [start, call._ensure_initial_boot_ui_defaults(CID, timeout=30), start])
        self.assertEqual(self.guest.pid, self.after['State']['Pid'])
        self.executor.run.assert_called_with(plan=self.plan, skip_build=True)
        self.tun.assert_called_once()
        m.daemon_client.return_value.health.assert_called_once()

    def test_verify_failure_on_older_native_still_requires_second_native_start(self):
        del self.manager._ensure_initial_boot_ui_defaults
        self.starts = [(self.after, VERIFY_FAILURE), (self.after, RESUMED)]
        reboot_owned(self.guest)
        first, second = self.manager.start_owned_container.call_args_list
        self.assertEqual(first, second)
        self.manager.quiesce_owned_container.assert_called_once()
        self.tun.assert_called_once()

    def assert_verify_rejected(self, reason, starts=1):
        with self.assertRaisesRegex(RuntimeError, reason):
            reboot_owned(self.guest)
        self.manager.quiesce_owned_container.assert_called_once_with(expected_container_id=CID)
        self.assertEqual(self.manager.start_owned_container.call_count, starts)
        self.executor.run.assert_not_called()
        self.tun.assert_not_called()

    def test_verify_failure_needs_android_ready_before_retry(self):
        self.starts = [(self.after, VERIFY_FAILURE)]
        self.replies['cmd', 'package', 'path', '--user', '0', 'com.android.permissioncontroller'] = ''
        self.assert_verify_rejected('boot_not_ready')
        self.manager._ensure_initial_boot_ui_defaults.assert_not_called()

    def test_verify_failure_stops_if_initial_ui_defaults_fail(self):
        self.starts = [(self.after, VERIFY_FAILURE)]
        self.manager._ensure_initial_boot_ui_defaults.return_value = dict(ok=False)
        self.assert_verify_rejected('boot_ui_defaults_unavailable')

    def test_verify_failure_does_not_extend_start_budget(self):
        self.starts = [(self.after, VERIFY_FAILURE)]
        self.guest.start_deadline = 1330
        with patch('time.monotonic', return_value=1000):
            self.assert_verify_rejected('start_budget_exhausted')

    def test_verify_failure_on_old_boot_is_never_retried(self):
        self.starts = [(self.current, VERIFY_FAILURE)]
        self.assert_verify_rejected('container_changed')
        self.manager._ensure_initial_boot_ui_defaults.assert_not_called()

    def test_verify_failure_rechecks_boot_after_waiting_for_ui_defaults(self):
        def finish_defaults(cid, timeout):
            self.current['State']['StartedAt'] = 'another-boot'
            return dict(ok=True)

        self.starts = [(self.after, VERIFY_FAILURE)]
        self.manager._ensure_initial_boot_ui_defaults.side_effect = finish_defaults
        self.assert_verify_rejected('container_changed')

    def test_verify_failure_cannot_resume_after_lease_change(self):
        self.starts = [(self.after, VERIFY_FAILURE)]
        self.manager._container_matches_lease.side_effect = lambda record, **kwargs: record is not self.after
        self.assert_verify_rejected('runtime_mismatch')

    def test_verify_retry_rejects_replaced_boot_despite_same_pid(self):
        replacement = dict(self.after, State=dict(self.after['State'], StartedAt='again'))
        self.starts = [(self.after, VERIFY_FAILURE), (replacement, RESUMED)]
        self.assert_verify_rejected('container_changed', starts=2)

    def test_verify_retry_rejects_another_cold_start(self):
        self.starts = [(self.after, VERIFY_FAILURE), (self.after, dict(RESUMED, alreadyRunning=False))]
        self.assert_verify_rejected('restart_unconfirmed', starts=2)

    def test_persistent_verify_failure_stops_after_one_native_recheck(self):
        self.starts = [(self.after, VERIFY_FAILURE), (self.after, dict(VERIFY_FAILURE, alreadyRunning=True))]
        self.assert_verify_rejected('restart_unconfirmed_statfs_fsid_verify_failed', starts=2)
        self.manager._ensure_initial_boot_ui_defaults.assert_called_once_with(CID, timeout=30)

    def test_offline_after_boot_reattaches_without_stopping_the_device_again(self):
        self.starts = [(self.after, dict(STAGE_FAILURE, error='daemon_transport_timeout')),
                       (self.after, RESUMED)]
        reboot_owned(self.guest)
        self.manager.quiesce_owned_container.assert_called_once()
        self.assertEqual(self.manager.start_owned_container.call_count, 2)
        self.tun.assert_called_once()

    def test_confirmed_boot_timeout_allows_input_repair_only_before_single_retry(self):
        timeout = dict(STAGE_FAILURE, error='runtime_boot_timeout')
        self.starts = [(self.after, timeout), (self.after, RESUMED)]
        booted = Mock(wraps=reboot_owned.__globals__['_booted'])
        with patch.dict(reboot_owned.__globals__, _booted=booted):
            reboot_owned(self.guest)
        self.assertEqual(booted.call_args_list[0], call(self.guest, repair_input=True))
        self.assertFalse(any(c.kwargs.get('repair_input') for c in booted.call_args_list[1:]))
        self.manager.quiesce_owned_container.assert_called_once_with(expected_container_id=CID)
        first, second = self.manager.start_owned_container.call_args_list
        self.assertEqual(first, second)
        self.assertEqual(self.guest.pid, self.after['State']['Pid'])
        self.tun.assert_called_once()

    def test_timeout_from_another_container_cannot_trigger_repair(self):
        self.starts = [(self.after, dict(STAGE_FAILURE, error='runtime_boot_timeout', containerId='f' * 64))]
        booted = Mock()
        with patch.dict(reboot_owned.__globals__, _booted=booted):
            with self.assertRaisesRegex(RuntimeError, 'restart_unconfirmed'):
                reboot_owned(self.guest)
        booted.assert_not_called()
        self.manager.start_owned_container.assert_called_once()

    def test_staging_failure_waits_for_android_before_resuming(self):
        self.starts = [(self.after, STAGE_FAILURE)]
        self.replies['pm', 'list', 'packages', '--user', '0', 'android'] = ''
        with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
            reboot_owned(self.guest)
        self.manager.start_owned_container.assert_called_once()

    def test_staging_failure_does_not_retry_a_stopped_container(self):
        self.after['State']['Running'] = False
        self.starts = [(self.after, STAGE_FAILURE)]
        with self.assertRaisesRegex(RuntimeError, 'container_changed'):
            reboot_owned(self.guest)
        self.manager.start_owned_container.assert_called_once()

    def test_continuation_requires_confirmation_of_already_running_container(self):
        self.starts.insert(0, (self.after, STAGE_FAILURE))
        with self.assertRaisesRegex(RuntimeError, 'restart_unconfirmed'):
            reboot_owned(self.guest)
        self.executor.run.assert_not_called()

    def test_repeated_staging_failure_stops_after_one_continuation(self):
        self.starts = [(self.after, STAGE_FAILURE), (self.after, STAGE_FAILURE)]
        with self.assertRaisesRegex(RuntimeError, 'restart_unconfirmed'):
            reboot_owned(self.guest)
        self.assertEqual(self.manager.start_owned_container.call_count, 2)
        self.tun.assert_not_called()

    def assert_continuation_rejected(self, **change):
        other = dict(self.after, State=dict(self.after['State'], **change))
        self.starts = [(self.after, STAGE_FAILURE), (other, RESUMED)]
        with self.assertRaisesRegex(RuntimeError, 'container_changed'):
            reboot_owned(self.guest)
        self.executor.run.assert_not_called()

    def test_continuation_rejects_pid_change(self):
        self.assert_continuation_rejected(Pid=303)

    def test_continuation_rejects_another_boot_even_with_reused_pid(self):
        self.assert_continuation_rejected(StartedAt='different')

    def test_replacement_after_apparent_success_is_rejected(self):
        self.after['Id'] = 'f' * 64
        with self.assertRaisesRegex(RuntimeError, 'container_changed'):
            reboot_owned(self.guest)
        self.tun.assert_not_called()

    def test_new_pid_alone_does_not_confirm_restart(self):
        self.after['State']['StartedAt'] = self.current['State']['StartedAt']
        with self.assertRaisesRegex(RuntimeError, 'container_changed'):
            reboot_owned(self.guest)
        self.tun.assert_not_called()

    def test_unchanged_android_epoch_is_rejected(self):
        self.manager._userspace_runtime_epoch.side_effect = ['same', 'same']
        with self.assertRaisesRegex(RuntimeError, 'epoch_unchanged'):
            reboot_owned(self.guest)
        self.tun.assert_not_called()

    def test_boot_completed_without_permission_controller_is_not_ready(self):
        self.replies['cmd', 'package', 'path', '--user', '0', 'com.android.permissioncontroller'] = ''
        with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
            reboot_owned(self.guest)
        self.tun.assert_not_called()

    def test_pending_journal_prevents_convergence(self):
        self.executor.journal.exists.return_value = True
        with self.assertRaisesRegex(RuntimeError, 'pending_maintenance'):
            reboot_owned(self.guest)
        self.executor.run.assert_not_called()

    def assert_preview_rejected(self, **changes):
        self.plan.update(changes)
        with self.assertRaisesRegex(RuntimeError, 'unsafe_recovery_plan'):
            reboot_owned(self.guest)
        self.executor.run.assert_called_once_with(dry_run=True, skip_build=True)
        self.tun.assert_not_called()

    def test_cannot_resume_unrelated_convergence(self):
        self.preview['resumed'] = True
        self.assert_preview_rejected()

    def test_recreate_action_is_never_executed(self):
        self.assert_preview_rejected(runtimeAction='recreate')

    def test_restart_with_recreate_reasons_is_rejected(self):
        self.assert_preview_rejected(recreateReasons=['image_changed'])

    def test_image_build_is_never_executed(self):
        self.assert_preview_rejected(imageAction='build')

    def test_boot_seed_change_is_never_executed(self):
        self.assert_preview_rejected(bootSeedAction='replace')

    def test_failed_convergence_blocks_network_setup(self):
        self.result['ok'] = False
        with self.assertRaisesRegex(RuntimeError, 'control_unavailable'):
            reboot_owned(self.guest)
        self.manager.status.assert_not_called()
        self.tun.assert_not_called()

    def test_failed_reconnect_stops_before_convergence(self):
        self.manager.adb.return_value = SHELL_OFFLINE
        self.manager.adb_disconnect.return_value = dict(ok=True)
        self.manager.adb_connect.return_value = dict(ok=False)
        with self.assertRaisesRegex(RuntimeError, 'transport_unavailable'):
            reboot_owned(self.guest)
        self.assertEqual(self.manager.adb_connect.call_count, 3)
        self.executor.run.assert_not_called()
        self.tun.assert_not_called()

    def configure_interrupted_boot(self):
        self.plan['planDigest'] = '7' * 64
        self.executor.run.side_effect = [self.preview, dict(ok=False, error='bootstrap_timeout'),
                                         dict(ok=True, resumed=True)]
        self.executor.journal.exists.side_effect = [False, True, False]
        self.executor.journal.load.return_value = dict(
            instanceId=self.manager.context.instance_id, oldContainerId=CID,
            planDigest=self.plan['planDigest'], phase='live_resolved', completed=['runtime_started'])
        self.manager.adb_wait.return_value = dict(ok=True)
        self.manager.forward_daemon_port.return_value = dict(ok=True)

    def test_resume_only_transport_on_same_started_runtime(self):
        self.configure_interrupted_boot()
        reboot_owned(self.guest)
        self.manager.quiesce_owned_container.assert_called_once()
        self.manager.start_owned_container.assert_called_once()
        self.assertEqual(self.manager.forward_daemon_port.call_count, 2)
        self.assertEqual(self.executor.run.call_count, 3)

    def test_stale_adb_after_quarantine_reconnects_target_before_resume(self):
        self.configure_interrupted_boot()
        self.manager.adb.side_effect = [SHELL_READY, SHELL_OFFLINE]
        self.manager.adb_disconnect.return_value = dict(ok=True)
        self.manager.adb_connect.return_value = dict(ok=True)
        reboot_owned(self.guest)
        self.manager.adb_disconnect.assert_called_once_with()
        self.manager.adb_connect.assert_called_once_with()
        self.assertEqual(self.manager.forward_daemon_port.call_count, 2)
        self.assertEqual(self.executor.run.call_count, 3)

    def test_replaced_journal_during_stale_shell_probe_blocks_reconnect(self):
        self.configure_interrupted_boot()
        original = self.executor.journal.load.return_value
        self.executor.journal.load.side_effect = [original, dict(original, planDigest='other')]
        self.manager.adb.side_effect = [SHELL_READY, SHELL_OFFLINE]
        with self.assertRaisesRegex(RuntimeError, 'unconfirmed_recovery'):
            reboot_owned(self.guest)
        self.manager.adb_disconnect.assert_not_called()
        self.manager.forward_daemon_port.assert_called_once_with(timeout=15)  # preflight only

    def test_wrong_journal_prevents_transport_repair(self):
        self.configure_interrupted_boot()
        self.executor.journal.load.return_value['oldContainerId'] = '9' * 64
        with self.assertRaisesRegex(RuntimeError, 'unconfirmed_recovery'):
            reboot_owned(self.guest)
        self.manager.adb_wait.assert_not_called()

    def test_healthy_shell_does_not_retry_google_failure(self):
        self.configure_interrupted_boot()
        self.executor.run.side_effect = [self.preview, dict(ok=False, error='google_services_runtime_not_ready')]
        with self.assertRaisesRegex(RuntimeError, 'control_unavailable'):
            reboot_owned(self.guest)
        self.manager.adb_disconnect.assert_not_called()
        self.manager.forward_daemon_port.assert_called_once_with(timeout=15)  # preflight only
        self.assertEqual(self.executor.run.call_count, 2)

    def test_protection_maintenance_cannot_quiesce_the_guest_again(self):
        self.assert_preview_rejected(protectionAction='maintenance')

    def test_proxy_timeout_resumes_only_the_same_boot(self):
        self.configure_interrupted_boot()
        self.executor.journal.load.return_value['phase'] = 'google_converged'
        self.executor.run.side_effect = [self.preview, dict(ok=False, error='proxy_converged_timeout'),
                                         dict(ok=True, resumed=True)]
        reboot_owned(self.guest)
        self.manager.quiesce_owned_container.assert_called_once()
        self.assertEqual(self.executor.run.call_count, 3)

    def test_repair_does_not_repeat_a_failed_convergence(self):
        self.configure_interrupted_boot()
        self.executor.run.side_effect = [self.preview, dict(ok=False, error='control_ready_timeout'),
                                         dict(ok=False, resumed=True)]
        with self.assertRaisesRegex(RuntimeError, 'control_unavailable'):
            reboot_owned(self.guest)
        self.assertEqual(self.executor.run.call_count, 3)

    def test_remaining_journal_after_success_is_rejected(self):
        self.executor.journal.exists.side_effect = [False, True]
        with self.assertRaisesRegex(RuntimeError, 'control_unavailable'):
            reboot_owned(self.guest)
        self.tun.assert_not_called()

    def test_execution_must_not_start_another_boot(self):
        def execute(*, dry_run=False, **kwargs):
            if dry_run:
                return self.preview
            self.current['State']['StartedAt'] = 'another-boot'
            return self.result

        self.executor.run.side_effect = execute
        with self.assertRaisesRegex(RuntimeError, 'container_changed'):
            reboot_owned(self.guest)
        self.tun.assert_not_called()

    def test_noop_status_with_stale_control_plane_is_not_ready(self):
        self.manager.status.return_value['driftReasons'] = ['control_plane_restart_required']
        with self.assertRaisesRegex(RuntimeError, 'official_runtime_not_ready'):
            reboot_owned(self.guest)
        self.tun.assert_not_called()

    def test_status_still_requiring_restart_is_not_ready(self):
        self.manager.status.return_value['recommendedAction'] = 'restart'
        with self.assertRaisesRegex(RuntimeError, 'official_runtime_not_ready'):
            reboot_owned(self.guest)
        self.tun.assert_not_called()

    def test_tun_failure_prevents_final_health_check(self):
        self.tun.return_value = dict(ok=False)
        with self.assertRaisesRegex(RuntimeError, 'tun_unavailable'):
            reboot_owned(self.guest)
        self.manager.daemon_client.assert_not_called()

    def test_injected_reboot_requires_final_daemon_health(self):
        render = runpy.run_path(str(ROOT / 'control/install_upstream_panel.py'))['official_readiness']
        controller, device = {}, {'__name__': 'manual_start'}
        with patch.dict(sys.modules, apks=Mock(), storage=Mock()):
            exec(render(), controller)
        exec(controller['DEVICE_SOURCE'], device)
        device.update(self.helpers)
        guest = device['Android'](self.manager, self.guest.req)
        guest.android = self.guest.android
        self.manager.daemon_client.return_value.health.return_value = dict(ok=False)
        with self.assertRaisesRegex(RuntimeError, 'daemon_unavailable'):
            guest.reboot()
        self.tun.assert_called_once()

    def test_preserves_assignment_pins_new_pid_and_restores_network(self):
        reboot_owned(self.guest)
        m = self.manager
        m.quiesce_owned_container.assert_called_once_with(expected_container_id=CID)
        m.start_owned_container.assert_called_once_with(
            wait=True, expected_container_id=CID, expected_image_id=IMAGE,
            expected_image_input_sha256=INPUT, expected_image_boot_input_sha256=BOOT_INPUT)
        self.assertEqual(self.guest.pid, 202)
        m.adb.assert_called_once_with(['shell', 'getprop', 'sys.boot_completed'], timeout=5)
        m.adb_disconnect.assert_not_called()
        self.tun.assert_called_once_with('42', dict(
            instance=dict(instanceName='phone-42', resourceTag=m.context.resource_tag),
            runtimeIdentity=dict(containerId=CID, instanceId=m.context.instance_id, imageId=IMAGE)))
        self.helpers['_executor'].assert_called_once_with(m, ANY)
        self.assertEqual(self.executor.run.call_args_list, [
            call(dry_run=True, skip_build=True), call(plan=self.plan, skip_build=True)])
        m.status.assert_called_once_with()
        m.daemon_client.return_value.health.assert_called_once()


class TransportTests(unittest.TestCase):
    PROBE = call.adb(['shell', 'getprop', 'sys.boot_completed'], timeout=5)

    def setUp(self):
        m = self.manager = Mock(spec_set=['adb', 'adb_target', 'adb_disconnect', 'adb_connect', 'forward_daemon_port'])
        m.adb_target = '127.0.0.1:4142'
        m.adb.return_value = SHELL_OFFLINE
        m.adb_disconnect.return_value = dict(ok=True)
        m.adb_connect.return_value = dict(ok=True)
        m.forward_daemon_port.return_value = dict(ok=True)
        self.guest = SimpleNamespace(manager=m, guard=Mock(), android=Mock(return_value='1'))
        self.ensure = reboot_owned.__globals__['_ensure_transport']
        sleep = patch('time.sleep')
        sleep.start()
        self.addCleanup(sleep.stop)

    def test_healthy_shell_still_verifies_its_own_daemon_forward(self):
        self.manager.adb.return_value = SHELL_READY
        self.ensure(self.guest)
        self.assertEqual(self.manager.method_calls, [self.PROBE, call.forward_daemon_port(timeout=15)])

    def test_reconnect_once_then_wait_for_shell_before_forwarding(self):
        self.manager.adb.side_effect = [SHELL_OFFLINE, SHELL_OFFLINE, dict(ok=True, stdout='0\n'), SHELL_READY]
        self.ensure(self.guest)
        self.guest.android.assert_any_call('getprop', 'sys.boot_completed')
        self.assertEqual(self.manager.method_calls, [
            self.PROBE, call.adb_disconnect(), call.adb_connect(),
            self.PROBE, self.PROBE, self.PROBE, call.forward_daemon_port(timeout=15)])

    def test_guard_failure_prevents_reconnect(self):
        self.guest.guard.side_effect = [None, RuntimeError('worker_busy')]
        with self.assertRaisesRegex(RuntimeError, 'worker_busy'):
            self.ensure(self.guest)
        self.manager.adb_disconnect.assert_not_called()
        self.manager.adb_connect.assert_not_called()

    def test_android_no_longer_booted_blocks_reconnect(self):
        self.guest.android.return_value = '0'
        with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
            self.ensure(self.guest)
        self.manager.adb_disconnect.assert_not_called()
        self.manager.adb_connect.assert_not_called()

    def test_disconnect_failure_stops_before_connect(self):
        self.manager.adb_disconnect.return_value = dict(ok=False)
        with self.assertRaisesRegex(RuntimeError, 'transport_unavailable'):
            self.ensure(self.guest)
        self.manager.adb_connect.assert_not_called()
        self.manager.forward_daemon_port.assert_not_called()

    def test_disconnect_race_requires_exact_target_and_independent_absence(self):
        self.manager.adb_disconnect.return_value = dict(
            ok=False, returncode=1, stderr="error: no such device '127.0.0.1:4142'\n")
        empty = dict(ok=True, stdout='List of devices attached\n\n')
        self.manager.adb.side_effect = [SHELL_OFFLINE, empty, SHELL_READY]
        self.ensure(self.guest)
        self.manager.adb.assert_any_call(['devices'], timeout=5)
        self.manager.adb_connect.assert_called_once_with()
        self.manager.forward_daemon_port.assert_called_once_with(timeout=15)

    def test_missing_target_message_is_insufficient_on_its_own(self):
        for target, ok, listing in [
                ('127.0.0.1:4143', True, 'List of devices attached\n'),
                ('127.0.0.1:4142', False, 'List of devices attached\n'),
                ('127.0.0.1:4142', True, ''),
                ('127.0.0.1:4142', True, 'List of devices attached\n127.0.0.1:4142\toffline\n')]:
            with self.subTest(target=target, listing=listing):
                self.manager.adb_disconnect.return_value = dict(
                    ok=False, returncode=1, stderr=f"error: no such device '{target}'")
                self.manager.adb.side_effect = [SHELL_OFFLINE, dict(ok=ok, stdout=listing)]
                with self.assertRaisesRegex(RuntimeError, 'transport_unavailable'):
                    self.ensure(self.guest)
                self.manager.adb_connect.assert_not_called()
                self.manager.forward_daemon_port.assert_not_called()

    def test_connect_success_without_shell_gets_a_guarded_second_connect(self):
        self.manager.adb.side_effect = [SHELL_OFFLINE] * 5 + [SHELL_READY]
        self.ensure(self.guest)
        self.assertEqual(self.manager.adb_connect.call_count, 2)
        self.manager.adb_disconnect.assert_called_once_with()
        self.manager.forward_daemon_port.assert_called_once_with(timeout=15)

    def test_expired_ownership_prevents_the_next_connect(self):
        self.guest.guard.side_effect = [None, None, RuntimeError('worker_busy')]
        with self.assertRaisesRegex(RuntimeError, 'worker_busy'):
            self.ensure(self.guest)
        self.manager.adb_connect.assert_called_once_with()
        self.manager.forward_daemon_port.assert_not_called()

    def test_shell_timeout_after_reconnect_skips_forward(self):
        with self.assertRaisesRegex(RuntimeError, 'transport_unavailable'):
            self.ensure(self.guest)
        self.assertEqual(self.manager.adb_connect.call_count, 3)
        self.assertEqual(self.manager.adb.call_count, 13)
        self.manager.forward_daemon_port.assert_not_called()

    def test_worker_active_after_reconnect_prevents_forward(self):
        self.manager.adb.side_effect = [SHELL_OFFLINE, SHELL_READY]
        self.guest.guard.side_effect = [None, None, RuntimeError('worker_busy')]
        with self.assertRaisesRegex(RuntimeError, 'worker_busy'):
            self.ensure(self.guest)
        self.manager.adb_connect.assert_called_once_with()
        self.manager.forward_daemon_port.assert_not_called()

    def test_failed_forward_is_not_a_healthy_transport(self):
        self.manager.adb.side_effect = [SHELL_OFFLINE, SHELL_READY]
        self.manager.forward_daemon_port.return_value = dict(ok=False)
        with self.assertRaisesRegex(RuntimeError, 'transport_unavailable'):
            self.ensure(self.guest)
        self.manager.forward_daemon_port.assert_called_once_with(timeout=15)


class InputRecoveryTests(unittest.TestCase):
    BOOT = ('getprop', 'sys.boot_completed')
    ZYGOTE = ('getprop', 'init.svc.zygote')
    SERVICE = ('getprop', 'init.svc.vendor.inputflinger-hal')
    UINPUT = ('stat', '-c', '%t:%T', '/dev/uinput')
    MAPPING = ('cat', '/mnt/vendor/persist_staging/input_events')
    DEVICES = ('ls', '/dev/input')
    LOGS = ('logcat', '-t', '30000', '-v', 'brief', '-d', '-b', 'all', '-s', 'init:I')
    CRASH = "init: Service 'zygote' (pid {}) exited with status 127"
    RESTART = ('setprop', 'ctl.restart', 'vendor.inputflinger-hal')
    EVENT7 = ('stat', '-c', '%t:%T', '/dev/input/event7')
    EVENT8 = ('stat', '-c', '%t:%T', '/dev/input/event8')

    def setUp(self):
        self.calls = []
        self.replies = {
            self.BOOT: '0', self.ZYGOTE: 'restarting', self.SERVICE: 'running', self.UINPUT: 'a:df',
            self.MAPPING: 'event7 input19\nevent8 input20', self.DEVICES: 'event8',
            self.LOGS: '\n'.join(self.CRASH.format(pid) for pid in range(15, 19)),
            ('cat', '/sys/class/input/input19/event7/dev'): '13:71',
            ('cat', '/sys/class/input/input20/event8/dev'): '13:72',
            self.EVENT8: 'd:48',
            ('pm', 'list', 'packages', '--user', '0', 'android'): 'package:android',
            ('cmd', 'package', 'path', '--user', '0', 'com.android.permissioncontroller'):
                'package:/apex/com.android.permission/app/PermissionController.apk',
        }
        self.restored = {self.BOOT: '1', self.DEVICES: 'event7\nevent8', self.EVENT7: 'd:47'}
        self.guest = SimpleNamespace(user='0', android=self.android, guard=Mock())
        self.booted = reboot_owned.__globals__['_booted']
        sleep = patch('time.sleep')
        sleep.start()
        self.addCleanup(sleep.stop)

    def android(self, *args, **kwargs):
        self.calls.append(args)
        if args == self.RESTART:
            self.replies.update(self.restored)
            return ''
        return self.replies[args]

    def test_only_stalled_boot_restarts_input_and_rechecks_both_nodes(self):
        self.booted(self.guest, repair_input=True)
        self.assertEqual(self.calls.count(self.RESTART), 1)
        index = self.calls.index(self.RESTART)
        self.assertGreaterEqual(self.calls[:self.calls.index(self.ZYGOTE)].count(self.BOOT), 3)
        self.assertIn(self.EVENT7, self.calls[index + 1:])
        self.assertIn(self.EVENT8, self.calls[index + 1:])

    def test_default_poll_does_not_attempt_repair(self):
        with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
            self.booted(self.guest)
        self.assertNotIn(self.RESTART, self.calls)

    def test_both_devices_present_despite_crash_log_blocks_repair(self):
        self.replies.update(self.restored)
        self.replies[self.BOOT] = '0'
        with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
            self.booted(self.guest, repair_input=True)
        self.assertNotIn(self.RESTART, self.calls)

    def test_android_booted_but_packages_not_ready_never_restarts_input(self):
        self.replies[self.BOOT] = '1'
        self.replies['pm', 'list', 'packages', '--user', '0', 'android'] = ''
        with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
            self.booted(self.guest, repair_input=True)
        self.assertNotIn(self.RESTART, self.calls)

    def test_incomplete_or_conflicting_evidence_does_not_restart_input(self):
        for key, value in [
                (self.ZYGOTE, 'running'), (self.SERVICE, 'stopped'), (self.UINPUT, 'a:de'),
                (self.LOGS, self.CRASH.format(15)), (self.LOGS, '\n'.join([self.CRASH.format(15)] * 4)),
                (self.LOGS, self.replies[self.LOGS].replace('127', '1')),
                (self.MAPPING, 'event7 input19\nevent8 ../input20'),
                (self.MAPPING, 'event7 input19\nevent7 input20'),
                (self.EVENT8, 'd:47'), (('cat', '/sys/class/input/input19/event7/dev'), '13:72')]:
            with self.subTest(key=key, value=value), patch.dict(self.replies, {key: value}):
                self.calls.clear()
                with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
                    self.booted(self.guest, repair_input=True)
                self.assertNotIn(self.RESTART, self.calls)

    def test_worker_guard_refusal_blocks_restart(self):
        self.guest.guard.side_effect = [None, RuntimeError('worker_busy')]
        with self.assertRaisesRegex(RuntimeError, 'worker_busy'):
            self.booted(self.guest, repair_input=True)
        self.assertNotIn(self.RESTART, self.calls)

    def test_still_missing_node_is_not_repaired_twice(self):
        self.replies[self.BOOT] = ''
        self.restored.clear()
        with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
            self.booted(self.guest, repair_input=True)
        self.assertEqual(self.calls.count(self.RESTART), 1)

    def test_boot_completed_cannot_mask_incorrect_restored_device(self):
        self.restored[self.EVENT7] = 'd:48'
        with self.assertRaisesRegex(RuntimeError, 'input_not_ready'):
            self.booted(self.guest, repair_input=True)
        self.assertEqual(self.calls.count(self.RESTART), 1)


if __name__ == '__main__':
    unittest.main()
