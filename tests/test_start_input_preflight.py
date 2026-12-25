"""Exercise the actual generated Start entry point with a stalled Android init."""
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
fixtures = runpy.run_path(str(ROOT / 'tests/test_owned_restart.py'))
PID = ('getprop', 'init.svc_debug_pid.vendor.inputflinger-hal')
PACKAGE = ('service', 'check', 'package')
ACTIVITY = ('service', 'check', 'activity')
EXE = ('readlink', '/proc/25/exe')
DIGEST = ('sha256sum', '/proc/25/exe')
FD3 = ('readlink', '/proc/25/fd/3')
FD4 = ('readlink', '/proc/25/fd/4')
TOP = ('dumpsys', 'activity', 'activities')
WINDOWS = ('dumpsys', 'window', 'windows')
PROMPT = 'mCurrentFocus=com.android.vpndialogs/.Confirm'


class InputPreflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        render = runpy.run_path(str(ROOT / 'control/install_upstream_panel.py'))['official_readiness']
        controller = {}
        with patch.dict(sys.modules, apks=Mock(), storage=Mock()):
            exec(render(), controller)
        cls.source = compile(controller['DEVICE_SOURCE'], 'official_start_device.py', 'exec')

    def setUp(self):
        self.case = fixtures['OwnedRestartTests']()
        self.input = fixtures['InputRecoveryTests']()
        for case in (self.case, self.input):
            self.addCleanup(case.doCleanups)
            case.setUp()
        self.device = {'__name__': 'manual_start'}
        exec(self.source, self.device)
        self.device.update(self.case.helpers)
        self.manager = self.case.manager
        self.guest = self.device['Android'](self.manager, self.case.guest.req)
        self.guest.android = self.input.android
        self.input.replies.update({
            self.input.DEVICES: '', PID: '25', PACKAGE: 'Service package: not found',
            ACTIVITY: 'Service activity: not found', EXE: '/system/bin/xenoid-input',
            DIGEST: 'ffff4a68fec0602617a1d9f9da04764c717a9f488376e67cb73474e999f6ce66  /proc/25/exe',
            FD3: '/dev/uinput', FD4: '/dev/uinput',
            TOP: self.case.replies[TOP], WINDOWS: self.case.replies[WINDOWS],
        })

    def process(self, action='reboot'):
        return self.device['process'](self.guest, action, False)

    def assert_no_reboot(self):
        self.manager.quiesce_owned_container.assert_not_called()
        self.manager.start_owned_container.assert_not_called()
        self.case.tun.assert_not_called()

    def test_two_missing_nodes_are_recovered_before_the_first_window_probe(self):
        self.assertEqual(self.process(), 'ready')
        i = self.input
        self.assertEqual(i.calls.count(i.RESTART), 1)
        restart = i.calls.index(i.RESTART)
        for check in (EXE, DIGEST, FD3, FD4, PACKAGE, ACTIVITY, i.LOGS):
            self.assertIn(check, i.calls[:restart])
        for check in (i.EVENT7, i.EVENT8, ('pm', 'list', 'packages', '--user', '0', 'android'),
                      ('cmd', 'package', 'path', '--user', '0', 'com.android.permissioncontroller')):
            self.assertIn(check, i.calls[restart + 1:i.calls.index(TOP)])
        self.manager.quiesce_owned_container.assert_called_once()
        self.manager.start_owned_container.assert_called_once()
        self.case.tun.assert_called_once()

    def test_missing_both_nodes_requires_exact_service_and_driver_evidence(self):
        i = self.input
        for key, value in (
                (PID, ''), (PID, '0'), (PID, '25/../26'),
                (PACKAGE, 'Service package: found'), (ACTIVITY, 'Service activity: found'),
                (PACKAGE, ''), (EXE, '/vendor/bin/xenoid-input'),
                (DIGEST, '0' * 64 + '  /proc/25/exe'),
                (DIGEST, i.replies[DIGEST].replace('/25/', '/26/')),
                (FD3, '/dev/null'), (FD4, '/dev/input/event7'),
                (i.DEVICES, 'event9'), (i.MAPPING, 'event7 input19\nevent8 input19'),
                (('cat', '/sys/class/input/input19/event7/dev'), '13:72')):
            with self.subTest(key=key, value=value), patch.dict(i.replies, {key: value}):
                self.assertFalse(self.device['_input_fault'](self.guest))
        self.assertNotIn(i.RESTART, i.calls)

    def test_hal_pid_must_be_stable_across_both_handle_checks(self):
        pids = iter(('25', '26'))
        self.guest.android = lambda *args: next(pids) if args == PID else self.input.android(*args)
        self.assertFalse(self.device['_input_fault'](self.guest))
        self.assertIn(FD4, self.input.calls)

    def test_directory_read_failure_is_not_an_empty_device_list(self):
        def unavailable(*args):
            if args == self.input.DEVICES:
                raise RuntimeError('android_unavailable')
            return self.input.android(*args)

        self.guest.android = unavailable
        with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
            self.process()
        self.assertNotIn(self.input.RESTART, self.input.calls)
        self.assert_no_reboot()

    def test_single_crash_does_not_authorize_an_input_restart(self):
        i = self.input
        i.replies[i.LOGS] = '\n'.join([i.CRASH.format(31)] * 4)
        with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
            self.process()
        self.assertNotIn(i.RESTART, i.calls)
        self.assertNotIn(TOP, i.calls)
        self.assert_no_reboot()

    def test_lease_failure_prevents_input_repair(self):
        self.manager._container_matches_lease.return_value = False
        with self.assertRaisesRegex(RuntimeError, 'runtime_mismatch'):
            self.process()
        self.assertNotIn(self.input.RESTART, self.input.calls)
        self.assert_no_reboot()

    def test_untrusted_boot_helper_prevents_input_repair(self):
        self.device['_prerequisites'] = Mock(side_effect=RuntimeError('tun_helper_changed'))
        with self.assertRaisesRegex(RuntimeError, 'tun_helper_changed'):
            self.process()
        self.assertNotIn(self.input.RESTART, self.input.calls)
        self.assert_no_reboot()

    def test_reused_pid_on_a_different_boot_blocks_input_repair(self):
        def reappeared(*args):
            if args == self.input.LOGS:
                self.case.current['State']['StartedAt'] = 'another-boot'
            return self.input.android(*args)

        self.guest.android = reappeared
        with self.assertRaisesRegex(RuntimeError, 'container_changed'):
            self.process()
        self.assertNotIn(self.input.RESTART, self.input.calls)
        self.assert_no_reboot()

    def test_worker_claim_while_reading_crash_logs_blocks_repair(self):
        def claim(*args):
            if args == self.input.LOGS:
                self.case.worker.returncode, self.case.worker.stdout = 0, 'active'
            return self.input.android(*args)

        self.guest.android = claim
        with self.assertRaisesRegex(RuntimeError, 'worker_busy'):
            self.process()
        self.assertNotIn(self.input.RESTART, self.input.calls)
        self.assert_no_reboot()

    def test_package_service_reappearing_during_diagnosis_blocks_repair(self):
        def recovered(*args):
            if args == self.input.LOGS:
                self.input.replies[PACKAGE] = 'Service package: found'
            return self.input.android(*args)

        self.guest.android = recovered
        with self.assertRaisesRegex(RuntimeError, 'boot_not_ready'):
            self.process()
        self.assertIn(self.input.LOGS, self.input.calls)
        self.assertNotIn(self.input.RESTART, self.input.calls)
        self.assert_no_reboot()

    def test_post_repair_requires_both_event_nodes(self):
        i = self.input
        i.restored[i.DEVICES] = 'event8'
        with self.assertRaisesRegex(RuntimeError, 'input_not_ready'):
            self.process()
        self.assertEqual(i.calls.count(i.RESTART), 1)
        self.assert_no_reboot()

    def test_prompt_after_launcher_handoff_stops_the_manual_restart(self):
        self.input.replies.update({TOP: '', WINDOWS: ''})

        def handoff(*args):
            value = self.input.android(*args)
            if args == WINDOWS:
                self.input.replies[WINDOWS] = PROMPT
            return value

        self.guest.android = handoff
        self.assertEqual(self.process(), 'protected_before')
        self.assertEqual(self.input.calls.count(WINDOWS), 2)
        self.assertEqual(self.input.calls.count(self.input.RESTART), 1)
        self.assert_no_reboot()

    def test_persistent_unknown_foreground_fails_closed_even_after_boot(self):
        i = self.input
        i.replies.update({i.BOOT: '1', TOP: '', WINDOWS: 'mCurrentFocus=null'})
        with self.assertRaisesRegex(RuntimeError, 'unknown_foreground'):
            self.process()
        self.assertEqual(i.calls.count(WINDOWS), 4)
        self.assertNotIn(i.RESTART, i.calls)
        self.assert_no_reboot()

    def test_open_and_poll_never_enter_boot_repair(self):
        self.input.replies[WINDOWS] = PROMPT
        self.assertEqual(self.process('open'), 'protected_after')
        self.assertEqual(self.process('poll'), 'consent')
        self.assertEqual(self.input.calls, [TOP, WINDOWS, TOP, WINDOWS])
        self.assert_no_reboot()


if __name__ == '__main__':
    unittest.main()
