"""Optional Home preservation requires stable native proof before success."""
import copy
import unittest
from unittest.mock import patch

import test_assigned_vpn_connection as support
from test_assigned_vpn_continuous import view

m = support.vpn
BACKGROUND_DEFAULT = m.BACKGROUND_VERIFIED_CONNECTIONS


def launcher():
    owner = m.LAUNCHER.partition('/')[0]
    result = support.snapshot(owner, m.LAUNCHER, status='', action='')
    result['focus_observation'].update(geometry=[1080, 2400, 0], basis='independent_wm_focus_pair')
    return result


class HomeAndroid(support.Android):
    def __init__(self, *, initially_home=False, existing=False):
        super().__init__()
        self.home = initially_home
        self.home_calls = 0
        self.home_error = None
        self.deliver_home = True
        self.before = view() if existing else view('Disconnected', 'Connect')
        self.after = view()
        self.launcher = launcher()
        self.after_home_route = None
        self.home_routes = None
        self.home_reads = 0
        self.after_home_pid = '2417'
        self.default_home = m.LAUNCHER
        self.pid_absent = False
        self.lose_pid_on_home = False
        self.absence_reply = None
        self.absent_raw_pid_reads = 0

    def inspect_window(self, **kwargs):
        return copy.deepcopy(self.launcher if self.home else super().inspect_window(**kwargs))

    def keyevent(self, key):
        assert key == 'KEYCODE_HOME'
        self.home_calls += 1
        if self.deliver_home:
            self.home = True
            self.pid_absent = self.lose_pid_on_home
        if self.home_error:
            raise self.home_error
        return ''  # Official SDK keyevent returns the shell's output, not True.

    def app_open(self):
        super().app_open()
        if self.home and self.pid_absent:
            self.home = False
            self.pid_absent = False

    def adb(self, args, timeout=None):
        if args[:1] == ['shell'] and len(args) == 2 and args[1].startswith('xenoid_pid_output='):
            return self.absence_reply or ('XENOID_PID_ABSENT' if self.pid_absent else 'XENOID_PID_UNPROVEN')
        if args == m.CRASH_FOCUS_COMMAND and self.home:
            return f'mCurrentFocus=Window{{a22f u0 {m.LAUNCHER}}}'
        if args == ['shell', 'cmd', 'package', 'resolve-activity', '--brief', '--user', '0',
                    '-a', 'android.intent.action.MAIN', '-c', 'android.intent.category.HOME']:
            return self.default_home
        if args == ['shell', 'pidof', support.PACKAGE] and self.home:
            if self.pid_absent:
                self.absent_raw_pid_reads += 1
                raise RuntimeError('ADB command failed')  # SDK raises on pidof exit 1.
            return self.after_home_pid
        if args == ['shell', 'dumpsys', 'connectivity'] and self.home and self.home_routes is not None:
            record = self.home_routes[min(self.home_reads, len(self.home_routes) - 1)]
            self.home_reads += 1
            self.reads.append(record)
            return record
        if args == ['shell', 'dumpsys', 'connectivity'] and self.home and self.after_home_route is not None:
            self.reads.append(self.after_home_route)
            return self.after_home_route
        return super().adb(args, timeout)


class BackgroundTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock()
        self.enterContext(patch.object(m, 'time', self.clock))
        self.enterContext(patch.object(m, 'FOREGROUND_REPEAT_ROUNDS', False))
        self.enterContext(patch.object(m, 'BACKGROUND_VERIFIED_CONNECTIONS', True))

    def run_cycle(self, device):
        self.cycle = m.Cycle(device)
        return self.cycle.run(100)

    def test_background_parking_is_not_the_default_foreground_loop(self):
        self.assertFalse(BACKGROUND_DEFAULT)

    def test_new_success_stays_backgrounded_with_stable_route_and_pid(self):
        device = HomeAndroid()
        self.assertEqual(self.run_cycle(device), 'connected')
        self.assertEqual((device.home_calls, device.opened, device.closed), (1, 1, 0))
        self.assertGreaterEqual(self.clock.now, m.CONNECTED_QUIET_SECONDS + m.BACKGROUND_ROUTE_QUIET_SECONDS)
        self.assertIn('QA cycle completed successfully', device.logs)

    def test_existing_success_can_background_without_connect_or_close(self):
        device = HomeAndroid(existing=True)
        self.assertEqual(self.run_cycle(device), 'already_connected')
        self.assertEqual((device.home_calls, device.opened, device.closed, device.taps), (1, 0, 0, []))
        self.assertIn('Existing connection check completed successfully', device.logs)
        self.assertNotIn('QA cycle completed successfully', device.logs)

    def test_next_check_remains_on_launcher_and_does_not_claim_ui_connection(self):
        device = HomeAndroid(initially_home=True)
        self.assertEqual(self.run_cycle(device), 'background_connected')
        self.assertEqual((device.home_calls, device.opened, device.closed, device.taps), (0, 0, 0, []))
        self.assertEqual(self.clock.now, m.BACKGROUND_ROUTE_QUIET_SECONDS)
        self.assertIn('Background connection check completed successfully', device.logs)
        self.assertNotIn('QA cycle completed successfully', device.logs)
        self.assertNotIn('Existing connection check completed successfully', device.logs)

    def test_absent_pid_on_launcher_falls_through_to_normal_app_launch(self):
        device = HomeAndroid(initially_home=True)
        device.pid_absent = True
        self.assertEqual(self.run_cycle(device), 'connected')
        self.assertEqual(device.opened, 1)
        self.assertEqual(device.absent_raw_pid_reads, 0)
        self.assertIn('QA cycle completed successfully', device.logs)
        self.assertNotIn('Background connection check completed successfully', device.logs)

    def test_unknown_absence_probe_does_not_hide_raw_pid_failure(self):
        device = HomeAndroid(initially_home=True)
        device.pid_absent = True
        device.absence_reply = 'XENOID_PID_UNPROVEN'
        with self.assertRaisesRegex(RuntimeError, 'ADB command failed'):
            self.run_cycle(device)
        self.assertEqual(device.opened, 0)
        self.assertEqual(device.absent_raw_pid_reads, 1)

    def test_process_disappearing_after_home_never_counts_as_success(self):
        device = HomeAndroid()
        device.lose_pid_on_home = True
        with self.assertRaisesRegex(RuntimeError, 'Background VPN preservation'):
            self.run_cycle(device)
        self.assertEqual(device.home_calls, 1)
        self.assertEqual(device.absent_raw_pid_reads, 0)
        self.assertNotIn('QA cycle completed successfully', device.logs)

    def test_unknown_home_ack_requires_observed_launcher_and_route(self):
        device = HomeAndroid()
        device.home_error = RuntimeError('reply missing')
        self.assertEqual(self.run_cycle(device), 'connected')
        self.assertEqual(device.home_calls, 1)

    def test_unconfirmed_home_is_not_replayed_or_counted_as_success(self):
        device = HomeAndroid()
        device.home_error = RuntimeError('reply missing')
        device.deliver_home = False
        with self.assertRaisesRegex(RuntimeError, 'Background VPN preservation'):
            self.run_cycle(device)
        self.assertEqual(device.home_calls, 1)
        self.assertNotIn('QA cycle completed successfully', device.logs)
        with self.assertRaisesRegex(RuntimeError, 'Background VPN preservation'):
            self.cycle.park_verified_connection(device.after, 100, '2417', ('unused',))
        self.assertEqual(device.home_calls, 1)

    def test_lost_route_or_changed_pid_after_home_cannot_report_success(self):
        for change in ('route', 'pid'):
            with self.subTest(change=change):
                self.clock.now = 0
                device = HomeAndroid()
                if change == 'route':
                    device.after_home_route = support.networks(owner=support.UID + 1)
                else:
                    device.after_home_pid = '9999'
                with self.assertRaisesRegex(RuntimeError, 'Background VPN preservation'):
                    self.run_cycle(device)
                self.assertEqual(device.home_calls, 1)
                self.assertEqual(device.closed, 0)
                self.assertNotIn('QA cycle completed successfully', device.logs)

    def test_service_lost_during_background_quiet_period_cannot_report_success(self):
        device = HomeAndroid()
        device.home_routes = [support.networks(), support.networks(owner=support.UID + 1)]
        with self.assertRaisesRegex(RuntimeError, 'Background VPN preservation'):
            self.run_cycle(device)
        self.assertGreaterEqual(self.clock.now, m.BACKGROUND_ROUTE_QUIET_SECONDS)
        self.assertEqual(device.home_calls, 1)
        self.assertNotIn('QA cycle completed successfully', device.logs)

    def test_foreign_launcher_root_cannot_validate_background_route(self):
        device = HomeAndroid(initially_home=True)
        device.launcher['windows'][0]['root_package'] = 'org.foreign'
        cycle = m.Cycle(device)
        self.assertFalse(cycle.background_connection_ready(device.inspect_window(), 100))
        self.assertEqual(device.home_calls, 0)

    def test_geometry_or_pid_change_during_quiet_period_rejects_background_check(self):
        for change in ('geometry', 'pid'):
            with self.subTest(change=change):
                self.clock.now = 0
                device = HomeAndroid(initially_home=True)
                cycle = m.Cycle(device)
                def changed(seconds):
                    self.clock.now += seconds
                    if change == 'pid':
                        device.after_home_pid = '9999'
                    else:
                        device.launcher['focus_observation']['geometry'] = [720, 1280, 0]
                self.clock.sleep = changed
                self.assertFalse(cycle.background_connection_ready(device.inspect_window(), 100))
                self.assertNotIn('Background connection check completed successfully', device.logs)

    def test_original_deadline_prevents_home_input(self):
        device = HomeAndroid(existing=True)
        cycle = m.Cycle(device)
        with self.assertRaisesRegex(RuntimeError, 'Background VPN preservation'):
            cycle.park_verified_connection(device.before, 20, '2417', ('unused',))
        self.assertEqual(device.home_calls, 0)

    def test_foreign_or_ambiguous_default_launcher_blocks_home_before_input(self):
        for resolved in ('org.foreign/.Home', 'org.foreign/.Home\n' + m.LAUNCHER, ''):
            with self.subTest(resolved=resolved):
                device = HomeAndroid(existing=True)
                device.default_home = resolved
                cycle = m.Cycle(device)
                cycle.deadline = 100
                record = cycle.check._read()
                cycle.park_verified_connection(device.before, 100, '2417', record)
                self.assertEqual(device.home_calls, 0)
                self.assertFalse(getattr(cycle, 'background_home_requested', False))
                self.assertIn('Background parking deferred; assigned foreground VPN reverified and retained', device.logs)

    def test_reads_cannot_send_home_after_consuming_original_deadline_or_reserve(self):
        for stage in ('identity', 'window', 'route', 'focus'):
            for elapsed in (21, 110):
                with self.subTest(stage=stage, elapsed=elapsed):
                    self.clock.now = 0
                    device = HomeAndroid(existing=True)
                    cycle = m.Cycle(device)
                    cycle.deadline = 100
                    record = cycle.check._read()
                    if stage == 'identity':
                        method, target = 'verify_action_identity', cycle
                    elif stage == 'window':
                        method, target = 'observe', cycle
                    elif stage == 'route':
                        method, target = '_read', cycle.check
                    else:
                        method, target = 'has_focus', cycle
                    original = getattr(target, method)
                    def delayed(*args, **kwargs):
                        result = original(*args, **kwargs)
                        self.clock.now = elapsed
                        return result
                    with patch.object(target, method, side_effect=delayed):
                        if elapsed >= 100:
                            with self.assertRaisesRegex(RuntimeError, 'Background VPN preservation'):
                                cycle.park_verified_connection(device.before, 100, '2417', record)
                        else:
                            cycle.park_verified_connection(device.before, 100, '2417', record)
                            self.assertIn('Background parking deferred; assigned foreground VPN reverified and retained', device.logs)
                    self.assertEqual(device.home_calls, 0)
                    self.assertFalse(getattr(cycle, 'background_home_requested', False))


if __name__ == '__main__':
    unittest.main()
