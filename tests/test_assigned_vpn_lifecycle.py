"""The restored normal cycle closes verified new sessions without clearing data."""
import unittest
from unittest.mock import patch

import test_assigned_vpn_connection as support
from test_assigned_vpn_continuous import ExistingAndroid, physical_network, view

m = support.vpn


class LifecycleAndroid(support.Android):
    def __init__(self, clock):
        super().__init__()
        self.clock = clock
        self.connected = False
        self.before = view('Disconnected','Connect')
        self.after = view()
        self.trace = []
        self.log_times = {}
        self.close_error = None

    def log(self, message):
        super().log(message)
        self.log_times[message] = self.clock.now

    def inspect_window(self, **kwargs):
        return self.after if self.connected else self.before

    def app_open(self):
        super().app_open()
        self.trace.append(('open', self.clock.now))

    def tap(self, x, y):
        if self.connected or (x, y) != (540, 840):
            raise AssertionError('Unexpected Connect')
        self.taps.append((x, y))
        self.connected = True
        self.trace.append(('connect', self.clock.now))

    def app_close(self):
        if not self.connected or len(self.reads) < 3:
            raise AssertionError('Close preceded validated new connection')
        super().app_close()
        self.trace.append(('close', self.clock.now))
        if self.close_error:
            raise self.close_error
        self.connected = False
        return True

    def keyevent(self, key):
        raise AssertionError('Normal lifecycle must not request Home or Back')

    def app_reset(self):
        raise AssertionError('Normal lifecycle must preserve app data')

    def clear_data(self, *args, **kwargs):
        raise AssertionError('Normal lifecycle must preserve app data')

    def adb(self, args, timeout=None):
        if args == ['shell', 'dumpsys', 'connectivity']:
            record = support.networks() if self.connected else physical_network()
            self.reads.append(record)
            return record
        return super().adb(args, timeout)


class RestoredLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock()
        self.enterContext(patch.object(m, 'time', self.clock))
        self.enterContext(patch.object(m.signal, 'signal'))
        self.enterContext(patch.object(m.signal, 'setitimer'))

    def test_normal_modes_are_disabled_and_parent_interval_is_unchanged(self):
        self.assertFalse(m.FOREGROUND_REPEAT_ROUNDS)
        self.assertFalse(m.BACKGROUND_VERIFIED_CONNECTIONS)
        self.assertEqual((m.RUN_SETTINGS['repeat_count'], m.RUN_SETTINGS['interval'], m.BUDGET, m.MAX_CONNECTS),
                         (0, 10, 300, 3))

    def test_two_normal_cycles_close_once_then_reopen_without_home_or_disconnect(self):
        device = LifecycleAndroid(self.clock)
        with patch.object(m, 'PilotDevice', return_value=device):
            m.main()
            first_closed_at = self.clock.now
            self.assertEqual(first_closed_at, device.log_times['QA cycle completed successfully'])
            self.clock.sleep(m.RUN_SETTINGS['interval'])
            m.main()
        self.assertEqual([action for action, _ in device.trace],
                         ['open', 'connect', 'close', 'open', 'connect', 'close'])
        self.assertEqual(device.trace[3][1] - first_closed_at, 10)
        self.assertEqual((device.opened, device.closed, len(device.taps)), (2, 2, 2))
        self.assertEqual(self.clock.now, device.log_times['QA cycle completed successfully'])
        self.assertEqual(device.logs.count('App closed without clearing data'), 2)
        self.assertFalse(any('Foreground round:' in line or 'Background' in line for line in device.logs))

    def test_existing_connected_residue_closes_once_then_uses_twenty_second_idle(self):
        device = ExistingAndroid()
        logged_at = {}
        original_log = device.log
        def log(message):
            logged_at[message] = self.clock.now
            original_log(message)
        device.log = log
        with patch.object(m, 'PilotDevice', return_value=device):
            m.main()
        self.assertEqual((device.opened, device.closed, device.taps), (0, 1, []))
        self.assertEqual(self.clock.now - logged_at['Residual assigned VPN connection closed without clearing data'], 20)
        self.assertNotIn('Existing connection check completed successfully', device.logs)
        self.assertNotIn('QA cycle completed successfully', device.logs)

    def test_failed_connect_then_warm_cleanup_then_next_fresh_normal_cycle(self):
        device = LifecycleAndroid(self.clock)
        with patch.object(m,'PilotDevice',return_value=device):
            with patch.object(m.Cycle,'confirmed_home',side_effect=RuntimeError('post-Connect observation failed')):
                with self.assertRaises(SystemExit) as caught:m.main()
            self.assertEqual(caught.exception.code,75)
            self.assertTrue(device.connected)
            self.assertEqual(device.closed,0)
            self.assertNotIn('QA cycle completed successfully',device.logs)
            self.clock.sleep(m.RUN_SETTINGS['interval'])
            m.main()
            self.assertFalse(device.connected)
            self.assertEqual((device.opened,device.closed,len(device.taps)),(1,1,1))
            self.assertIn('Residual assigned VPN connection closed without clearing data',device.logs)
            self.assertNotIn('Existing connection check completed successfully',device.logs)
            self.assertNotIn('QA cycle completed successfully',device.logs)
            self.clock.sleep(m.RUN_SETTINGS['interval'])
            m.main()
        self.assertEqual((device.opened,device.closed,len(device.taps)),(2,2,2))
        self.assertEqual(device.logs.count('QA cycle completed successfully'),1)
        self.assertEqual([action for action,_ in device.trace],['open','connect','close','open','connect','close'])

    def test_unknown_close_ack_cannot_report_success_or_replay_close(self):
        device = LifecycleAndroid(self.clock)
        device.close_error = RuntimeError('reply unavailable')
        with patch.object(m, 'PilotDevice', return_value=device):
            with self.assertRaises(SystemExit) as caught:
                m.main()
        self.assertEqual(caught.exception.code, 75)
        self.assertEqual(device.closed, 1)
        self.assertNotIn('App closed without clearing data', device.logs)
        self.assertNotIn('QA cycle completed successfully', device.logs)

    def test_lost_final_route_cannot_reach_normal_close(self):
        device = support.Android()
        device.routes = [support.networks(), support.networks(), support.networks(owner=support.UID + 1)]
        with self.assertRaises(m.AttemptExpired):
            m.Cycle(device).run(90)
        self.assertEqual(device.closed, 0)
        self.assertNotIn('QA cycle completed successfully', device.logs)


if __name__ == '__main__':unittest.main()
