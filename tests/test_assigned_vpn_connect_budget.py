"""Connect admission uses the remaining original deadline at final dispatch."""
import unittest
from unittest.mock import patch

import test_assigned_vpn_connection as support

m = support.vpn
NO_VPN = ('Current Networks:\n  NetworkAgentInfo{network{100} ni{ETHERNET CONNECTED} '
          'nc{[ Transports: ETHERNET Capabilities: INTERNET&VALIDATED ]}}\nNetwork Requests:\n')


class ConnectBudgetTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock(); self.enterContext(patch.object(m, 'time', self.clock))
        self.device = support.Android(); self.cycle = m.Cycle(self.device)
        self.window = self.device.before

    def blocked(self, deadline, prior=None):
        before = (self.cycle.connect_count, self.cycle.sent, self.cycle.attempt)
        with self.assertRaisesRegex(RuntimeError, 'Insufficient time remains'):
            self.cycle.maybe_connect(self.window, deadline, prior)
        self.assertEqual(self.device.taps, [])
        self.assertEqual((self.cycle.connect_count, self.cycle.sent, self.cycle.attempt), before)

    def test_initial_connect_below_reserve_does_not_mutate_or_send(self):
        self.blocked(m.RETRY_RESERVE - .01)

    def test_exact_reserve_boundary_allows_connect(self):
        self.cycle.maybe_connect(self.window, m.RETRY_RESERVE, None)
        self.assertEqual(len(self.device.taps), 1)

    def test_identity_read_consuming_reserve_blocks_final_dispatch(self):
        original = self.cycle.verify_action_identity
        def verify(*args): original(*args); self.clock.sleep(20)
        self.cycle.verify_action_identity = verify
        self.blocked(70)

    def test_fresh_ui_read_consuming_reserve_blocks_final_dispatch(self):
        original = self.device.inspect_window
        def inspect(**kwargs): self.clock.sleep(20); return original(**kwargs)
        self.device.inspect_window = inspect
        self.blocked(70)

    def test_epoch_read_consuming_reserve_blocks_final_dispatch(self):
        original = self.device.adb
        def adb(args, timeout=None):
            if args == ['shell', 'date', '+%s%3N']: self.clock.sleep(20)
            return original(args, timeout)
        self.device.adb = adb
        self.blocked(70)

    def test_retry_rechecks_reserve_after_expensive_proof(self):
        self.cycle.sent = True; self.cycle.connect_count = 1; self.cycle.attempt = ('2417', 1760000000000)
        self.cycle.check.permission_logged = True; self.device.routes = [NO_VPN]
        first = self.cycle.visible_action(self.window, retry=True)[0]
        original = self.cycle.verify_action_identity
        def verify(*args): original(*args); self.clock.sleep(20)
        self.cycle.verify_action_identity = verify
        self.blocked(70, (first, -7))

    def test_enough_time_keeps_complete_original_cycle(self):
        self.assertEqual(self.cycle.run(90), 'connected')
        self.assertEqual((len(self.device.taps), self.device.opened, self.device.closed), (1, 1, 1))
        self.assertIn('QA cycle completed successfully', self.device.logs)


if __name__ == '__main__': unittest.main()
