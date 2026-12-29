"""Fresh verified ad exits retain a bounded chance after earlier Back attempts."""
import copy
import unittest
from unittest.mock import patch

import test_assigned_vpn_recovery as support

m = support.m


class ExitPriorityTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.support.Clock()
        self.enterContext(patch.object(m, 'time', self.clock))
        self.device = support.Device(self.clock)
        self.cycle = object.__new__(m.Cycle)
        fields = dict(device=self.device, package=support.PACKAGE, main=support.MAIN, user='current',
                      vpn_setup=True, last_action=float('-inf'), missing_ad_back_sent=set(), back_sent={},
                      continue_sent=set(), native_close_sent={}, exit_priority_attempts={},
                      stalled_ad_back_sent={}, stalled_ad_observation=None, missing_ad_observation=None,
                      hint=None, last_screen=None, overlay_notes=set(), pending_return=None,
                      reopened=True, connect_count=0)
        for key, value in fields.items(): setattr(self.cycle, key, value)
        self.cycle.verify_action_identity = lambda *args: None
        self.cycle.has_focus = lambda *args, **kwargs: True
        self.fresh = support.multiple_close_window()
        self.sequence = 0
        self.cycle.observe = self.snapshot

    def snapshot(self):
        self.sequence += 1
        value = copy.deepcopy(self.fresh)
        value['native_navigation_observation'] = f'xenoid-native-navigation/v1:offer-{self.sequence}'
        return value

    def exhausted_back(self, window):
        key = self.cycle.ad_focus_key(window)
        self.cycle.back_sent[key[0]] = [('old-offer-1',), ('old-offer-2',)]
        self.cycle.stalled_ad_observation = key, 0
        self.clock.now = 60
        return key

    def test_native_close_gets_fresh_chance_after_two_backs(self):
        window = self.snapshot(); key = self.exhausted_back(window)
        self.assertIsNotNone(self.cycle.native_close(window, self.cycle.close_marker(window)))
        self.cycle.dismiss_overlay(window, 200)
        self.assertEqual(len(self.device.taps), 1)
        self.assertEqual(len(self.cycle.back_sent[key[0]]), 2)
        self.assertEqual(len(self.cycle.native_close_sent[key[0]]), 1)
        self.assertEqual(self.cycle.stalled_ad_observation[1], 0)
        self.assertIn('Fresh verified ad exit prioritized before stalled recovery (1/2)', self.device.logs)

    def test_continue_gets_fresh_chance_after_two_backs(self):
        self.fresh = copy.deepcopy(support.support.FIXTURE)
        window = self.snapshot(); self.exhausted_back(window)
        self.assertIsNotNone(self.cycle.continue_target(window))
        self.cycle.dismiss_overlay(window, 200)
        self.assertEqual(len(self.device.taps), 1)
        self.assertIn(window['focus_observation']['token'], self.cycle.continue_sent)

    def test_consumed_continue_does_not_hide_expired_stall(self):
        self.fresh = copy.deepcopy(support.support.FIXTURE)
        window = self.snapshot(); key = self.exhausted_back(window)
        self.cycle.continue_sent.add(key[0])
        with self.assertRaisesRegex(RuntimeError, 'recovery limit'):
            self.cycle.dismiss_overlay(window, 200)
        self.assertFalse(self.device.taps)

    def test_expired_or_cooldown_only_candidate_does_not_hide_stall(self):
        for expired in (False, True):
            self.fresh = copy.deepcopy(support.support.FIXTURE)
            window = self.snapshot(); self.exhausted_back(window)
            self.cycle.last_action = 59.5 if not expired else 0
            with self.assertRaisesRegex(RuntimeError, 'recovery limit'):
                self.cycle.dismiss_overlay(window, 65 if expired else 200)
        self.assertFalse(self.device.taps)

    def test_repeated_no_send_revalidation_has_two_deferrals_then_recovers(self):
        self.fresh = copy.deepcopy(support.support.FIXTURE)
        window = self.snapshot(); key = self.exhausted_back(window)
        self.cycle.has_focus = lambda *args, **kwargs: False
        self.cycle.dismiss_overlay(window, 200)
        self.cycle.dismiss_overlay(self.snapshot(), 200)
        with self.assertRaisesRegex(RuntimeError, 'recovery limit'):
            self.cycle.dismiss_overlay(self.snapshot(), 200)
        self.assertEqual(self.cycle.exit_priority_attempts[key[0]], 2)
        self.assertEqual(self.cycle.stalled_ad_observation[1], 0)
        self.assertFalse(self.device.taps)
        self.assertEqual([line for line in self.device.logs if line.startswith('Fresh verified ad exit')], [
            'Fresh verified ad exit prioritized before stalled recovery (1/2)',
            'Fresh verified ad exit prioritized before stalled recovery (2/2)'])

    def test_two_confirmed_native_offers_allowed_but_duplicate_offer_is_not(self):
        first = self.snapshot()
        self.cycle.dismiss_overlay(first, 200)
        self.clock.now += 2
        self.cycle.dismiss_overlay(first, 200)
        self.assertEqual(len(self.device.taps), 1)
        self.cycle.dismiss_overlay(self.snapshot(), 200)
        self.assertEqual(len(self.device.taps), 2)
        self.clock.now += 2
        self.cycle.dismiss_overlay(self.snapshot(), 200)
        self.assertEqual(len(self.device.taps), 2)

    def test_initial_native_target_without_offer_revalidates_fresh_offer(self):
        window = self.snapshot()
        window.pop('native_navigation_observation')
        self.cycle.dismiss_overlay(window, 200)
        self.assertEqual(len(self.device.taps), 1)
        record = next(iter(self.cycle.native_close_sent.values()))[0]
        self.assertIsNone(record['observations'][0])
        self.assertTrue(record['confirmed'])

    def test_native_target_with_missing_final_offer_cannot_send(self):
        window = self.snapshot()
        self.cycle.observe = lambda: {key: value for key, value in window.items()
                                     if key != 'native_navigation_observation'}
        self.cycle.dismiss_overlay(window, 200)
        self.assertFalse(self.device.taps)
        self.assertFalse(self.cycle.native_close_sent)

    def test_consumed_native_limit_does_not_hide_expired_stall(self):
        first = self.snapshot(); marker = self.cycle.close_marker(first); key = self.exhausted_back(first)
        self.cycle.native_close_sent[key[0]] = [
            {'marker': marker, 'observations': ('old-a',), 'confirmed': True},
            {'marker': marker, 'observations': ('old-b',), 'confirmed': True}]
        with self.assertRaisesRegex(RuntimeError, 'recovery limit'):
            self.cycle.dismiss_overlay(first, 200)
        self.assertFalse(self.device.taps)

    def test_unknown_native_delivery_never_replays_same_marker(self):
        self.device.failure = 'native delivery unknown'
        with self.assertRaises(RuntimeError): self.cycle.dismiss_overlay(self.snapshot(), 200)
        self.device.failure = None; self.clock.now += 2
        self.cycle.dismiss_overlay(self.snapshot(), 200)
        self.assertEqual(len(self.device.taps), 1)
        record = next(iter(self.cycle.native_close_sent.values()))[0]
        self.assertFalse(record['confirmed'])

    def test_multiple_normal_windows_keep_two_native_attempts_each(self):
        for number in range(3):
            self.fresh = support.multiple_close_window()
            self.fresh['focus_observation']['token'] = f'a{number}b'
            for attempt in range(2):
                self.clock.now += 2
                self.cycle.dismiss_overlay(self.snapshot(), 200)
        self.assertEqual(len(self.device.taps), 6)


if __name__ == '__main__': unittest.main()
