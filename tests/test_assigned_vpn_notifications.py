"""Each owned notification request gets at most one bounded Back dispatch."""
import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import test_assigned_vpn_assignment as support
from test_assigned_vpn_connection import Clock

m = support.vpn
CAPTURES = json.loads((Path(__file__).parent / 'fixtures/permission_windows/'
                       'repeated-owned-notifications.json').read_text())


class NoticeDevice(support.FixtureDevice):
    def __init__(self, capture):
        super().__init__(capture['package'], capture['main'].partition('/')[2], uid=capture['uid'])
        self.window = copy.deepcopy(capture['window'])
        self.activities = capture['activities']
        self.backs = self.opens = 0
        self.back_error = None
        self.focus_token = None

    def inspect_window(self, **kwargs):
        return copy.deepcopy(self.window)

    def app_open(self):
        self.opens += 1

    def back(self):
        self.backs += 1
        if self.back_error:
            raise self.back_error

    def adb(self, args, timeout=None):
        if args == m.CRASH_FOCUS_COMMAND:
            token = self.focus_token or self.window['focus_observation']['token']
            return f"mCurrentFocus=Window{{{token} u0 {self.window['component']}}}"
        if args == ['shell', 'dumpsys', 'activity', '-a', 'activities']:
            return self.activities
        return super().adb(args, timeout)


class NotificationRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.enterContext(patch.object(m, 'time', self.clock))
        self.device = NoticeDevice(CAPTURES[0])
        self.cycle = m.Cycle(self.device)
        self.cycle.deadline = 100

    def key(self):
        return self.cycle.optional_notice(self.device.window)

    def dismiss(self, deadline=100):
        self.cycle.leave_notice(copy.deepcopy(self.device.window), deadline)

    def new_token(self, token):
        self.device.window['focus_observation']['token'] = token

    def test_both_real_owned_captures_are_dismissible(self):
        for capture in CAPTURES:
            with self.subTest(token=capture['window']['focus_observation']['token']):
                self.device = NoticeDevice(capture)
                self.cycle = m.Cycle(self.device)
                self.assertIsNotNone(self.key())
                self.dismiss()
                self.assertEqual(self.device.backs, 1)

    def test_second_distinct_request_after_reopen_is_handled(self):
        first = self.key()
        self.dismiss()
        self.cycle.connect_count = 1
        self.cycle.privacy_sent = True
        self.cycle.reopen(100)
        self.assertIn(first, self.cycle.notice_back_sent)
        self.new_token('bbb')
        second = self.key()
        self.dismiss()
        self.assertEqual(self.device.backs, 2)
        self.assertEqual(self.cycle.notice_back_sent, {first, second})
        self.assertEqual(self.cycle.connect_count, 1)
        self.assertEqual(self.cycle.deadline, 100)
        self.assertTrue(self.cycle.privacy_sent)

    def test_same_token_is_never_dispatched_twice(self):
        self.dismiss()
        self.dismiss()
        self.cycle.reopen(100)
        self.dismiss()
        self.assertEqual(self.device.backs, 1)

    def test_unknown_back_ack_is_consumed_before_dispatch(self):
        self.device.back_error = RuntimeError('Unknown Android navigation result')
        with self.assertRaisesRegex(RuntimeError, 'Unknown Android navigation result'):
            self.dismiss()
        self.assertIn(self.key(), self.cycle.notice_back_sent)
        self.device.back_error = None
        self.dismiss()
        self.assertEqual(self.device.backs, 1)

    def test_distinct_request_limit_is_retryable_and_survives_reopen(self):
        for token in ('aaa', 'bbb', 'ccc'):
            self.new_token(token)
            self.dismiss()
        self.cycle.reopen(100)
        self.new_token('ddd')
        with self.assertRaisesRegex(RuntimeError, '^Notification recovery limit reached$'):
            self.dismiss()
        self.assertEqual(self.device.backs, m.MAX_NOTIFICATION_BACKS)
        self.assertEqual(len(self.cycle.notice_back_sent), m.MAX_NOTIFICATION_BACKS)

    def test_deadline_margin_does_not_consume_or_send(self):
        self.clock.now = 95
        self.dismiss()
        self.assertEqual(self.device.backs, 0)
        self.assertEqual(self.cycle.notice_back_sent, set())

    def test_deadline_expiring_during_final_focus_read_does_not_send(self):
        def late_focus(*args):
            self.clock.now = 95
            return True
        with patch.object(self.cycle, 'has_focus', side_effect=late_focus):
            self.dismiss()
        self.assertEqual(self.device.backs, 0)
        self.assertEqual(self.cycle.notice_back_sent, set())

    def test_foreign_requester_or_uid_never_consumes_or_sends(self):
        original = self.device.activities
        for old, new in ((self.cycle.package, 'org.foreign'),
                         (str(self.cycle.check.identity[1]), '10999')):
            with self.subTest(replacement=new):
                self.device.activities = original.replace(old, new)
                self.dismiss()
                self.assertEqual(self.device.backs, 0)
                self.assertEqual(self.cycle.notice_back_sent, set())

    def test_foreign_request_after_limit_does_not_trigger_owned_failure(self):
        self.cycle.notice_back_sent = {(m.NOTICE_WINDOW, str(i))
                                       for i in range(m.MAX_NOTIFICATION_BACKS)}
        self.device.activities = self.device.activities.replace(self.cycle.package, 'org.foreign')
        self.dismiss()
        self.assertEqual(self.device.backs, 0)

    def test_changed_fresh_window_or_final_focus_is_not_dispatched(self):
        old = copy.deepcopy(self.device.window)
        self.new_token('bbb')
        self.cycle.leave_notice(old, 100)
        self.device.focus_token = 'ccc'
        self.dismiss()
        self.assertEqual(self.device.backs, 0)
        self.assertEqual(self.cycle.notice_back_sent, set())

    def test_changed_identity_is_rejected_before_back(self):
        self.device.listing = self.device.listing.replace('6789', '6790')
        with self.assertRaises(m.AssignedAppRequired):
            self.dismiss()
        self.assertEqual(self.device.backs, 0)

    def test_new_request_is_a_valid_transition_after_first_dismissal(self):
        self.dismiss()
        self.assertIsNone(self.cycle.transition_target(self.device.window))
        self.assertFalse(self.cycle.transition_pending(self.device.window, 'old-ad'))
        self.new_token('bbb')
        self.assertEqual(self.cycle.transition_target(self.device.window)[0], 'notification')
        self.assertTrue(self.cycle.transition_pending(self.device.window, 'old-ad'))


if __name__ == '__main__':
    unittest.main()
