"""An optional pre-Home reader failure cannot discard a freshly proven VPN."""
import copy
import unittest
from unittest.mock import patch

import test_assigned_vpn_background as background
import test_assigned_vpn_connection as support

m = support.vpn
RETAINED = 'Background parking deferred; assigned foreground VPN reverified and retained'


class FallbackAndroid(background.HomeAndroid):
    def __init__(self, *, existing=True):
        super().__init__(existing=existing)
        self.fail_optional_ui = False
        self.ui_error = 'Android UI inspection failed: ui_reader_timeout'
        self.pid_replies = ['2417']
        self.focus_override = None

    def inspect_window(self, **kwargs):
        if self.fail_optional_ui:
            raise RuntimeError(self.ui_error)
        return super().inspect_window(**kwargs)

    def adb(self, args, timeout=None):
        if args == ['shell', 'pidof', support.PACKAGE]:
            return self.pid_replies.pop(0) if len(self.pid_replies) > 1 else self.pid_replies[0]
        if args == m.CRASH_FOCUS_COMMAND and self.focus_override is not None:
            return self.focus_override
        return super().adb(args, timeout)


class ForegroundFallbackTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(m, 'FOREGROUND_REPEAT_ROUNDS', False))
        self.enterContext(patch.object(m, 'BACKGROUND_VERIFIED_CONNECTIONS', True))
        self.clock = support.Clock()
        self.enterContext(patch.object(m, 'time', self.clock))
        self.device = FallbackAndroid()
        self.cycle = m.Cycle(self.device)
        self.cycle.deadline = 100
        self.record = self.cycle.check._read()
        self.window = copy.deepcopy(self.device.before)
        self.device.fail_optional_ui = True

    def park(self, deadline=100):
        self.cycle.park_verified_connection(self.window, deadline, '2417', self.record)

    def assert_rejected(self, exception=RuntimeError):
        with self.assertRaises(exception):
            self.park()
        self.assertEqual(self.device.home_calls, 0)
        self.assertNotIn(RETAINED, self.device.logs)

    def test_observed_reader_failures_retain_only_freshly_proven_foreground(self):
        for error in ('ui_reader_timeout', 'ui_reader_cleanup_unconfirmed'):
            with self.subTest(error=error):
                self.device.ui_error = 'Android UI inspection failed: ' + error
                self.park()
                self.assertEqual(self.device.home_calls, 0)
                self.assertFalse(getattr(self.cycle, 'background_home_requested', False))
                self.assertIn(RETAINED, self.device.logs)
                self.assertFalse(self.device.home)

    def test_partial_or_stale_own_hierarchy_can_defer_with_fresh_raw_proof(self):
        self.device.fail_optional_ui = False
        for field in ('partial', 'stale'):
            with self.subTest(field=field):
                self.device.before = copy.deepcopy(self.window)
                if field == 'partial':
                    self.device.before['focus_observation']['hierarchy_state'] = 'partial_application_window_missing'
                else:
                    self.device.before['focus_observation']['elapsed_seconds'] = 6
                self.park()
                self.assertEqual(self.device.home_calls, 0)
                self.assertIn(RETAINED, self.device.logs)

    def test_explicit_focus_failure_cannot_be_retried_into_foreground_success(self):
        self.device.fail_optional_ui = False
        with patch.object(self.cycle, 'has_focus', side_effect=[False, True]) as focus, \
                patch.object(self.cycle, 'retain_verified_foreground_connection') as retain:
            self.assert_rejected()
        self.assertEqual(focus.call_count, 1)
        retain.assert_not_called()

    def test_known_foreign_or_changed_token_read_cannot_use_later_own_focus(self):
        self.device.fail_optional_ui = False
        for change in ('foreign', 'token'):
            with self.subTest(change=change):
                self.device.before = copy.deepcopy(self.window)
                if change == 'foreign':
                    self.device.before = support.snapshot('org.foreign', 'org.foreign/.Home')
                else:
                    self.device.before['focus_observation']['token'] = 'bbbb'
                with patch.object(self.cycle, 'retain_verified_foreground_connection') as retain:
                    self.assert_rejected()
                retain.assert_not_called()

    def test_known_other_user_or_display_cannot_use_later_default_focus(self):
        self.device.fail_optional_ui = False
        for field in ('user', 'display_id'):
            with self.subTest(field=field):
                self.device.before = copy.deepcopy(self.window)
                self.device.before['focus_observation'][field] = 10 if field == 'user' else 1
                if field == 'display_id':
                    self.device.before['display_id'] = 1
                with patch.object(self.cycle, 'retain_verified_foreground_connection') as retain:
                    self.assert_rejected()
                retain.assert_not_called()

    def test_new_and_existing_callers_complete_after_optional_reader_failure(self):
        original = m.Cycle.park_verified_connection
        def fail_only_parking(cycle, *args):
            cycle.device.fail_optional_ui = True
            return original(cycle, *args)
        for existing, outcome in ((False, 'connected'), (True, 'already_connected')):
            with self.subTest(existing=existing):
                self.clock.now = 0
                device = FallbackAndroid(existing=existing)
                with patch.object(m.Cycle, 'park_verified_connection', fail_only_parking):
                    self.assertEqual(m.Cycle(device).run(100), outcome)
                self.assertEqual(device.home_calls, 0)
                self.assertEqual(device.closed, 0)
                self.assertIn(RETAINED, device.logs)
                expected = ('Existing connection check completed successfully' if existing
                            else 'QA cycle completed successfully')
                self.assertIn(expected, device.logs)

    def test_absent_changed_or_ambiguous_pid_cannot_fallback(self):
        for pid in ('', '9999', '2417 8888'):
            with self.subTest(pid=pid):
                self.device.pid_replies = [pid]
                self.assert_rejected()

    def test_pid_must_remain_the_same_after_route_verification(self):
        self.device.pid_replies = ['2417', '9999']
        self.assert_rejected()

    def test_lost_unvalidated_foreign_or_replaced_route_cannot_fallback(self):
        for route in ('', support.networks(validated=False), support.networks(owner=support.UID + 1),
                      support.networks(handle=735)):
            with self.subTest(route=route):
                self.device.routes = [route]
                self.assert_rejected()

    def test_changed_apk_identity_or_assigned_package_cannot_fallback(self):
        with patch.object(self.cycle.check, '_identity', return_value=('/changed.apk', support.UID, '732')):
            self.assert_rejected(m.AssignedAppRequired)
        with patch.object(self.device, 'app_package', return_value='org.foreign'):
            self.assert_rejected()

    def test_revoked_vpn_grant_cannot_fallback(self):
        self.device.grant = 'default'
        self.assert_rejected()

    def test_license_window_remains_terminal(self):
        self.device.focus_override = ('mCurrentFocus=Window{a22f u0 ' + support.PACKAGE + '/'
                                      + m.PLAY_LICENSE_ACTIVITY + '}')
        self.assert_rejected(m.PlayLicenseRequired)

    def test_foreign_window_changed_token_or_user_cannot_fallback(self):
        for focus in ('mCurrentFocus=Window{a22f u0 org.foreign/.Home}',
                      f'mCurrentFocus=Window{{bbbb u0 {support.MAIN}}}',
                      f'mCurrentFocus=Window{{a22f u10 {support.MAIN}}}'):
            with self.subTest(focus=focus):
                self.device.focus_override = focus
                self.assert_rejected()

    def test_unproven_original_connected_ui_cannot_fallback(self):
        for field in ('text', 'hierarchy'):
            with self.subTest(field=field):
                self.window = copy.deepcopy(self.device.before)
                if field == 'text':
                    self.window['controls'][0]['text'] = 'Disconnected'
                else:
                    self.window['focus_observation']['hierarchy_state'] = 'partial_application_window_missing'
                self.assert_rejected()

    def test_expired_or_insufficient_fallback_deadline_cannot_succeed(self):
        for now in (90, 100, 110):
            with self.subTest(now=now):
                self.clock.now = now
                self.assert_rejected()

    def test_deadline_or_freshness_expiring_during_proof_cannot_succeed(self):
        original = self.cycle.check._read
        for elapsed in (11, 100):
            with self.subTest(elapsed=elapsed):
                self.clock.now = 0
                def delayed():
                    record = original()
                    self.clock.now = elapsed
                    return record
                with patch.object(self.cycle.check, '_read', side_effect=delayed):
                    self.assert_rejected()

    def test_deadline_expiring_in_final_focus_read_cannot_succeed(self):
        def late_focus(*args):
            self.clock.now = 100
            return True
        with patch.object(self.cycle, 'has_focus', side_effect=late_focus):
            self.assert_rejected()

    def test_explicit_lost_route_in_pre_home_guard_does_not_try_fallback(self):
        self.device.fail_optional_ui = False
        self.device.routes = [support.networks(owner=support.UID + 1)]
        with patch.object(self.cycle, 'retain_verified_foreground_connection') as retain:
            self.assert_rejected()
        retain.assert_not_called()

    def test_already_requested_home_can_never_use_foreground_fallback(self):
        self.cycle.background_home_requested = True
        with patch.object(self.cycle, 'retain_verified_foreground_connection') as retain:
            self.assert_rejected()
        retain.assert_not_called()

    def test_unconfirmed_home_cannot_become_foreground_success(self):
        self.device.fail_optional_ui = False
        self.device.deliver_home = False
        self.device.home_error = RuntimeError('reply missing after dispatch')
        with patch.object(self.cycle, 'retain_verified_foreground_connection') as retain:
            with self.assertRaisesRegex(RuntimeError, 'Background VPN preservation'):
                self.park()
        retain.assert_not_called()
        self.assertEqual(self.device.home_calls, 1)
        self.assertNotIn(RETAINED, self.device.logs)

    def test_foreground_retention_keeps_connect_count_and_original_deadline(self):
        self.cycle.connect_count = 2
        self.cycle.attempt = ('2417', 1760000000000)
        self.cycle.sent = True
        self.park()
        self.assertEqual(self.cycle.connect_count, 2)
        self.assertEqual(self.cycle.attempt, ('2417', 1760000000000))
        self.assertTrue(self.cycle.sent)
        self.assertEqual(self.cycle.deadline, 100)
        self.assertEqual((self.device.home_calls, self.device.opened, self.device.closed), (0, 0, 0))


if __name__ == '__main__':
    unittest.main()
