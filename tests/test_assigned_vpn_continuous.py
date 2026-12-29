"""Continuous checks clean residual VPNs and bound recovery of stationary stages."""
import copy
import unittest
from unittest.mock import patch

import test_assigned_vpn_connection as support

m = support.vpn


def view(status="Connected", action="Disconnect"):
    result = support.snapshot(status=status, action=action)
    result["focus_observation"].update(geometry=[1080, 2400, 0], basis="independent_wm_focus_pair")
    return result


def physical_network():
    return support.networks(owner=1000).replace("VPN", "WIFI").replace("tun0", "wlan0")


class ExistingAndroid(support.Android):
    def __init__(self):
        super().__init__()
        self.before = view()
        self.after = self.before
        self.pid_calls = 0
        self.flip_pid = False
        self.flip_window = False
        self.window_calls = 0

    def inspect_window(self, **kwargs):
        result = copy.deepcopy(self.before)
        if self.flip_window:
            self.window_calls += 1
            self.token_after = "a22f" if self.window_calls % 2 else "b33e"
            result["focus_observation"]["token"] = self.token_after
        return result

    def tap(self, *args):
        raise AssertionError("An existing connection must not receive input")

    def adb(self, args, timeout=None):
        if args == m.CRASH_FOCUS_COMMAND:
            return f"mCurrentFocus=Window{{{self.token_after} u0 {support.MAIN}}}"
        if args == ["shell", "pidof", support.PACKAGE]:
            self.pid_calls += 1
            return "2417" if not self.flip_pid or self.pid_calls % 2 else "8765"
        return super().adb(args, timeout)


class ExistingConnectionTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(m, "FOREGROUND_REPEAT_ROUNDS", False))
        self.clock = support.Clock()
        self.enterContext(patch.object(m, "time", self.clock))
        self.device = ExistingAndroid()

    def run_cycle(self, budget=30):
        self.cycle = m.Cycle(self.device)
        return self.cycle.run(budget)

    def blocked(self, exception=m.AttemptExpired):
        with self.assertRaises(exception):
            self.run_cycle()
        self.assertEqual(self.device.closed, 0)
        self.assertFalse(any("check completed successfully" in s for s in self.device.logs))

    def test_existing_connection_is_verified_then_cleaned_without_open_or_connect(self):
        self.enterContext(patch.object(m, "BACKGROUND_VERIFIED_CONNECTIONS", False))
        self.assertEqual(self.run_cycle(), "residual_connection_closed")
        self.assertGreaterEqual(len(self.device.reads), 3)
        self.assertGreaterEqual(self.clock.now, m.CONNECTED_QUIET_SECONDS)
        self.assertEqual((self.device.opened, self.device.closed, self.device.taps), (0, 1, []))
        self.assertIsNone(self.cycle.attempt)
        self.assertFalse(self.cycle.sent)
        self.assertEqual(self.cycle.connect_count, 0)
        self.assertIn("Residual assigned VPN connection closed without clearing data", self.device.logs)
        self.assertNotIn("Existing connection check completed successfully", self.device.logs)
        self.assertNotIn("QA cycle completed successfully", self.device.logs)
        self.assertFalse(any("before cleanup" in s for s in self.device.logs))

    def test_unrelated_or_unvalidated_routes_do_not_validate_existing_ui(self):
        for route in (support.networks(owner=support.UID + 1), support.networks(validated=False),
                      support.networks(state="DISCONNECTED"), physical_network(), ""):
            with self.subTest(route=route):
                self.clock.now = 0
                self.device = ExistingAndroid()
                self.device.routes = [route]
                self.blocked()

    def test_third_route_sample_must_still_match(self):
        self.device.routes = [support.networks(), support.networks(), support.networks(owner=10200)]
        self.blocked()
        self.assertGreaterEqual(len(self.device.reads), 3)

    def test_existing_pid_must_remain_stable(self):
        self.device.flip_pid = True
        self.blocked()

    def test_existing_window_must_remain_stable(self):
        self.device.flip_window = True
        self.blocked()

    def test_unknown_residual_close_reply_is_consumed_without_success_or_replay(self):
        for reply in (None,False,RuntimeError('close acknowledgement lost')):
            with self.subTest(reply=reply):
                self.clock.now=0
                self.device=ExistingAndroid()
                self.cycle=m.Cycle(self.device)
                options={'side_effect':reply} if isinstance(reply,Exception) else {'return_value':reply}
                with patch.object(self.device,'app_close',**options) as close:
                    with self.assertRaises(RuntimeError):self.cycle.run(30)
                    self.assertTrue(self.cycle.existing_connection_cleanup_requested)
                    self.assertFalse(self.cycle.existing_connection_ready(self.device.before,30))
                    self.assertEqual(close.call_count,1)
                self.assertNotIn('Residual assigned VPN connection closed without clearing data',self.device.logs)
                self.assertFalse(any('completed successfully' in line for line in self.device.logs))

    def test_residual_close_rejects_changed_assignment(self):
        self.cycle=m.Cycle(self.device)
        with patch.object(self.cycle.check,'_identity',return_value=('/changed/base.apk',support.UID,'733')):
            with self.assertRaises(m.AssignedAppRequired):self.cycle.run(30)
        self.assertEqual(self.device.closed,0)
        self.assertFalse(self.cycle.existing_connection_cleanup_requested)

    def test_residual_close_rejects_deadline_crossed_during_final_read(self):
        self.cycle=m.Cycle(self.device)
        original=self.cycle.check._read
        calls=0
        def delayed():
            nonlocal calls
            value=original();calls+=1
            if calls>=3:self.clock.now=31
            return value
        with patch.object(self.cycle.check,'_read',side_effect=delayed):
            with self.assertRaises(m.AttemptExpired):self.cycle.run(30)
        self.assertEqual(self.device.closed,0)
        self.assertFalse(self.cycle.existing_connection_cleanup_requested)

    def test_grant_remains_required(self):
        self.device.grant = "default"
        self.blocked()

    def test_incomplete_or_stale_proof_is_not_existing_connection_success(self):
        for change in ({"elapsed_seconds": 20}, {"geometry": [1080, 2400]},
                       {"geometry": [1080, 2400, True]}, {"basis": "cached"}):
            with self.subTest(change=change):
                self.clock.now = 0
                self.device = ExistingAndroid()
                self.device.before["focus_observation"].update(change)
                self.blocked()

    def test_stale_connected_ui_with_no_vpn_gets_one_bounded_restart(self):
        self.device.routes = [physical_network()]
        with self.assertRaises(m.AttemptExpired):
            self.run_cycle(300)
        self.assertEqual(self.device.closed, 1)
        self.assertEqual(self.device.opened, 1)
        self.assertTrue(self.cycle.reopened)
        self.assertEqual(self.cycle.deadline, 300)


class StationaryStageTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(m, "FOREGROUND_REPEAT_ROUNDS", False))
        self.clock = support.Clock()
        self.enterContext(patch.object(m, "time", self.clock))
        self.device = support.Android()
        self.device.before = view("Connecting", "Cancel")
        self.device.routes = [physical_network()]
        self.cycle = m.Cycle(self.device)
        self.cycle.deadline = 300
        self.cycle.vpn_setup = True

    def arm(self):
        self.assertFalse(self.cycle.recover_stalled_home(self.device.before, 300))
        self.clock.now = m.STAGE_STALL_SECONDS + 1

    def test_stationary_stage_restarts_only_owned_app_once_without_reset(self):
        self.cycle.connect_count = 1
        self.arm()
        with self.assertRaises(m.ResumeObservation):
            self.cycle.recover_stalled_home(self.device.before, 300)
        self.assertEqual((self.device.closed, self.device.opened), (1, 1))
        self.assertTrue(self.cycle.reopened)
        self.assertEqual((self.cycle.deadline, self.cycle.connect_count), (300, 1))
        self.clock.now = 250
        self.assertFalse(self.cycle.recover_stalled_home(self.device.before, 300))
        self.assertEqual(self.device.closed, 1)

    def test_progress_text_resets_stall_interval(self):
        self.arm()
        updated = copy.deepcopy(self.device.before)
        updated["controls"][0]["text"] = "Connecting 52%"
        self.assertFalse(self.cycle.recover_stalled_home(updated, 300))
        self.clock.now += 60
        self.assertFalse(self.cycle.recover_stalled_home(updated, 300))
        self.assertEqual(self.device.closed, 0)

    def test_recent_input_resets_stall_interval(self):
        self.arm()
        self.cycle.last_action = self.clock.now - 1
        self.assertFalse(self.cycle.recover_stalled_home(self.device.before, 300))
        self.assertEqual(self.device.closed, 0)

    def test_real_vpn_or_unreadable_network_state_prevents_restart(self):
        for route in (support.networks(), support.networks(owner=support.UID + 1), ""):
            with self.subTest(route=route):
                self.clock.now = 0
                self.cycle.stage_watch = None
                self.device.routes = [route]
                self.device.reads = []
                self.arm()
                self.assertFalse(self.cycle.recover_stalled_home(self.device.before, 300))
                self.assertEqual(self.device.closed, 0)

    def test_connected_timer_cannot_mask_absent_vpn_forever(self):
        self.device.before = view()
        self.arm()
        fresh = copy.deepcopy(self.device.before)
        fresh["controls"][0]["text"] = "Connected, 00:45:00"
        self.device.before = fresh
        with self.assertRaises(m.ResumeObservation):
            self.cycle.recover_stalled_home(fresh, 300)
        self.assertEqual(self.device.closed, 1)

    def test_changed_window_or_foreign_app_does_not_restart(self):
        self.arm()
        fresh = copy.deepcopy(self.device.before)
        fresh["package"] = "org.other.app"
        self.assertFalse(self.cycle.recover_stalled_home(fresh, 300))
        self.assertEqual(self.device.closed, 0)

    def test_insufficient_original_budget_does_not_restart(self):
        self.arm()
        self.clock.now = 250
        self.assertFalse(self.cycle.recover_stalled_home(self.device.before, 300))
        self.assertEqual(self.device.closed, 0)

    def test_reopened_app_does_not_get_an_extra_connect_budget(self):
        self.device.before = view("Disconnected", "Connect")
        self.cycle.connect_count = m.MAX_CONNECTS
        self.cycle.sent = False
        self.cycle.reopened = True
        with self.assertRaisesRegex(RuntimeError, "after connection attempts"):
            self.cycle.maybe_connect(self.device.before, 300, None)
        self.assertFalse(self.device.taps)
        self.assertEqual(self.cycle.connect_count, m.MAX_CONNECTS)

    def test_stationary_owned_webview_can_recover_without_a_vpn(self):
        self.device.before["controls"].append({
            **self.device.before["controls"][0], "class_name": "android.webkit.WebView",
            "text": "Loading", "bounds": [0, 400, 1080, 2200]})
        self.arm()
        with self.assertRaises(m.ResumeObservation):
            self.cycle.recover_stalled_home(self.device.before, 300)
        self.assertEqual(self.device.closed, 1)

    def test_stationary_unhandled_owned_sheet_can_recover_without_a_vpn(self):
        self.device.before["controls"][0]["text"] = "Data Collection Disclosure"
        self.device.before["controls"][1]["text"] = "AGREE AND CONTINUE"
        self.arm()
        with self.assertRaises(m.ResumeObservation):
            self.cycle.recover_stalled_home(self.device.before, 300)
        self.assertEqual(self.device.closed, 1)
        self.assertFalse(self.device.taps)

    def test_foreign_or_missing_root_never_arms_recovery(self):
        for field, value in (("root_package", "org.other"), ("root_node_present_in_XML", False)):
            with self.subTest(field=field):
                self.cycle.stage_watch = None
                self.device.before["windows"][0][field] = value
                self.assertFalse(self.cycle.recover_stalled_home(self.device.before, 300))
                self.assertIsNone(self.cycle.stage_watch)
                self.device.before["windows"][0][field] = support.PACKAGE if field == "root_package" else True
        self.assertEqual(self.device.closed, 0)

    def test_incomplete_or_stale_owned_view_never_arms_recovery(self):
        for field, value in (("hierarchy_state", "partial_application_root_missing"),
                             ("elapsed_seconds", 10)):
            with self.subTest(field=field):
                old = self.device.before["focus_observation"][field]
                self.device.before["focus_observation"][field] = value
                self.assertFalse(self.cycle.recover_stalled_home(self.device.before, 300))
                self.assertIsNone(self.cycle.stage_watch)
                self.device.before["focus_observation"][field] = old

    def test_vpn_appearing_between_recovery_checks_prevents_close(self):
        self.device.routes = [physical_network(), support.networks()]
        self.arm()
        self.assertFalse(self.cycle.recover_stalled_home(self.device.before, 300))
        self.assertEqual(self.device.closed, 0)

    def test_changed_process_prevents_close(self):
        self.arm()
        original = self.cycle.check._shell
        calls = 0

        def shell(*args):
            nonlocal calls
            if args == ("pidof", support.PACKAGE):
                calls += 1
                return "2417" if calls == 1 else "8765"
            return original(*args)

        self.cycle.check._shell = shell
        self.assertFalse(self.cycle.recover_stalled_home(self.device.before, 300))
        self.assertEqual(self.device.closed, 0)

    def test_geometry_change_during_recovery_prevents_close(self):
        self.arm()
        fresh = copy.deepcopy(self.device.before)
        fresh["focus_observation"]["geometry"] = [2400, 1080, 1]
        self.cycle.observe = lambda: fresh
        self.assertFalse(self.cycle.recover_stalled_home(self.device.before, 300))
        self.assertEqual(self.device.closed, 0)


class ContinuousExitTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(m, "FOREGROUND_REPEAT_ROUNDS", False))
        self.clock = support.Clock()
        self.enterContext(patch.object(m, "time", self.clock))
        self.enterContext(patch.object(m.signal, "signal"))
        self.enterContext(patch.object(m.signal, "setitimer"))
        self.device = support.Android()
        self.enterContext(patch.object(m, "PilotDevice", return_value=self.device))

    def test_parent_loop_is_infinite_but_each_attempt_has_a_deadline(self):
        self.assertEqual(m.RUN_SETTINGS["repeat_count"], 0)
        self.assertGreaterEqual(m.RUN_SETTINGS["interval"], 10)
        self.assertGreater(m.RUN_SETTINGS["timeout"], m.BUDGET)

    def test_ordinary_bounded_failures_remain_retryable(self):
        for error in (m.AttemptExpired(), m.FocusReadFailed(), m.IdentityReadFailed(),
                      RuntimeError("Connect unavailable in the verified foreground"),
                      RuntimeError("Notification recovery limit reached"),
                      RuntimeError("Android reported an unresponsive or crashed application")):
            with self.subTest(error=type(error).__name__):
                with patch.object(m, "Cycle") as cycle:
                    cycle.return_value.run.side_effect = error
                    with self.assertRaises(SystemExit) as caught:
                        m.main()
                self.assertEqual(caught.exception.code, 75)

    def test_assignment_and_license_problems_remain_terminal(self):
        for error, code in ((m.AssignedAppRequired("changed APK"), 1), (m.PlayLicenseRequired(), 78)):
            with self.subTest(error=type(error).__name__):
                with patch.object(m, "Cycle") as cycle:
                    cycle.return_value.run.side_effect = error
                    with self.assertRaises(SystemExit) as caught:
                        m.main()
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(self.clock.now, 0)

    def test_early_retryable_failure_waits_before_heavy_attempt_restart(self):
        for error in (m.FocusReadFailed(), m.IdentityReadFailed(),
                      RuntimeError("Android reported an unresponsive or crashed application")):
            with self.subTest(error=type(error).__name__):
                self.clock.now = 0
                with patch.object(m, "Cycle") as cycle:
                    cycle.return_value.run.side_effect = error
                    with self.assertRaises(SystemExit) as caught:
                        m.main()
                self.assertEqual(caught.exception.code, 75)
                self.assertEqual(self.clock.now, m.FAILED_ATTEMPT_IDLE_SECONDS)
                self.assertEqual(self.device.closed, 0)

    def test_near_deadline_failure_cooldown_cannot_extend_original_budget(self):
        def late_failure(deadline):
            self.clock.now = deadline - 5
            raise RuntimeError("Android reported an unresponsive or crashed application")
        sleeps = []
        sleep = self.clock.sleep
        def record_sleep(seconds):
            sleeps.append(seconds)
            sleep(seconds)
        with patch.object(self.clock, "sleep", side_effect=record_sleep), patch.object(m, "Cycle") as cycle:
            cycle.return_value.run.side_effect = late_failure
            with self.assertRaises(SystemExit) as caught:
                m.main()
        self.assertEqual(caught.exception.code, 75)
        self.assertEqual(self.clock.now, m.WORK_BUDGET - 5 + m.FAILED_ATTEMPT_IDLE_SECONDS)
        self.assertTrue(sleeps)
        self.assertLessEqual(max(sleeps), 1)

    def test_expired_attempt_has_no_additional_cooldown(self):
        def expired(deadline):
            self.clock.now = deadline
            raise m.AttemptExpired()
        with patch.object(m, "Cycle") as cycle:
            cycle.return_value.run.side_effect = expired
            with self.assertRaises(SystemExit) as caught:
                m.main()
        self.assertEqual(caught.exception.code, 75)
        self.assertEqual(self.clock.now, m.WORK_BUDGET)
        self.assertNotIn("Retry cooldown within the original attempt deadline", self.device.logs)

    def test_stop_during_retry_cooldown_propagates_without_further_sleep(self):
        with patch.object(self.clock, "sleep", side_effect=KeyboardInterrupt) as sleep, patch.object(m, "Cycle") as cycle:
            cycle.return_value.run.side_effect = m.FocusReadFailed()
            with self.assertRaises(KeyboardInterrupt):
                m.main()
        sleep.assert_called_once_with(1)

    def test_deadline_alarm_during_cooldown_keeps_original_retryable_exit(self):
        for error in (m.FocusReadFailed(), m.IdentityReadFailed(),
                      RuntimeError("Android reported an unresponsive or crashed application")):
            with self.subTest(error=type(error).__name__):
                with patch.object(self.clock, "sleep", side_effect=lambda seconds: m.expire_attempt(None, None)) as sleep:
                    with patch.object(m, "Cycle") as cycle:
                        cycle.return_value.run.side_effect = error
                        with self.assertRaises(SystemExit) as caught:
                            m.main()
                self.assertEqual(caught.exception.code, 75)
                sleep.assert_called_once_with(1)

    def test_system_exit_during_cooldown_is_not_treated_as_deadline_alarm(self):
        with patch.object(self.clock, "sleep", side_effect=SystemExit(130)) as sleep, patch.object(m, "Cycle") as cycle:
            cycle.return_value.run.side_effect = m.FocusReadFailed()
            with self.assertRaises(SystemExit) as caught:
                m.main()
        self.assertEqual(caught.exception.code, 130)
        sleep.assert_called_once_with(1)

    def test_existing_connection_checks_have_a_bounded_idle_cooldown(self):
        with patch.object(m, "Cycle") as cycle:
            cycle.return_value.run.return_value = "residual_connection_closed"
            m.main()
        self.assertEqual(self.clock.now, m.EXISTING_CONNECTION_IDLE_SECONDS)
        self.assertEqual(self.device.closed, 0)
        self.assertIn("Residual connection cleanup finished; pausing before a fresh app cycle", self.device.logs)

    def test_new_verified_connection_has_no_extra_idle_before_parent_interval(self):
        with patch.object(m, "Cycle") as cycle:
            cycle.return_value.run.return_value = "connected"
            m.main()
        self.assertEqual(self.clock.now, 0)
        self.assertEqual(self.device.closed, 0)
        self.assertNotIn("Assigned connection preserved; pausing before the next check", self.device.logs)


if __name__ == "__main__":
    unittest.main()
