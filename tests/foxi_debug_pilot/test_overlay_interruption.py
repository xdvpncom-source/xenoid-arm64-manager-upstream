"""A system notification can take focus while a native input request is in flight."""
import unittest
from unittest.mock import patch

from .test_completion import close_window, sdk
from .test_debug import ConnectionDevice, e
from .test_identity_recovery import notice


UNCONFIRMED = "Xenoid input tap was not confirmed: private backend detail"


class InterruptedDevice(ConnectionDevice, e["PilotDevice"]):
    clickable_controls = sdk["Device"].clickable_controls
    phase = "first"
    target = "notice"
    failure = UNCONFIRMED
    ui_reads = 0

    def inspect_window(self, **kw):
        self.ui_reads += 1
        self.sleep(.2)
        if self.phase == "home":
            w = super().inspect_window(**kw)
        elif self.phase == "notice":
            w = notice()
            w["windows"][0]["root_package"] = w["package"]
        else:
            w = close_window()
            # The old Activity token can survive a temporary loss of focus.
            w["focus_observation"]["token"] = "adc2"
        w["native_navigation_observation"] = "xenoid-native-navigation/v1:" + str(self.ui_reads)
        self.focus = "mCurrentFocus=Window{" + w["focus_observation"]["token"] + " u0 " + w["component"] + "}"
        return w

    def tap(self, x, y):
        if self.phase == "home":
            return super().tap(x, y)
        if self.phase == "notice":
            raise AssertionError("Unexpected pointer input on a permission dialog")
        self.actions.append((self.phase, self.ui_reads))
        if self.phase == "first":
            self.sleep(6)
            self.phase = self.target
            raise RuntimeError(self.failure)
        self.phase = "home"

    def back(self):
        if self.phase != "notice":
            raise AssertionError("Unexpected navigation outside notification")
        self.actions.append("notification")
        self.phase = "resumed"


class Interruption(unittest.TestCase):
    def setUp(self):
        self.dev = InterruptedDevice()
        clock = patch.dict(e, time=self.dev.clock)
        clock.start()
        self.addCleanup(clock.stop)
        self.cycle = e["Cycle"](self.dev)

    def test_interruption_then_notification_back_then_fresh_action(self):
        self.cycle.run(360)
        self.assertEqual(self.dev.actions, ["open", ("first", 2), "notification", ("resumed", 8),
                                            "connect", "close"])
        self.assertEqual(self.cycle.overlay_rechecks, 1)
        self.assertEqual(self.cycle.deadline, 360)
        self.assertEqual(self.cycle.connect_count, 1)
        self.assertIn("Overlay input unconfirmed method=tap reason=tap_unconfirmed", self.dev.logs)
        self.assertIn("Overlay interruption verified foreground=notification, resuming observation", self.dev.logs)
        self.assertNotIn("private backend detail", " ".join(self.dev.logs))
        self.assertEqual(self.dev.logs[-1], "QA cycle completed successfully")
        self.assertEqual(sum("Native Close requested" in line for line in self.dev.logs), 1)

    def test_home_after_lost_reply_never_replays_original_touch(self):
        self.dev.target = "home"
        self.cycle.run(360)
        self.assertEqual(self.dev.actions, ["open", ("first", 2), "connect", "close"])
        self.assertIn("Overlay interruption verified foreground=home, resuming observation", self.dev.logs)
        self.assertFalse(any("Native Close requested" in line for line in self.dev.logs))

    def test_unchanged_overlay_is_not_a_confirmed_transition(self):
        self.dev.target = "first"
        with self.assertRaises(RuntimeError):
            self.cycle.run(360)
        self.assertEqual(self.dev.actions, ["open", ("first", 2)])
        self.assertGreater(self.dev.ui_reads, 3)
        self.assertLess(self.dev.now, 45)

    def test_notification_arriving_after_the_broker_timeout(self):
        # Keep the first overlay visible until the notification takes focus.
        # The old offer stays consumed, even across a temporarily empty read.
        self.dev.target = "first"
        original = self.dev.inspect_window
        due = None

        def delayed(**kw):
            nonlocal due
            if self.dev.phase == "first" and len(self.dev.actions) > 1:
                if due is None:
                    due = self.dev.now + 18
                    return None
                if self.dev.now >= due:
                    self.dev.phase = "notice"
            return original(**kw)

        with patch.object(self.dev, "inspect_window", side_effect=delayed):
            self.cycle.run(360)
        self.assertIsNotNone(due)
        self.assertGreaterEqual(self.dev.now, due)
        self.assertEqual([x if isinstance(x, str) else x[0] for x in self.dev.actions],
                         ["open", "first", "notification", "resumed", "connect", "close"])
        self.assertEqual(self.cycle.overlay_rechecks, 1)

    def test_late_notification_with_incomplete_first_and_second_samples(self):
        self.dev.target = "first"
        original = self.dev.inspect_window
        arrived, reads = [], []

        def delayed(**kw):
            if self.dev.phase == "first" and len(self.dev.actions) > 1:
                if not arrived:
                    arrived.append(self.dev.now + 16)
                if self.dev.now >= arrived[0]:
                    self.dev.phase = "notice"
            w = original(**kw)
            if self.dev.phase == "notice":
                reads.append(self.dev.now)
                if len(reads) == 1:
                    w.update(controls=[], stable=False)
                if len(reads) == 3:
                    w["controls"].pop()
            return w

        with patch.object(self.dev, "inspect_window", side_effect=delayed):
            self.cycle.run(360)
        self.assertGreaterEqual(len(reads), 5)
        self.assertEqual(self.cycle.overlay_rechecks, 1)
        self.assertEqual([x if isinstance(x, str) else x[0] for x in self.dev.actions],
                         ["open", "first", "notification", "resumed", "connect", "close"])

    def test_foreground_change_never_waits_for_a_different_overlay_or_user(self):
        self.cycle.vpn_setup = True
        for mutate in (lambda w: w.update(package="com.example.other"),
                       lambda w: w.update(display_id=4),
                       lambda w: w["focus_observation"].update(user=10),
                       lambda w: w["focus_observation"].update(token="f02b")):
            w = self.dev.inspect_window()
            mutate(w)
            self.cycle.overlay_rechecks = 0
            with patch.object(self.dev, "inspect_window", return_value=w) as read:
                self.assertFalse(self.cycle.observe_interruption("adc2", 360))
                read.assert_called_once()
            self.assertFalse(self.dev.actions)

    def test_partial_notice_expires_without_input(self):
        self.cycle.vpn_setup = True
        self.dev.phase = "notice"
        w = self.dev.inspect_window()
        w.update(controls=[])
        with patch.object(self.dev, "inspect_window", return_value=w):
            self.assertFalse(self.cycle.observe_interruption("adc2", 360))
        self.assertLess(self.dev.now, 31)
        self.assertFalse(self.dev.actions)

    def test_unknown_stop_or_ownership_loss_never_continues(self):
        for error in ("Device script is stopping", "The registered Android container is stopped",
                      "The registered instance changed while waiting for ownership", "untrusted diagnostic"):
            with self.subTest(error=error):
                self.dev.failure = error
                self.dev.phase, self.dev.actions, self.dev.ui_reads = "first", [], 0
                with self.assertRaises(RuntimeError):
                    e["Cycle"](self.dev).run(360)
                self.assertEqual(self.dev.actions, ["open", ("first", 2)])
                self.assertEqual(self.dev.ui_reads, 2)

    def test_timing_classification_and_shared_round_budget(self):
        self.assertEqual(e["overlay_input_reason"](RuntimeError("Native touch mapping timed out before injection")),
                         "mapping_timeout_before_input")
        self.assertEqual(e["overlay_input_reason"](RuntimeError("Native touch deadline expired before injection")),
                         "deadline_before_input")
        self.dev.phase = "notice"
        self.cycle.vpn_setup = True
        self.cycle.check.previous = self.cycle.retry_observation = (object(), 0)
        self.assertFalse(self.cycle.observe_interruption("adc2", 9))
        self.assertTrue(self.cycle.observe_interruption("adc2", 360))
        self.assertFalse(self.dev.actions)
        self.assertIsNone(self.cycle.check.previous)
        self.assertIsNone(self.cycle.retry_observation)
        self.cycle.reopen(360)
        self.assertFalse(self.cycle.observe_interruption("adc2", 360))
        self.assertEqual(self.dev.ui_reads, 2)

    def test_changed_identity_or_hash_never_authorizes_a_new_window(self):
        self.cycle.vpn_setup = True
        self.dev.phase = "notice"
        for attr, value in (("uid", "10202"), ("sha", "0" * 64), ("user", "10")):
            with self.subTest(attr=attr), patch.object(self.dev, attr, value):
                self.cycle.overlay_rechecks = 0
                with self.assertRaises(e["DebugBuildRequired"]):
                    self.cycle.observe_interruption("adc2", 360)
                self.assertFalse(self.dev.actions)
                self.assertEqual(self.dev.ui_reads, 0)

    def test_incomplete_or_unrecognized_replacement_is_rejected(self):
        self.dev.phase = "notice"
        for change in (
                lambda w: w.update(stable=False),
                lambda w: w["controls"].pop(),
                lambda w: w["windows"][0].update(root_package="other"),
                lambda w: w["focus_observation"].update(user=10),
                lambda w: w["focus_observation"].update(elapsed_seconds=6),
                lambda w: w["focus_observation"].update(active_application_windows=2)):
            w = self.dev.inspect_window()
            change(w)
            self.assertIsNone(self.cycle.transition_target(w))
        self.assertFalse(self.dev.actions)

    def test_mismatch_on_second_read_or_final_focus_does_not_resume(self):
        self.cycle.vpn_setup = True
        self.dev.phase = "notice"
        before, after = self.dev.inspect_window(), self.dev.inspect_window()
        after["focus_observation"].update(token="bbbb")
        with patch.object(self.dev, "inspect_window", side_effect=[before, after]):
            self.assertFalse(self.cycle.observe_interruption("adc2", 360))
        self.cycle.overlay_rechecks = 0
        self.dev.focus = "mCurrentFocus=null"
        with patch.object(self.dev, "inspect_window", return_value=before):
            self.assertFalse(self.cycle.observe_interruption("adc2", 360))
        self.assertFalse(self.dev.actions)

    def test_vpn_prompt_requires_active_attempt_and_assigned_requester_without_input(self):
        w = notice()
        pkg, component = e["VPN_PACKAGE"], e["VPN_CONFIRM"]
        w.update(package=pkg, component=component)
        w["focus_observation"].update(package=pkg, component=component)
        w["windows"][0].update(root_package=pkg)
        button, warning = w["controls"]
        button.update(package=pkg, class_name="android.widget.Button", resource_id="android:id/button1",
                      window_bounds=w["windows"][0]["window_bounds"])
        warning.update(package=pkg, resource_id=pkg + ":id/warning", clickable=False)
        self.dev.focus = "mCurrentFocus=Window{d124 u0 " + component + "}"
        self.cycle.vpn_setup = True
        self.assertIsNone(self.cycle.transition_target(w))
        self.cycle.sent = True
        record = "ActivityRecord{a12 u0 " + component + " t123}"
        activities = ("Display #0 (activities from top to bottom):\n"
                      "  topResumedActivity=" + record + "\n  * Hist #0: " + record + "\n"
                      "     launchedFromUid=10123 launchedFromPackage=" + self.dev.app_package() + " userId=0\n")
        for uid, expected in (("10999", False), ("10123", True)):
            self.cycle.overlay_rechecks = 0
            with self.subTest(uid=uid), patch.object(self.dev, "inspect_window", return_value=w), patch.object(
                    self.cycle.check, "_shell", return_value=activities.replace("10123", uid)):
                with patch.object(self.cycle.check, "_identity", return_value=self.cycle.check.identity):
                    self.assertEqual(self.cycle.observe_interruption("adc2", 360), expected)
            self.assertIsNone(self.cycle.vpn_consent_focus)
            self.assertFalse(self.dev.actions)
