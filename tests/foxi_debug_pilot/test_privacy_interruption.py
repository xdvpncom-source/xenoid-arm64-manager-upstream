"""Lost acknowledgements on the debug app's privacy refusal, with no real device."""
import unittest
from unittest.mock import patch

from .test_debug import ConnectionDevice, e
from .test_identity_recovery import notice
from .test_privacy import FormDevice, negative, privacy_form


def notification():
    w = notice()
    w["windows"][0].update(package=w["package"], root_package=w["package"])
    return w


class InterruptedFormDevice(FormDevice):
    def __init__(self):
        super().__init__()
        self.replacement = None  # The normal Foxi home, on the same WM token.
        self.failure = RuntimeError("Xenoid input tap was not confirmed: private backend detail")
        self.lose_second_reply = False
        self.ui_reads = 0

    def inspect_window(self, **kw):
        self.ui_reads += 1
        w = super().inspect_window(**kw)
        self.focus = "mCurrentFocus=Window{" + w["focus_observation"]["token"] + " u0 " + w["component"] + "}"
        return w

    def tap(self, x, y):
        if self.form is None:
            return super().tap(x, y)
        if self.form["component"] != e["MAIN"]:
            raise AssertionError("Unexpected pointer input on a system permission dialog")
        if (x, y) != e["center"](negative(self.form)["bounds"]):
            raise AssertionError("Only the current Do not consent target is valid")
        self.actions.append((x, y))
        if not self.refusals or self.lose_second_reply:
            self.refusals.append((x, y))
            self.sleep(6)
            self.form = self.replacement
            raise self.failure
        super().tap(x, y)

    def back(self):
        if self.form is None or self.form["component"] != e["NOTICE_WINDOW"]:
            raise AssertionError("Back outside the notification prompt")
        self.actions.append("notification")
        self.form = privacy_form()
        negative(self.form)["bounds"] = [175, 1810, 675, 1910]


class PrivacyInterruption(unittest.TestCase):
    def setUp(self):
        self.dev = InterruptedFormDevice()
        clock = patch.dict(e, time=self.dev.clock)
        clock.start()
        self.addCleanup(clock.stop)
        self.cycle = e["Cycle"](self.dev)

    def test_same_token_home_after_lost_reply_never_replays_input(self):
        self.cycle.run(360)
        self.assertEqual(self.dev.actions, ["open", (540, 1884), "connect", "close"])
        self.assertEqual(self.cycle.privacy_rechecks, 1)
        self.assertEqual(self.cycle.overlay_rechecks, 0)
        self.assertEqual(self.cycle.deadline, 360)
        self.assertIn("Privacy input unconfirmed reason=tap_unconfirmed", self.dev.logs)
        self.assertIn("Privacy interruption verified foreground=home, resuming observation", self.dev.logs)
        self.assertIn("Foxi final connection verified for current attempt", self.dev.logs)
        self.assertNotIn("Input sent: Do not consent on Foxi privacy form", self.dev.logs)
        self.assertNotIn("private backend detail", " ".join(self.dev.logs))

    def test_known_timeouts_can_only_recover_from_verified_replacement(self):
        for error, reason in (
                (RuntimeError("Native touch mapping timed out before injection"), "mapping_timeout_before_input"),
                (RuntimeError("Native touch deadline expired before injection"), "deadline_before_input"),
                (RuntimeError("ADB shell timed out after 5.3s"), "adb_timeout"),
                (TimeoutError("private backend detail"), "request_timeout")):
            with self.subTest(reason=reason):
                dev = InterruptedFormDevice()
                dev.failure = error
                with patch.dict(e, time=dev.clock):
                    e["Cycle"](dev).run(360)
                self.assertEqual(dev.actions, ["open", (540, 1884), "connect", "close"])
                self.assertIn("Privacy input unconfirmed reason=" + reason, dev.logs)
                self.assertNotIn(str(error), " ".join(dev.logs))

    def test_delayed_notification_then_back_requires_new_refusal_coordinates(self):
        self.dev.replacement = privacy_form()
        read = self.dev.inspect_window
        after = []

        def delayed(**kw):
            if self.dev.refusals and "notification" not in self.dev.actions:
                after.append(self.dev.now)
                if len(after) == 2:
                    return None
                if len(after) == 3:
                    self.dev.form = notification()
            return read(**kw)

        with patch.object(self.dev, "inspect_window", side_effect=delayed):
            self.cycle.run(360)
        self.assertEqual(self.dev.actions,
                         ["open", (540, 1884), "notification", (425, 1860), "connect", "close"])
        self.assertEqual(self.cycle.privacy_rechecks, 1)
        self.assertEqual(self.dev.logs.count("Input sent: Do not consent on Foxi privacy form"), 1)

    def confirm_interruption_by_notification(self):
        self.dev.replacement = notification()
        self.cycle.vpn_setup = True
        self.cycle.deadline = 360
        with self.assertRaises(e["ResumeObservation"]):
            self.cycle.process(self.dev.inspect_window(), 360)

    def test_transient_notice_without_back_does_not_authorize_another_refusal(self):
        self.confirm_interruption_by_notification()
        self.dev.form = privacy_form()
        self.cycle.process(self.dev.inspect_window(), 360)
        self.assertEqual(self.dev.actions, [(540, 1884)])

    def test_different_notice_cannot_rearm_the_form(self):
        self.confirm_interruption_by_notification()
        self.dev.form["focus_observation"]["token"] = "ee9"
        self.cycle.process(self.dev.inspect_window(), 360)
        self.cycle.process(self.dev.inspect_window(), 360)
        self.assertEqual(self.dev.actions, [(540, 1884), "notification"])

    def test_unconfirmed_back_leaves_the_original_refusal_consumed(self):
        self.confirm_interruption_by_notification()
        with patch.object(self.dev, "back", side_effect=RuntimeError("lost reply")), self.assertRaises(RuntimeError):
            self.cycle.process(self.dev.inspect_window(), 360)
        self.assertTrue(self.cycle.privacy_sent)
        self.assertEqual(self.dev.actions, [(540, 1884)])

    def test_second_lost_reply_stops_even_if_the_notification_returns(self):
        self.dev.replacement = notification()
        self.dev.lose_second_reply = True
        with self.assertRaises(RuntimeError):
            self.cycle.run(360)
        self.assertEqual(self.dev.actions, ["open", (540, 1884), "notification", (425, 1860)])
        self.assertEqual(self.cycle.privacy_rechecks, 1)

    def test_unchanged_form_waits_only_for_observation(self):
        self.dev.replacement = privacy_form()
        with self.assertRaises(RuntimeError):
            self.cycle.run(360)
        self.assertEqual(self.dev.actions, ["open", (540, 1884)])
        self.assertGreater(self.dev.ui_reads, 2)
        self.assertLess(self.dev.now, 68)  # 6 s for the lost reply, then at most 60 s of checks.

    def test_unknown_stop_or_runtime_change_never_retries(self):
        for error in ("private backend detail", "Device script is stopping",
                      "The assigned runtime changed during input readiness"):
            with self.subTest(error=error):
                dev = InterruptedFormDevice()
                dev.failure = RuntimeError(error)
                with patch.dict(e, time=dev.clock), self.assertRaises(RuntimeError):
                    e["Cycle"](dev).run(360)
                self.assertEqual(dev.actions, ["open", (540, 1884)])
                self.assertEqual(dev.ui_reads, 2)
                self.assertNotIn(error, " ".join(dev.logs))

    def test_incomplete_or_obstructed_home_cannot_prove_form_disappeared(self):
        for mode in ("empty", "label", "webview", "stale", "partial-notice", "foreign-root"):
            w = notification() if "notice" in mode else ConnectionDevice().inspect_window()
            if mode == "empty":
                w["controls"].clear()
            elif mode == "label":
                w["controls"].append(negative(privacy_form()))
            elif mode == "webview":
                w["controls"].append(dict(w["controls"][0], class_name="android.webkit.WebView",
                                          content_desc="", clickable=False))
            elif mode == "stale":
                w["focus_observation"]["elapsed_seconds"] = 6
            elif mode == "partial-notice":
                w["controls"].pop()
            elif mode == "foreign-root":
                w["windows"][0]["root_package"] = "other.app"
            with self.subTest(mode=mode):
                cycle = e["Cycle"](self.dev)
                cycle.vpn_setup = True
                self.dev.form = w
                self.assertFalse(cycle.observe_interruption("a123", self.dev.now + 360, privacy=True))
                self.assertFalse(self.dev.actions)

    def test_changed_identity_or_final_focus_does_not_resume(self):
        self.dev.form = None
        self.cycle.vpn_setup = True
        with patch.object(self.dev, "sha", "0" * 64), self.assertRaises(e["DebugBuildRequired"]):
            self.cycle.observe_interruption("a123", 360, privacy=True)
        cycle = e["Cycle"](self.dev)
        cycle.vpn_setup = True
        self.dev.focus = "mCurrentFocus=null"
        with patch.object(self.dev, "inspect_window", return_value=ConnectionDevice().inspect_window()):
            self.assertFalse(cycle.observe_interruption("a123", 360, privacy=True))
        self.assertFalse(self.dev.actions)

    def test_recheck_budget_survives_reopen_and_invalidates_old_route(self):
        self.dev.form = None
        self.cycle.vpn_setup = True
        self.cycle.check.previous = self.cycle.retry_observation = (object(), 0)
        self.assertFalse(self.cycle.observe_interruption("a123", 9, privacy=True))
        self.assertTrue(self.cycle.observe_interruption("a123", 360, privacy=True))
        self.assertIsNone(self.cycle.check.previous)
        self.assertIsNone(self.cycle.retry_observation)
        self.assertFalse(self.dev.actions)
        self.cycle.reopen(360)
        self.assertEqual(self.cycle.privacy_rechecks, 1)
        self.assertFalse(self.cycle.observe_interruption("a123", 360, privacy=True))
        self.assertEqual(self.dev.actions, ["open"])
