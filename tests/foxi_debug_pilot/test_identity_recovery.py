"""Reproduce the gap between observing a control and acknowledging input."""
import unittest
from unittest.mock import patch

from .test_close import overlay
from .test_debug import ConnectionDevice, e


def notice():
    w = overlay()
    package = "com.android.permissioncontroller"
    component = package + "/com.android.permissioncontroller.permission.ui.GrantPermissionsActivity"
    w.update(package=package, component=component)
    w["focus_observation"].update(package=package, component=component, token="d124")
    w["controls"] = [
        dict(w["controls"][0], clickable=True, package=package,
             resource_id=package + ":id/" + name, content_desc="Allow Foxi VPN notifications")
        for name in ("permission_allow_button", "permission_deny_button")
    ]
    return w


class IdentityRecovery(unittest.TestCase):
    def setUp(self):
        self.dev = ConnectionDevice()
        clock = patch.dict(e, time=self.dev.clock)
        clock.start()
        self.addCleanup(clock.stop)
        self.cycle = e["Cycle"](self.dev)

    def test_slow_package_read_then_notification_and_new_control_in_same_round(self):
        device = self.dev
        read_home, adb = device.inspect_window, device.adb
        current = ["first", "notice", "new"]
        path_requests = []

        def inspect(**kw):
            if not current:
                device.focus = ConnectionDevice.focus
                return read_home(**kw)
            device.sleep(.1)
            w = notice() if current[0] == "notice" else overlay()
            proof = w["focus_observation"]
            if current[0] == "new":
                proof.update(token="f125")
            device.focus = "mCurrentFocus=Window{" + proof["token"] + " u0 " + w["component"] + "}"
            return w

        def delayed_path(args, timeout):
            if args[:4] == ["shell", "cmd", "package", "path"]:
                path_requests.append(timeout)
                if current and current[0] == "first":
                    device.sleep(timeout)
                    current.pop(0)
                    raise RuntimeError("ADB shell timed out after 9.812s")
            return adb(args, timeout)

        def back():
            device.actions.append("back:" + current.pop(0))

        device.inspect_window = inspect
        device.adb = delayed_path
        device.back = back
        self.cycle.run(360)
        self.assertEqual(device.actions, ["open", "back:notice", "back:new", "connect", "close"])
        self.assertEqual(path_requests[:2], [10, 10])
        self.assertEqual(self.cycle.deadline, 360)
        self.assertEqual(self.cycle.focus_retries, 1)
        self.assertEqual(set(self.cycle.back_sent), {"f125"})
        self.assertIn("Identity read failed stage=overlay reason=adb_timeout seconds=10.000", device.logs)
        self.assertEqual(device.logs[-1], "QA cycle completed successfully")

    def test_new_identity_or_incomplete_read_blocks_input_even_after_retry(self):
        for result in (None, (self.dev.path, 20011)):
            cycle = e["Cycle"](self.dev)
            with self.subTest(result=result), patch.object(
                    cycle.check, "_identity", side_effect=[TimeoutError(), result]):
                with self.assertRaises(e["DebugBuildRequired"]):
                    cycle.process(overlay(), 360)
                self.assertFalse(cycle.back_sent)
                self.assertFalse(self.dev.actions)

    def test_transient_identity_read_invalidates_route_and_reconnect_evidence(self):
        c = self.cycle
        c.check.previous = c.retry_observation = (object(), 0)
        with patch.object(c.check, "_identity", side_effect=[
                RuntimeError("Native ownership wait exceeded its configured timeout"), c.check.identity]):
            with self.assertRaises(e["ResumeObservation"]):
                c.process(overlay(), 360)
        self.assertIsNone(c.check.previous)
        self.assertIsNone(c.retry_observation)
        self.assertFalse(c.back_sent)
        self.assertEqual(c.focus_retries, 1)
        self.assertFalse(self.dev.actions)

    def test_stop_binding_change_unknown_error_and_deadline_do_not_retry(self):
        for message, deadline in (
                ("Device script is stopping", 360),
                ("The assigned Android runtime changed during this iteration", 360),
                ("The registered instance changed while waiting for ownership", 360),
                ("private backend output", 360),
                ("ADB shell timed out after 9.9s", 30)):
            with self.subTest(message=message), patch.object(
                    self.cycle.check, "_identity", side_effect=RuntimeError(message)) as read:
                with self.assertRaises(e["IdentityReadFailed"]):
                    self.cycle.process(overlay(), deadline)
                self.assertEqual(read.call_count, 1)
                self.assertFalse(self.dev.actions)
                self.assertNotIn(message, " ".join(self.dev.logs))
        self.assertEqual(self.cycle.focus_retries, 0)

    def test_read_budget_is_shared_with_focus_checks(self):
        self.cycle.focus_retries = 1
        with patch.object(self.cycle.check, "_identity", side_effect=TimeoutError()) as read:
            with self.assertRaises(e["IdentityReadFailed"]):
                self.cycle.process(overlay(), 360)
        self.assertEqual(read.call_count, 2)
        self.assertEqual(self.cycle.focus_retries, 2)
        self.assertEqual(self.dev.now, 2)
        self.assertFalse(self.dev.actions)

    def test_slow_success_expires_original_observation(self):
        def late_read():
            self.dev.sleep(10.773)
            return self.cycle.check.identity

        with patch.object(self.cycle.check, "_identity", side_effect=late_read):
            self.cycle.process(overlay(), 360)
        self.assertIn("Close observation expired without input", self.dev.logs)
        self.assertFalse(self.cycle.back_sent)
        self.assertFalse(self.dev.actions)

    def test_unacknowledged_action_is_never_replayed(self):
        for point, method in ((None, "back"), ((5, 6), "tap")):
            with self.subTest(method=method), patch.object(
                    self.dev, method, create=True, side_effect=RuntimeError("private output")) as send:
                with self.assertRaises(RuntimeError):
                    self.cycle.send_overlay_input(point)
                self.assertEqual(send.call_count, 1)
                self.assertIn("Overlay input unconfirmed method=" + method + " reason=unclassified",
                              self.dev.logs)
        self.assertEqual(self.cycle.focus_retries, 0)
        self.assertNotIn("private output", " ".join(self.dev.logs))

    def test_window_reader_stops_on_ownership_loss(self):
        with patch.object(self.dev, "inspect_window", side_effect=RuntimeError(
                "The assigned Android runtime changed during this iteration")):
            with self.assertRaises(e["FocusReadFailed"]):
                self.cycle.process(overlay(), 360)
        self.assertFalse(self.dev.actions)
