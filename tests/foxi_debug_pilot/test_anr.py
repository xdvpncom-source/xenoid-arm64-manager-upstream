"""Offline system ANR recovery. Exercise the host window parser and named selector."""
import sys
import unittest
from unittest.mock import Mock, patch

from . import ROOT
from .test_debug import ConnectionDevice, e

with patch.object(sys, "path", [str(ROOT / "qa")] + sys.path):
    import script_host as host


PACKAGE = e["DEBUG_PACKAGE"]
ANR = ("mCurrentFocus=Window{cafe u0 Application Not Responding: " + PACKAGE + "}\n"
       "mFocusedApp=ActivityRecord{abc u0 " + e["MAIN"] + "} t12}")
HOME = ConnectionDevice.focus
WAIT = ('<node package="android" class="android.widget.TextView" resource-id="android:id/aerr_wait" '
        'enabled="true" clickable="true" text="Wait" bounds="[30,160][230,220]"/>')
CLOSE = WAIT.replace("aerr_wait", "aerr_close").replace("Wait", "Close app").replace(
    "[30,160][230,220]", "[30,80][230,140]")


class AnrDevice(ConnectionDevice):
    focus = ANR
    wait = WAIT

    def __init__(self):
        super().__init__()
        self.broker = host.Broker(None, lambda *_: None, config={"command_timeout": 10})
        self.broker.adb = Mock(side_effect=lambda *_: "DisplayFrames w=300 h=480 r=0\n" + self.focus)
        self.broker.official_tap = Mock(return_value=True)
        self.dump = self.dump.replace("VPN CONNECTED", "WIFI CONNECTED").replace("Transports: VPN", "Transports: WIFI")
        self.read_count = 0

    def inspect_window(self, **kw):
        self.read_count += 1
        xml = ('<displays><display id="0"><window id="2" type="TYPE_SYSTEM" layer="6" '
               'active="true" focused="true" bounds="[0,40][300,350]"><hierarchy>'
               '<node package="android" bounds="[0,40][300,350]">' + CLOSE + self.wait +
               '</node></hierarchy></window></display></displays>')
        self.broker.ui_hierarchy = Mock(return_value=xml)
        return self.broker.inspect_window(**kw)

    def app_tap(self, resource_id):
        assert resource_id == "android:id/aerr_wait"
        self.broker.ui_hierarchy = Mock(return_value="<hierarchy>" + CLOSE + self.wait + "</hierarchy>")
        result = self.broker.app_test_action("app-tap", [resource_id])
        if result:
            self.broker.official_tap.assert_called_once_with(130, 190)
            self.actions.append("wait")
        return result


class TestAnr(unittest.TestCase):
    def setUp(self):
        self.d = AnrDevice()
        self.c = e["Cycle"](self.d)
        self.c.deadline = 350

    def recover(self, deadline=350):
        with patch.dict(e, time=self.d.clock):
            return e["recover_anr"](self.c, deadline)

    def test_real_host_system_window_shape_and_prelaunch_wait(self):
        w = self.d.inspect_window(windows=True)
        self.assertEqual(w["component"], "Application Not Responding: " + PACKAGE)
        self.assertEqual(w["package"], "android")
        self.assertEqual(w["focus_observation"]["active_application_windows"], 0)
        self.assertTrue(self.recover())
        self.assertEqual(self.d.actions, ["wait"])
        self.assertGreaterEqual(self.d.read_count, 3)

    def test_slow_anr_window_still_needs_two_matching_reads_and_fresh_focus(self):
        def slow_read(**kw):
            w = AnrDevice.inspect_window(self.d, **kw)
            w["focus_observation"]["elapsed_seconds"] = 8.79
            self.d.sleep(8.79)
            return w
        self.d.inspect_window = slow_read
        self.assertTrue(self.recover())
        self.assertEqual(self.d.actions, ["wait"])

    def test_expired_anr_view_is_not_used(self):
        def stale_read(**kw):
            w = AnrDevice.inspect_window(self.d, **kw)
            w["focus_observation"]["elapsed_seconds"] = 19
            return w
        self.d.inspect_window = stale_read
        self.assertFalse(self.recover())
        self.assertEqual(self.d.actions, [])

    def test_persistent_startup_anr_runs_one_fresh_session(self):
        def reopen():
            self.d.actions.append("open")
            self.d.focus = HOME
            self.d.dump = ConnectionDevice.dump
            self.d.inspect_window = lambda **kw: ConnectionDevice.inspect_window(self.d, **kw)
        self.d.app_open = reopen
        with patch.dict(e, time=self.d.clock):
            self.c.run(350)
        self.assertEqual(self.d.actions, ["wait", "close", "open", "connect", "close"])
        self.assertEqual(self.d.logs[-1], "QA cycle completed successfully")

    def test_hang_after_connect_discards_all_pre_restart_evidence(self):
        self.d.focus = HOME
        self.d.inspect_window = lambda **kw: ConnectionDevice.inspect_window(self.d, **kw)

        def open_app():
            if "wait" in self.d.actions:
                self.d.focus = HOME
                self.d.tapped_ms = None
                self.d.dump = ConnectionDevice.dump
                self.d.inspect_window = lambda **kw: ConnectionDevice.inspect_window(self.d, **kw)
            self.d.actions.append("open")

        def tap(x, y):
            ConnectionDevice.tap(self.d, x, y)
            if "wait" not in self.d.actions:
                self.d.focus = ANR
                self.d.inspect_window = lambda **kw: AnrDevice.inspect_window(self.d, **kw)

        self.d.app_open = open_app
        self.d.tap = tap
        with patch.dict(e, time=self.d.clock):
            self.c.run(350)
        self.assertEqual(self.d.actions, ["open", "connect", "wait", "close", "open", "connect", "close"])
        self.assertEqual(self.c.connect_count, 2)
        self.assertEqual(self.d.logs.count("Foxi final connection verified for current attempt"), 1)

    def test_unknown_root_or_obscured_wait_blocks_action(self):
        read = self.d.inspect_window
        def altered(**kw):
            w = read(**kw)
            if self.cover:
                w["windows"].append(dict(window_layer=7, window_bounds=[0, 0, 300, 480]))
            else:
                w["windows"][0]["root_package"] = "other.app"
            return w
        self.d.inspect_window = altered
        for self.cover in (True, False):
            self.assertFalse(self.recover())
        self.assertEqual(self.d.actions, [])

    def test_repeated_anr_relaunches_once_preserving_round_budget(self):
        self.c.connect_count = 1
        self.c.sent = True
        self.c.attempt = (self.d.pid, self.d.millis())
        self.c.check.previous = ("old", 0)
        self.assertTrue(self.recover())
        self.assertIsNone(self.c.check.previous)
        self.assertTrue(self.c.sent)
        self.d.focus = ANR.replace("cafe", "caff")
        start = self.d.now
        self.assertTrue(self.recover())
        self.assertGreaterEqual(self.d.now - start, 10)
        self.assertEqual(self.d.actions, ["wait", "close", "open"])
        self.assertTrue(self.c.vpn_setup)
        self.assertTrue(self.c.reopened)
        self.assertFalse(self.c.sent)
        self.assertIsNone(self.c.attempt)
        self.assertEqual(self.c.connect_count, 1)
        self.assertEqual(self.c.deadline, 350)
        self.assertFalse(self.recover())
        self.assertEqual(self.d.actions, ["wait", "close", "open"])

    def test_active_vpn_or_partial_snapshot_blocks_relaunch(self):
        self.assertTrue(self.recover())
        for dump in (ConnectionDevice.dump, "", "Current Networks:\nStatus for known UIDs:\n"):
            self.d.dump = dump
            self.assertFalse(self.recover())
        self.assertEqual(self.d.actions, ["wait"])

    def test_never_act_for_slow_app_crash_other_app_or_user(self):
        for state in (HOME, ANR.replace("u0", "u1"), ANR.replace(PACKAGE, "other.app"),
                      ANR.replace("Not Responding", "Error"), ANR + "\n" + ANR,
                      ANR.replace(PACKAGE, PACKAGE + ":service", 1),
                      ANR.replace(e["MAIN"], "other.app/.Main"),
                      "WINDOW MANAGER LAST ANR\n" + ANR, "mCurrentFocus=null"):
            self.d.focus = state
            self.assertFalse(self.recover())
        self.assertEqual(self.d.actions, [])

    def test_only_unique_enabled_wait(self):
        for control in ("", WAIT + WAIT, WAIT.replace("android:id/aerr_wait", "android:id/button1"),
                        WAIT.replace("android", "fake", 1), WAIT.replace('enabled="true"', 'enabled="false"')):
            self.d.wait = control
            self.assertFalse(self.recover())
        self.assertEqual(self.d.actions, [])

    def test_user_change_or_apk_replacement(self):
        for attr, change in (("user", "1"), ("sha", "0" * 64)):
            with patch.object(self.d, attr, change):
                with self.assertRaises(e["DebugBuildRequired"]):
                    self.recover()
        self.assertEqual(self.d.actions, [])

    def test_pid_conflict_or_multiple_instances(self):
        self.c.attempt = ("9999", self.d.millis())
        self.assertFalse(self.recover())
        self.c.attempt = None
        self.d.pid = "1234 9999"
        self.assertFalse(self.recover())
        self.assertEqual(self.d.actions, [])

    def test_time_or_connect_budget_exhausted(self):
        self.assertFalse(self.recover(4))
        self.assertTrue(self.recover())
        self.assertFalse(self.recover(30))
        self.c.connect_count = e["MAX_CONNECTS"]
        self.assertFalse(self.recover())
        self.assertEqual(self.d.actions, ["wait"])

    def test_process_changed_after_wait(self):
        self.assertTrue(self.recover())
        self.d.pid = "9876"
        self.assertFalse(self.recover())
        self.assertEqual(self.d.actions, ["wait"])

    def test_spontaneous_return_during_grace(self):
        def resume(seconds):
            self.d.sleep(seconds)
            self.d.focus = HOME
        self.d.clock.sleep = resume
        self.assertTrue(self.recover())
        self.assertEqual(self.d.actions, [])

    def test_change_at_last_read_blocks_relaunch(self):
        self.assertTrue(self.recover())
        read = self.d.inspect_window
        self.d.read_count = 0
        def switch(**kw):
            window = read(**kw)
            if self.d.read_count == 2:
                setattr(self.d, self.field, self.change)
            return window
        self.d.inspect_window = switch
        for self.field, self.change in (("pid", "1235"), ("focus", HOME), ("dump", ConnectionDevice.dump)):
            with patch.object(self.d, self.field, getattr(self.d, self.field)):
                self.d.read_count = 0
                self.assertFalse(self.recover())
        self.assertEqual(self.d.actions, ["wait"])
