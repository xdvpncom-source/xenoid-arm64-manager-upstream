"""Simulate a system-reported Foxi VPN service startup failure after Connect."""
import unittest
from unittest.mock import patch

from .test_debug import ConnectionDevice, e

PKG = e["DEBUG_PACKAGE"]
HOME = e["LAUNCHER"]
START = 1798065191000
FAIL = ("1798065193.123  408 24502 I am_crash: [1234,0," + PKG +
        ",950582854,android.app.RemoteServiceException$ForegroundServiceDidNotStartInTimeException,"
        "Context.startForegroundService() did not then call Service.startForeground(): "
        "ServiceRecord{abc u0 " + PKG + "/com.xdvpn.app.RayVpnService},main,1,1]")
EXIT = "1798065193.721  408 34655 I am_proc_died: [0,1234," + PKG + ",0,2]"
EVENTS = FAIL + "\n" + EXIT


class ServiceDevice(ConnectionDevice):
    logs_for_exit = EVENTS
    resolved = "com.android.launcher3/.uioverrides.QuickstepLauncher"
    absent = "ABSENT"

    def __init__(self):
        super().__init__()
        self.dump = self.dump.replace("VPN CONNECTED", "WIFI CONNECTED").replace("Transports: VPN", "Transports: WIFI")
        self.focus = "mCurrentFocus=Window{f90 u0 " + HOME + "}"
        self.after = None
        self.launcher = True

    def inspect_window(self, **kw):
        w = super().inspect_window(**kw)
        if self.launcher:
            w.update(package="com.android.launcher3", component=HOME)
            w["focus_observation"].update(token="f90", package=w["package"], component=HOME)
            if self.after:
                self.after(w)
        return w

    def adb(self, args, timeout):
        if args == ["shell", e["CHECK_ABSENT"]]:
            return self.absent
        if args[:4] == ["shell", "cmd", "package", "resolve-activity"]:
            return self.resolved
        if args[:5] == ["shell", "logcat", "-d", "-b", "events"]:
            assert "--uid=1000" in args
            return self.logs_for_exit
        return super().adb(args, timeout)

    def app_open(self):
        super().app_open()
        self.launcher = False
        self.focus = ConnectionDevice.focus
        self.dump = ConnectionDevice.dump
        self.tapped_ms = None


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.dev = ServiceDevice()
        self.dev.now = 12
        self.c = e["Cycle"](self.dev)
        self.c.connect_count = 1
        self.c.sent = self.c.vpn_setup = True
        self.c.attempt = (self.dev.pid, START)
        self.w = self.dev.inspect_window()
        clock = patch.dict(e, time=self.dev.clock)
        clock.start()
        self.addCleanup(clock.stop)

    def test_requires_matching_crash_and_subsequent_process_death(self):
        match = e["service_exit"]
        self.assertTrue(match(EVENTS, "1234", START))
        for lines in (EXIT, FAIL, EXIT + "\n" + FAIL, EVENTS.replace("1234,0,", "1234,1,"),
                      EVENTS.replace("0,1234,", "0,1235,"), EVENTS.replace("408 34655", "407 34655"),
                      EVENTS.replace(PKG, PKG + ":other"), EVENTS.replace("RayVpnService", "OtherService"),
                      EVENTS.replace("ForegroundServiceDidNotStartInTimeException", "OtherException")):
            self.assertFalse(match(lines, "1234", START))
        self.assertFalse(match(EVENTS, "1235", START))
        self.assertFalse(match(EVENTS, "1234", START + 2123))

    def test_relaunch_without_force_stop_and_require_new_connection(self):
        self.c.run(300)
        self.assertEqual(self.dev.actions, ["open", "connect", "close"])
        self.assertEqual(self.c.connect_count, 2)
        self.assertTrue(self.c.reopened)
        self.assertTrue(self.c.attempt[1] > START + 2721)
        self.assertEqual(self.dev.logs[-1], "QA cycle completed successfully")

    def test_never_reopen_when_live_or_unverified(self):
        for attr, val in (("absent", "3456"), ("absent", ""), ("resolved", "other/.Launcher"),
                          ("logs_for_exit", ""), ("dump", ConnectionDevice.dump),
                          ("focus", "mCurrentFocus=null")):
            with patch.object(self.dev, attr, val):
                self.c.process(self.w, 300)
        self.assertFalse(self.dev.actions)

    def test_check_new_pid_and_route_and_focus_again(self):
        for change in (lambda w: setattr(self.dev, "absent", "7654"),
                       lambda w: setattr(self.dev, "dump", ConnectionDevice.dump),
                       lambda w: w["focus_observation"].update(token="a123")):
            with patch.object(self.dev, "absent", self.dev.absent), patch.object(self.dev, "dump", self.dev.dump):
                self.dev.after = change
                self.c.process(self.w, 300)
        self.assertFalse(self.dev.actions)

    def test_shared_time_and_retry_limits(self):
        for attr, val in (("reopened", True), ("connect_count", 3)):
            with patch.object(self.c, attr, val), self.assertRaises(RuntimeError):
                self.c.process(self.w, 300)
        with self.assertRaises(RuntimeError):
            self.c.process(self.w, 30)
        self.assertFalse(self.dev.actions)
