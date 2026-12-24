"""A resumed permission activity with no input window can persist across launches."""
import unittest
from unittest.mock import patch

from .test_service_exit import ServiceDevice, e

SYSTEM = e["NOTICE_WINDOW"]
APP = "ActivityRecord{abcd u0 " + e["NOTICE_ACTIVITY"] + " t19}"
CALLER = "ActivityRecord{ef12 u0 " + e["MAIN"] + " t19}"
FOCUS = "mCurrentFocus=Window{fabc u0 " + SYSTEM + "}\nmFocusedApp=" + APP
ACTIVITIES = f"""Display #0 (activities from top to bottom):
    topResumedActivity={APP}
    * Hist  #1: {APP}
      launchedFromUid=10123 launchedFromPackage={e['DEBUG_PACKAGE']} launchedFromFeature=null userId=0
      Intent {{ act=android.content.pm.action.REQUEST_PERMISSIONS flg=0x800000 pkg=com.android.permissioncontroller }}
      resultTo={CALLER} resultWho=@android:requestPermissions: resultCode=240
    * Hist  #0: {CALLER}
"""
INPUTS = f"""FocusedApplications:
    displayId=0, name='{APP}', dispatchingTimeout=5000ms
  FocusedWindows: <none>
  FocusRequests:
    displayId=0, name='fabc {SYSTEM}' result='NO_WINDOW'
  Pointer Capture Requested: false
"""
SNAPSHOT = dict(package=e["NOTICE_PACKAGE"], component=SYSTEM, controls=[])


class DetachedNotice(unittest.TestCase):
    def setUp(self):
        self.dev = ServiceDevice()
        self.cycle = e["Cycle"](self.dev)
        self.cycle.vpn_setup = True
        self.launcher = self.dev.focus
        self.dev.focus = FOCUS
        self.initial = self.dev.adb
        self.activities, self.inputs = ACTIVITIES, INPUTS
        self.dev.adb = self.adb
        self.switch = True
        clock = patch.dict(e, time=self.dev.clock)
        clock.start()
        self.addCleanup(clock.stop)

    def adb(self, args, timeout):
        if args == ["shell", "dumpsys", "activity", "-a", "activities"]:
            return self.activities
        if args == ["shell", "dumpsys", "input"]:
            return self.inputs
        if args == ["shell", "am", "start", "--user", "0", "-a", "android.intent.action.MAIN",
                    "-c", "android.intent.category.HOME", "-n", e["LAUNCHER"]]:
            self.dev.actions.append("home")
            if self.switch:
                self.dev.focus = self.launcher
            return ""
        return self.initial(args, timeout)

    def sample(self):
        self.cycle.process(SNAPSHOT, 360)

    def test_wait_for_persistent_orphan_then_refresh_task_only_once(self):
        self.sample()
        self.dev.sleep(19)
        self.sample()
        self.assertEqual(self.dev.actions, [])
        self.dev.sleep(2)
        self.sample()
        self.assertEqual(self.dev.actions, ["home", "open"])
        self.dev.focus = FOCUS
        self.dev.sleep(25)
        self.sample()
        self.assertEqual(self.dev.actions, ["home", "open"])
        self.assertEqual(self.cycle.connect_count, 0)
        self.assertFalse(self.cycle.notify_handled)

    def test_caller_task_uid_prompt_and_window_must_all_match(self):
        check = e["detached_notice"]
        self.assertTrue(check(FOCUS, INPUTS, ACTIVITIES, 10123))
        for old, new in (("t19", "t20"), ("=10123", "=10124"), ("=240", "=241"),
                         ("userId=0", "userId=1"), ("REQUEST_PERMISSIONS", "OTHER"),
                         ("ef12 u0", "ef12 u1"), ("resultTo=", "unknown="),
                         ("Display #0", "Display #2"), ("topResumedActivity=", "mResumedActivity=")):
            with self.subTest(old=old):
                self.assertIsNone(check(FOCUS, INPUTS, ACTIVITIES.replace(old, new), 10123))
        for value in (INPUTS.replace("NO_WINDOW", "OK"), INPUTS.replace("fabc", "ab12"),
                      INPUTS.replace("displayId=0", "displayId=1"), INPUTS.replace("<none>", "active"),
                      INPUTS.replace("false", "true"), INPUTS + INPUTS, ""):
            self.assertIsNone(check(FOCUS, value, ACTIVITIES, 10123))
        for value in (FOCUS + "\n" + FOCUS, FOCUS.replace("u0", "u1"), FOCUS.replace("fabc", "ab12"), ""):
            self.assertIsNone(check(value, INPUTS, ACTIVITIES, 10123))

    def test_active_vpn_or_unknown_network_state_blocks_refresh(self):
        self.sample()
        self.dev.sleep(22)
        for dump in ("", "Current Networks:\n", self.dev.dump.replace("Transports: WIFI", "Transports: VPN")):
            self.dev.dump = dump
            self.sample()
        self.assertEqual(self.dev.actions, [])

    def test_transient_loss_resets_wait(self):
        self.sample()
        self.dev.sleep(19)
        self.inputs = INPUTS.replace("NO_WINDOW", "OK")
        self.sample()
        self.dev.sleep(10)
        self.inputs = INPUTS
        self.sample()
        self.assertEqual(self.dev.actions, [])

    def test_no_verified_launcher_means_no_second_open(self):
        self.switch = False
        self.sample()
        self.dev.sleep(22)
        self.sample()
        self.assertEqual(self.dev.actions, ["home"])

    def test_never_refresh_after_connect_or_during_vpn_setup_dialog(self):
        self.sample()
        self.dev.sleep(22)
        for key in ("sent", "connect_count", "notify_handled", "vpn_pending", "vpn_consent_focus"):
            with patch.object(self.cycle, key, True):
                self.cycle.refresh_detached_notice(SNAPSHOT, 360)
        self.cycle.refresh_detached_notice(SNAPSHOT, 40)
        self.assertEqual(self.dev.actions, [])

    def test_final_input_recheck_blocks_changed_focus(self):
        self.sample()
        self.dev.sleep(22)
        with patch.object(self.cycle, "read_focus", side_effect=[FOCUS, self.launcher]):
            self.sample()
        self.assertEqual(self.dev.actions, [])
