"""Synthetic Android responses for the panel's assignment-based VPN check."""
import importlib.util
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch


def load_script():
    spec = importlib.util.spec_from_file_location(
        "assigned_vpn", Path(__file__).resolve().parents[1] / "addons/assigned-vpn/assigned_vpn.py")
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"xenoid_device": types.SimpleNamespace(Device=object)}):
        spec.loader.exec_module(module)
    return module


vpn = load_script()
PACKAGE = "org.example.release"
MAIN = PACKAGE + "/com.example.ui.StartActivity"
UID = 10123


def snapshot(package=PACKAGE, component=MAIN, status="Connected", action="Disconnect"):
    window = dict(display_id=0, window_id=4, window_layer=1, window_type="TYPE_APPLICATION",
                  window_active=True, window_focused=True, window_bounds=[0, 0, 1080, 2400])
    root = dict(window, root_package=package, root_node_present_in_XML=True)
    proof = dict(schema="xenoid.wm-focus-observation/v1", exact_match=True, geometry_match=True,
                 token="a22f", user=0, display_id=0, package=package, component=component,
                 elapsed_seconds=0.1, hierarchy_state="available", active_application_windows=1)
    label = dict(window, package=package, enabled=True, resource_id="", content_desc="")
    controls = [
        dict(label, class_name="android.widget.TextView", text=status, clickable=False,
             bounds=[100, 200, 980, 300]),
        dict(label, class_name="android.widget.Button", text=action, clickable=True,
             bounds=[300, 600, 780, 1080]),
    ]
    return dict(package=package, component=component, display_id=0, stable=True, truncated=False,
                focus_observation=proof, windows=[root], controls=controls)


def networks(owner=UID, routes="0.0.0.0/0 -> 0.0.0.0 tun0", validated=True,
             state="CONNECTED", handle=734):
    features = "INTERNET&VALIDATED" if validated else "INTERNET&NOT_VALIDATED"
    return (
        "Current Networks:\n"
        f"  NetworkAgentInfo{{network{{102}} handle{{{handle}}} ni{{VPN {state}}} "
        f"nc{{[ Transports: VPN Capabilities: {features} OwnerUid: {owner} ]}} "
        f"lp{{{{InterfaceName: tun0 Routes: [{routes}]}}}}}}\n"
        "Network Requests:\n"
    )


class Clock:
    def __init__(self):
        self.now = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Android:
    """Only reply to expected SDK operations. No logcat or real device access."""

    def __init__(self):
        self.before = snapshot(status="Disconnected", action="Connect")
        self.after = snapshot()
        self.logs = []
        self.reads = []
        self.taps = []
        self.closed = 0
        self.opened = 0
        self.routes = [networks()]
        self.grant = "allow"
        self.pid_after = "2417"
        self.focus_after = MAIN
        self.token_after = "a22f"
        self.config = {"android_user": None, "package": None, "verify_apk": True}

    def app_package(self):
        return PACKAGE

    def settings(self):
        return self.config.copy()

    def configure_run(self, **settings):
        if settings.get("package") not in (PACKAGE, None) or not settings.get("verify_apk", True):
            raise AssertionError(settings)
        self.config.update(settings)
        return self.settings()

    def log(self, message):
        self.logs.append(message)

    def inspect_window(self, **kwargs):
        return self.after if self.taps else self.before

    def tap(self, x, y):
        if self.taps or (x, y) != (540, 840):
            raise AssertionError("Unexpected input")
        self.taps.append((x, y))

    def app_open(self):
        self.opened += 1

    def app_close(self):
        self.closed += 1
        return True

    def adb(self, args, timeout=None):
        if args == vpn.CRASH_FOCUS_COMMAND:
            component = self.focus_after if self.taps else MAIN
            token = self.token_after if self.taps else "a22f"
            return f"mCurrentFocus=Window{{{token} u0 {component}}}"
        if args[0] != "shell":
            raise AssertionError(args)
        cmd = args[1:]
        if cmd == ["am", "get-current-user"]:
            return "0"
        if cmd[:3] == ["cmd", "package", "path"] and cmd[-1] == PACKAGE:
            return "package:/data/app/~~Kk==/" + PACKAGE + "-1==/base.apk"
        if cmd[:1] == ["sha256sum"]:
            return "a" * 64 + "  " + cmd[1]
        if cmd[:4] == ["cmd", "package", "list", "packages"] and cmd[-1] == PACKAGE:
            return f"package:{PACKAGE} versionCode:732 uid:{UID}"
        if cmd[:3] == ["cmd", "package", "resolve-activity"] and PACKAGE in cmd:
            return MAIN
        if cmd[:3] == ["cmd", "appops", "get"] and cmd[-2:] == [PACKAGE, "ACTIVATE_VPN"]:
            return "ACTIVATE_VPN: " + self.grant
        if cmd == ["pidof", PACKAGE]:
            return self.pid_after if self.taps else "2417"
        if cmd == ["date", "+%s%3N"]:
            return "1760000000000"
        if cmd == ["dumpsys", "connectivity"]:
            record = self.routes[min(len(self.reads), len(self.routes) - 1)]
            self.reads.append(record)
            return record
        raise AssertionError(f"Unexpected shell call {cmd}")


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(vpn, "FOREGROUND_REPEAT_ROUNDS", False))
        self.device = Android()
        self.clock = Clock()
        self.enterContext(patch.object(vpn, "time", self.clock))
        self.enterContext(patch.object(vpn.signal, "setitimer"))

    def run_cycle(self):
        cycle = vpn.Cycle(self.device)
        self.assertEqual((cycle.package, cycle.main), (PACKAGE, MAIN))
        return cycle.run(90)

    def assert_blocked(self, exception=None):
        with self.assertRaises(exception or vpn.AttemptExpired):
            self.run_cycle()
        self.assertEqual(self.device.closed, 0)
        self.assertNotIn("QA cycle completed successfully", self.device.logs)

    def test_release_uses_assigned_route_and_ui_without_debug_logs(self):
        self.enterContext(patch.object(vpn, "BACKGROUND_VERIFIED_CONNECTIONS", False))
        self.assertEqual(self.run_cycle(), "connected")
        self.assertGreaterEqual(len(self.device.reads), 3)
        self.assertGreaterEqual(self.clock.now, vpn.CONNECTED_QUIET_SECONDS)
        self.assertEqual(self.device.taps, [(540, 840)])
        self.assertEqual((self.device.opened, self.device.closed), (1, 1))
        self.assertIn("App closed without clearing data", self.device.logs)
        self.assertIn("QA cycle completed successfully", self.device.logs)

    def test_persian_labels_work_in_the_assigned_app(self):
        self.enterContext(patch.object(vpn, "BACKGROUND_VERIFIED_CONNECTIONS", False))
        self.device.before = snapshot(status="متصل نیستید", action="اتصال")
        self.device.after = snapshot(status="متصل", action="قطع اتصال")
        self.run_cycle()
        self.assertEqual(self.device.closed, 1)

    def test_only_assigned_validated_default_route_is_accepted(self):
        for reason, record in {
            "wrong UID": networks(owner=UID + 1),
            "missing default route": networks(routes="10.0.0.0/8 -> 0.0.0.0 tun0"),
            "no VPN": "Current Networks:\nNetwork Requests:\n",
            "validation absent": networks(validated=False),
            "VPN disconnected": networks(state="DISCONNECTED"),
            "unreadable dump": "",
            "ambiguous VPN": networks().replace("Network Requests:", "") +
                networks(owner=UID + 1, handle=735).split("\n", 1)[1],
        }.items():
            with self.subTest(reason=reason):
                self.device = Android()
                self.clock.now = 0
                self.device.routes = [record]
                self.assert_blocked()
                self.assertTrue(self.device.reads)

    def test_recheck_after_ui_rejects_lost_route(self):
        self.device.routes = [networks(), networks(), networks(owner=10200)]
        self.assert_blocked()
        self.assertGreaterEqual(len(self.device.reads), 3)

    def test_pid_must_still_belong_to_same_attempt(self):
        self.device.pid_after = "8765"
        self.assert_blocked()

    def test_foreign_app_is_not_a_verified_home(self):
        self.device.after = snapshot("other.app", "other.app/.Home")
        self.device.focus_after = "other.app/.Home"
        self.assert_blocked()

    def test_wrong_activity_cannot_prove_connected_home(self):
        self.device.after = snapshot(component=PACKAGE + "/.Settings")
        self.device.focus_after = PACKAGE + "/.Settings"
        self.assert_blocked()

    def test_android_focus_must_still_match_snapshot(self):
        self.device.token_after = "fb45"
        self.assert_blocked()

    def test_disconnected_ui_overrides_validated_route(self):
        self.device.after = snapshot(status="Disconnected", action="Connect")
        self.assert_blocked()
        self.assertEqual(len(self.device.taps), 1)

    def test_stale_ui_cannot_verify_connection(self):
        self.device.after["focus_observation"]["elapsed_seconds"] = 20
        self.assert_blocked()

    def test_wrong_android_user_in_ui_cannot_verify_connection(self):
        self.device.after["focus_observation"]["user"] = 10
        self.assert_blocked()

    def test_webview_above_home_cannot_prove_connected_state(self):
        self.device.after["controls"].append({"class_name": "android.webkit.WebView"})
        self.assert_blocked()

    def test_grant_needed_even_for_a_validated_route(self):
        self.device.grant = "default"
        self.assert_blocked()

    def test_license_activity_is_never_dismissed_or_accepted(self):
        self.device.after = snapshot(component=PACKAGE + "/" + vpn.PLAY_LICENSE_ACTIVITY)
        self.assert_blocked(vpn.PlayLicenseRequired)
        self.assertEqual(len(self.device.taps), 1)

    def test_license_in_focus_blocks_even_if_ui_still_reports_home(self):
        self.device.focus_after = PACKAGE + "/" + vpn.PLAY_LICENSE_ACTIVITY
        self.assert_blocked(vpn.PlayLicenseRequired)


if __name__ == "__main__":
    unittest.main()
