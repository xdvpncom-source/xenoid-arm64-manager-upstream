"""Network-only checks. No devices, production traffic or app input."""
import os
from pathlib import Path
import runpy
import sys
import types
import unittest
from unittest.mock import patch


DIR = Path(__file__).resolve().parents[1] / "addons/foxi-network/debug-vpn"
BUILDER = runpy.run_path(str(DIR / "build.py"))
SAMPLE = """Current Networks:
  NetworkAgentInfo{network{123} handle{123456789} ni{VPN CONNECTED extra} lp{{InterfaceName: tun0 Routes: [ 0.0.0.0/0 -> 0.0.0.0 tun0 mtu 0,::/0 unreachable mtu 0 ]}} nc{[ Transports: VPN Capabilities: INTERNET&VALIDATED OwnerUid: 10123 ]}}
Status for known UIDs:
"""
PKG = "com.foxivpn.company"
# Minimal private-export interface used to exercise the generated wait loop in CI.
BASE = '''
import re, time
VPN_PACKAGE = "com.android.vpndialogs"
CRASH_FOCUS_COMMAND = ["shell", "focus"]
CRASH_FOCUS_HINTS = {"application error"}
CONNECTED_QUIET_SECONDS = CONNECTED_ROUTE_POLL_SECONDS = 5
CONNECT_RENDER_SECONDS = 6
POLL_SECONDS = 2
normalized = str.casefold
class PlayLicenseRequired(Exception): pass
class AttemptExpired(BaseException): pass
class RegenerationBlocked(RuntimeError): pass
def expire_attempt(*args): raise AttemptExpired()
def license_in_focus(focus): return "License" in focus

class Cycle:
    def await_connected_ready(self):
        guard()
        render = self.connect_at + CONNECT_RENDER_SECONDS - time.monotonic()
        if render > 0:
            time.sleep(min(render, max(0, deadline - time.monotonic())))
            guard()
        self.log("old")
        while True:
            if window:
                self.last_ad_window = window
                if window.get("package") == VPN_PACKAGE:
                    quiet_since = None
                    self.respond_to_vpn(window, deadline)
                else:
                    if handled:
                        quiet_since = None
                        continue
                    if self.check_dwell_return(window, deadline):
                        pass

    def confirm_no_vpn(self): pass

    def fixture(self):
        cycle.package = package
        if isinstance(error, RegenerationBlocked):
            return
        try:
            pass
        except (AttemptExpired, PlayLicenseRequired):
            pass
'''


def load_loop(raw):
    env = {"__name__": "network_fixture"}
    fake = types.ModuleType("xenoid_device")
    fake.Device = object
    with patch.dict(sys.modules, {"xenoid_device": fake}):
        exec(compile(raw, "<test-qa>", "exec"), env)
    return env


class Device:
    user = "0"
    uid = "10123"
    path = "/data/app/~~xyz/com.test-xyz/base.apk"
    grant = "ACTIVATE_VPN: allow; time=+1m"
    focus = "mCurrentFocus=null"
    dump = SAMPLE

    def app_package(self):
        return PKG

    def adb(self, args, timeout):
        assert timeout in (6, 10)
        values = {
            ("am", "get-current-user"): self.user,
            ("cmd", "package", "path", "--user", "0", PKG): "package:" + self.path,
            ("cmd", "package", "list", "packages", "-U", "--show-versioncode", "--user", "0", PKG):
                "package:" + PKG + " versionCode:45 uid:" + self.uid,
            ("sha256sum", self.path): self.sha + "  " + self.path,
            ("cmd", "appops", "get", "--user", "0", PKG, "ACTIVATE_VPN"): self.grant,
            ("dumpsys", "connectivity"): self.dump,
        }
        if args == self.focus_command:
            return self.focus
        return values[tuple(args[1:])]


class DebugNetworkTests(unittest.TestCase):
    def setUp(self):
        raw = os.environ.get("FLEET_QA_REV76")
        source = BUILDER["build"](Path(raw).read_bytes()) if raw else BUILDER["splice"](BASE)
        self.env = env = load_loop(source)
        self.now = 0
        env["time"] = types.SimpleNamespace(monotonic=lambda: self.now, sleep=self.sleep)
        env["expire_attempt"] = self.expire
        dev = self.device = Device()
        dev.sha = env["DEBUG_APK_SHA256"]
        dev.focus_command = env["CRASH_FOCUS_COMMAND"]
        self.logs = []
        self.cycle = types.SimpleNamespace(
            device=dev, user="current", package=PKG, connect_at=0, _attempt_deadline=300,
            log=self.logs.append, check_target_crash=lambda: None, invalidate_idle_monitor=lambda: None,
            observe_idle=lambda: None, vpn_pending=True, vpn_route_observed=False)
        self.check = self.cycle.debug_vpn_check = env["DebugVpnCheck"](self.cycle)
        self.wait = lambda: env["Cycle"].await_connected_ready(self.cycle)

    def expire(self, *args):
        raise self.env["AttemptExpired"]()

    def sleep(self, seconds):
        self.now += seconds

    def test_digest_required(self):
        passive = (DIR.parent / "health/collect.py").read_text()
        self.assertIn('DEBUG_APK_SHA256 = "' + self.env["DEBUG_APK_SHA256"] + '"', passive)
        with self.assertRaises(ValueError):
            BUILDER["build"](b"not the approved script")
        self.device.sha = "0" * 64
        with self.assertRaises(self.env["DebugBuildRequired"]):
            self.env["DebugVpnCheck"](self.cycle)

    def test_confirm_without_ui_hierarchy(self):
        self.assertTrue(self.wait())
        self.assertEqual(self.check.probes, 2)
        self.assertEqual(self.now, 11)
        self.assertFalse(self.cycle.vpn_pending)
        self.assertTrue(self.cycle.vpn_route_observed)
        self.assertEqual(sum(m.startswith("Assigned VPN route verified") for m in self.logs), 1)

    def test_change_during_validation(self):
        self.assertFalse(self.check.poll(300))
        self.now = 5
        self.device.dump = SAMPLE.replace("123456789", "123456790")
        self.assertFalse(self.check.poll(300))
        self.now = 10
        self.assertTrue(self.check.poll(300))

    def test_invalid_breaks_continuity(self):
        for changed in [SAMPLE.replace("10123", "10124"), SAMPLE.replace("&VALIDATED", ""),
                        SAMPLE.replace("0.0.0.0/0 -> 0.0.0.0 tun0", "0.0.0.0/0 unreachable"), ""]:
            with self.subTest(changed=changed):
                self.device.dump = SAMPLE
                check = self.env["DebugVpnCheck"](self.cycle)
                self.assertFalse(check.poll(300))
                self.sleep(5)
                self.device.dump = changed
                self.assertFalse(check.poll(300))
                self.sleep(5)
                self.device.dump = SAMPLE
                self.assertFalse(check.poll(300))
                self.sleep(5)
                self.assertTrue(check.poll(300))

    def test_unconfirmed_user_and_package(self):
        for field, value in (("uid", "10124"), ("user", "10"), ("path", "/data/app/other/base.apk")):
            with patch.object(self.device, field, value), self.assertRaises(self.env["DebugBuildRequired"]):
                self.check.poll(300)
            self.sleep(5)

    def test_consent_and_crash_are_preserved(self):
        for focus in ("mCurrentFocus=com.android.vpndialogs/Confirm", "Application Error", ""):
            with patch.object(self.device, "focus", focus):
                self.assertFalse(self.check.poll(300))
                self.assertIsNone(self.check.previous)
            self.sleep(5)

    def test_grant_alone_does_not_confirm(self):
        self.device.dump = SAMPLE.replace("VALIDATED", "NOT_VALIDATED")
        with self.assertRaises(self.env["AttemptExpired"]):
            self.wait()
        self.assertEqual(self.now, 300)
        self.assertFalse(self.cycle.vpn_route_observed)

    def test_disconnect_before_final_check(self):
        self.assertFalse(self.check.poll(300))
        self.sleep(5)
        self.device.grant = "ACTIVATE_VPN: ignore"
        self.assertFalse(self.check.poll(300))
        self.assertIsNone(self.check.previous)
        self.assertFalse(self.cycle.vpn_route_observed)

    def test_mid_sample_deadline(self):
        self.assertFalse(self.check.poll(300))
        self.now = 5
        read = self.check._read
        def delayed():
            result = read()
            self.sleep(4)
            return result
        with patch.object(self.check, "_read", delayed), self.assertRaises(self.env["AttemptExpired"]):
            self.check.poll(8)
        self.assertFalse(self.cycle.vpn_route_observed)

    def test_still_requires_authoritative_network_after_dialog(self):
        self.device.grant = "ACTIVATE_VPN: deny"
        self.cycle.observe_idle = lambda: {"package": self.env["VPN_PACKAGE"]}
        seen = []
        def dialog(window, deadline):
            seen.append(deadline)
            self.device.grant = "ACTIVATE_VPN: allow"
            self.cycle.observe_idle = lambda: None
        self.cycle.respond_to_vpn = dialog
        self.assertTrue(self.wait())
        self.assertEqual(seen, [300])
        self.assertEqual(self.check.probes, 3)

    def test_expired_or_ambiguous_evidence(self):
        self.assertFalse(self.check.poll(300))
        self.now = 22
        self.assertFalse(self.check.poll(300))
        self.now = 27
        self.device.grant = "ACTIVATE_VPN: allow\nACTIVATE_VPN: ignore"
        self.assertFalse(self.check.poll(300))
        self.assertIsNone(self.check.previous)
        self.now = 300
        with self.assertRaises(self.env["AttemptExpired"]):
            self.check.poll(300)


if __name__ == "__main__":
    unittest.main()
