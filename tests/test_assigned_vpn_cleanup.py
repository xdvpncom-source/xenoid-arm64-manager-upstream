"""One-off cleanup scope, transition limits and in-command foreground guard."""
import copy
import importlib.util
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_assigned_vpn_continue as support

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("stuck_cleanup_test", ROOT / "addons/assigned-vpn/stuck_cleanup.py")
cleanup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cleanup)
PACKAGE = "org.example.vpn"
MAIN = PACKAGE + "/org.example.MainActivity"
AD = PACKAGE + "/com.google.android.gms.ads.AdActivity"
STORE = "com.android.vending/com.google.android.finsky.activities.MainActivity"
LAUNCHER = "com.android.launcher3/com.android.launcher3.uioverrides.QuickstepLauncher"


def window(kind="ad", token="a123"):
    component = {"ad": AD, "home": MAIN, "store": STORE, "launcher": LAUNCHER,
                 "other": "org.other/org.other.Main"}[kind]
    package = component.partition("/")[0]
    proof = dict(schema="xenoid.wm-focus-observation/v1", exact_match=True,
                 geometry_match=True, display_id=0, token=token, user=0,
                 package=package, component=component, elapsed_seconds=.2,
                 basis="independent_wm_focus_pair", geometry=[1080, 2400, 0])
    return dict(package=package, component=component, display_id=0, stable=True,
                truncated=False, focus_observation=proof, controls=[],
                is_home=kind == "home", is_launcher=kind == "launcher")


class Device:
    def __init__(self, windows):
        self.windows = copy.deepcopy(windows)
        self.last = self.windows[-1]
        self.calls = []
        self.logs = []
        self.replies = []
        self.error = None
        self.identity_error = None
        self.focus_ok = True

    def adb(self, args, timeout=None):
        self.calls.append((args, timeout))
        if self.error:
            raise self.error
        return self.replies.pop(0) if self.replies else "KEY_SENT\n"

    def log(self, message):
        self.logs.append(message)

    def app_open(self):
        raise AssertionError("Cleanup must not launch an application")

    app_close = app_reset = app_open


class Cycle:
    package = PACKAGE
    main = MAIN
    canonical_component = staticmethod(support.m.Cycle.canonical_component)
    paired_focus = support.m.Cycle.paired_focus

    def __init__(self, device):
        self.device = device
        self.checks = []
        device.cycle = self

    def observe(self):
        if self.device.windows:
            self.device.last = self.device.windows.pop(0)
        return copy.deepcopy(self.device.last)

    def confirmed_home(self, w):
        return w.get("is_home") is True and not any("webview" in n.get("class_name", "").lower()
                                                   for n in w.get("controls", ()))

    def launcher_token(self, w):
        return w["focus_observation"]["token"] if w.get("is_launcher") else None

    def has_focus(self, *args, **kwargs):
        return self.device.focus_ok

    def verify_action_identity(self, stage, deadline):
        self.checks.append(stage)
        if self.device.identity_error:
            raise self.device.identity_error


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock()
        self.enterContext(patch.object(cleanup, "_cleanup_time", self.clock))
        self.enterContext(patch.object(cleanup, "Cycle", Cycle, create=True))

    def run_case(self, snapshots, *, store_allowed=False, expected=None, budget=90, device=None):
        d = device if device is not None else Device(snapshots)
        first = snapshots[0]
        expected = expected if expected is not None else [dict(token=first["focus_observation"]["token"],
                                                              component=first["component"])]
        return d, cleanup.run_cleanup(d, expected, store_allowed=store_allowed, budget=budget)

    def test_ad_to_two_verified_home_observations(self):
        d, result = self.run_case([window(), window("home", "b123"), window("home", "b123")])
        self.assertEqual(result, {"status": "cleared", "back_count": 1, "reason": "assigned_home_verified"})
        self.assertEqual(len(d.calls), 1)
        self.assertEqual(d.calls[0][1], 8)
        self.assertTrue(d.cycle.checks)

    def test_already_clear_does_not_send_input(self):
        d, result = self.run_case([window("home"), window("home")])
        self.assertEqual(result["status"], "already_clear")
        self.assertFalse(d.calls)

    def test_changed_initial_window_is_untouched(self):
        d, result = self.run_case([window()], expected=[dict(token="ffff", component=AD)])
        self.assertEqual(result["status"], "changed")
        self.assertFalse(d.calls)

    def test_store_requires_authorization(self):
        d, result = self.run_case([window("store")])
        self.assertEqual(result["status"], "changed")
        self.assertFalse(d.calls)

    def test_store_to_ad_to_home_uses_two_distinct_tokens(self):
        d, result = self.run_case([window("store"), window("ad", "b123"), window("ad", "b123"),
                                   window("home", "c123"), window("home", "c123")], store_allowed=True)
        self.assertEqual((result["status"], result["back_count"]), ("cleared", 2))
        self.assertEqual(len(d.calls), 2)

    def test_store_to_verified_launcher_is_reported_without_opening_app(self):
        d, result = self.run_case([window("store"), window("launcher", "b123"),
                                   window("launcher", "b123")], store_allowed=True)
        self.assertEqual((result["status"], result["back_count"]), ("launcher_returned", 1))
        self.assertEqual(len(d.calls), 1)

    def test_unrelated_foreground_after_back_stops(self):
        d, result = self.run_case([window(), window("other", "b123")])
        self.assertEqual(result["status"], "changed")
        self.assertEqual(len(d.calls), 1)

    def test_same_token_receives_only_one_back(self):
        d, result = self.run_case([window()])
        self.assertEqual((result["status"], result["back_count"]), ("unresolved", 1))
        self.assertEqual(result["reason"], "unchanged_after_back")
        self.assertEqual(len(d.calls), 1)

    def test_three_transition_limit(self):
        snapshots = [window(token=token) for token in ("a1", "b2", "b2", "c3", "c3", "d4", "d4")]
        d, result = self.run_case(snapshots)
        self.assertEqual(result["reason"], "attempt_limit")
        self.assertEqual(len(d.calls), 3)

    def test_short_budget_sends_no_input(self):
        d, result = self.run_case([window()], budget=5)
        self.assertEqual(result["reason"], "budget_exhausted")
        self.assertFalse(d.calls)

    def test_identity_change_stops_before_command(self):
        d = Device([window()]); d.identity_error = RuntimeError("identity changed")
        with self.assertRaisesRegex(RuntimeError, "identity changed"):
            self.run_case([window()], device=d)
        self.assertFalse(d.calls)

    def test_unknown_command_reply_is_never_retried(self):
        for reply in ("", "KEY_SENT\nextra", "unrecognized"):
            with self.subTest(reply=reply):
                d = Device([window()]); d.replies = [reply]
                with self.assertRaisesRegex(RuntimeError, "not confirmed"):
                    self.run_case([window()], device=d)
                self.assertEqual(len(d.calls), 1)
        d = Device([window()]); d.error = TimeoutError("reply lost")
        with self.assertRaisesRegex(RuntimeError, "not confirmed"):
            self.run_case([window()], device=d)
        self.assertEqual(len(d.calls), 1)

    def test_guard_rejection_is_changed_without_retry(self):
        d = Device([window()]); d.replies = ["KEY_SKIPPED\n"]
        _, result = self.run_case([window()], device=d)
        self.assertEqual((result["status"], result["back_count"]), ("changed", 0))
        self.assertEqual(len(d.calls), 1)

    def test_nonzero_user_or_display_and_unstable_proof_are_rejected(self):
        for field, value in (("user", 10), ("display_id", 1), ("exact_match", False),
                             ("basis", "legacy_compound_uncredited")):
            with self.subTest(field=field):
                w = window(); w["focus_observation"][field] = value
                d, result = self.run_case([w])
                self.assertEqual(result["status"], "changed")
                self.assertFalse(d.calls)

    def test_invalid_expected_command_text_is_rejected(self):
        for component in (AD + "; id", "org.example/Activity$(id)"):
            d = Device([window()])
            with self.assertRaises(ValueError):
                self.run_case([window()], device=d, expected=[dict(token="a123", component=component)])
            self.assertFalse(d.calls)

    def test_one_source_can_carry_up_to_128_confirmed_windows(self):
        expected = [dict(token=format(i + 1, "x"), component=AD) for i in range(127)]
        expected.append(dict(token="a123", component=AD))
        d, result = self.run_case([window(), window("home", "b123"), window("home", "b123")],
                                  expected=expected)
        self.assertEqual(result["status"], "cleared")
        with self.assertRaises(ValueError):
            self.run_case([window()], expected=expected + [dict(token="ffff", component=AD)])

    def test_guard_checks_native_user_and_focus_immediately_before_key(self):
        d = Device([window()]); cleanup._cleanup_guarded_back(d, ("a123", AD, (1080, 2400, 0)))
        args, timeout = d.calls[0]
        self.assertEqual(timeout, 8)
        self.assertEqual(args[0], "shell")
        command = shlex.split(args[1])
        self.assertEqual(command[:6], ["timeout", "-s", "KILL", "5", "sh", "-c"])
        body, name, expected = command[6:]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scripts = {
                "am": '#!/bin/sh\nprintf "%s\\n" "$CLEANUP_FAKE_USER"\n',
                "dumpsys": '#!/bin/sh\nprintf "%s\\n" "$CLEANUP_FAKE_FOCUS"\n',
                "input": '#!/bin/sh\nprintf "%s\\n" "$*" >> "$CLEANUP_INPUT_LOG"\n',
            }
            for filename, text in scripts.items():
                p = root / filename; p.write_text(text); p.chmod(0o700)
            log = root / "keys"
            env = dict(os.environ, PATH=str(root)+os.pathsep+os.environ.get("PATH", ""),
                       CLEANUP_INPUT_LOG=str(log))
            for user, focus, wanted in (
                ("0", "  mCurrentFocus="+expected, "KEY_SENT"),
                ("10", "  mCurrentFocus="+expected, "KEY_SKIPPED"),
                ("0", "  mCurrentFocus=Window{ffff u0 "+AD+"}", "KEY_SKIPPED"),
                ("0", "  mCurrentFocus="+expected+"\n  mCurrentFocus="+expected, "KEY_SKIPPED"),
            ):
                log.unlink(missing_ok=True)
                env.update(CLEANUP_FAKE_USER=user, CLEANUP_FAKE_FOCUS=focus)
                result = subprocess.run(["/bin/sh", "-c", body, name, expected], env=env,
                                        capture_output=True, text=True, timeout=5, check=True)
                self.assertEqual(result.stdout.strip(), wanted)
                self.assertEqual(log.read_text().strip() if log.exists() else None,
                                 "keyevent 4" if wanted == "KEY_SENT" else None)


if __name__ == "__main__":
    unittest.main()
