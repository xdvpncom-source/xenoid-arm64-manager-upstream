"""Bounded recovery uses verified native X controls or a focus-guarded Back key."""
import copy
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import types
import unittest

import test_assigned_vpn_continue as support

m = support.m
PACKAGE = "org.example.vpn"
MAIN = PACKAGE + "/org.example.MainActivity"
AD = PACKAGE + "/com.google.android.gms.ads.AdActivity"
STORE = "com.android.vending/com.google.android.finsky.activities.MainActivity"


def window(component=AD, token="a123"):
    package = component.partition("/")[0]
    root = dict(display_id=0, window_id=4, window_layer=0, window_type="TYPE_APPLICATION",
                window_active=True, window_focused=True, window_bounds=[0, 0, 1080, 2400],
                root_package=package, root_node_present_in_XML=True)
    proof = dict(schema="xenoid.wm-focus-observation/v1", exact_match=True, geometry_match=True,
                 basis="independent_wm_focus_pair", token=token, user=0, display_id=0,
                 package=package, component=component, geometry=[1080, 2400, 0],
                 elapsed_seconds=.1, hierarchy_state="available",
                 active_application_windows=1, application_windows=1)
    return dict(package=package, component=component, display_id=0, stable=True, truncated=False,
                windows=[root], focus_observation=proof, controls=[], navigation_controls=[])


def node(w, cls, box, *, text="", description="", clickable=False, index=0):
    root = w["windows"][0]
    return dict({k: v for k, v in root.items() if not k.startswith("root_")},
                class_name=cls, bounds=box, package=w["package"], text=text,
                content_desc=description, clickable=clickable, enabled=True,
                resource_id="", index=index)


def multiple_close_window():
    w = window()
    w["controls"] = [
        node(w, "android.widget.ImageButton", [990, 5, 1060, 75],
             description="Interstitial close button", clickable=True, index=8),
        node(w, "android.widget.TextView", [450, 2150, 630, 2210], text="Close"),
        node(w, "android.widget.Button", [100, 1900, 980, 2050], text="Install", clickable=True),
    ]
    return w


class Device(support.Device):
    def __init__(self, clock):
        super().__init__(clock)
        self.adb_calls = []
        self.reply = "KEY_SENT\n"
        self.adb_error = None
        self.opens = 0
        self.closes = 0
        self.close_error = None

    def adb(self, args, timeout=None):
        self.adb_calls.append((args, timeout))
        if self.adb_error:
            raise self.adb_error
        return self.reply

    def app_open(self):
        self.opens += 1

    def app_close(self):
        self.closes += 1
        if self.close_error:
            raise self.close_error
        return True


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock()
        self.enterContext(support.patch.object(m, "time", self.clock))
        self.device = Device(self.clock)
        self.cycle = object.__new__(m.Cycle)
        for key, value in dict(device=self.device, package=PACKAGE, main=MAIN, user="current",
                               vpn_setup=True, last_action=float("-inf"),
                               missing_ad_back_sent=set(), back_sent={},
                               hint=None, last_screen=None, reopened=True, connect_count=1).items():
            setattr(self.cycle, key, value)
        self.checks = []
        self.cycle.verify_action_identity = lambda *a: self.checks.append(a)
        self.cycle.has_focus = lambda *a, **k: True
        self.fresh = window()
        self.cycle.observe = lambda: copy.deepcopy(self.fresh)

    def test_multiple_close_labels_select_only_the_verified_native_x(self):
        w = multiple_close_window()
        marker = self.cycle.close_marker(w)
        self.assertIsNotNone(marker)
        self.assertEqual(marker[2], (990, 5, 1060, 75))
        self.assertEqual(marker[3], ("interstitial close button",))
        self.assertEqual(self.cycle.native_close(w, marker)[1], (1025, 40))

    def test_two_distinct_verified_native_x_buttons_are_ambiguous(self):
        w = multiple_close_window()
        w["controls"].append(node(w, "android.widget.ImageButton", [20, 5, 90, 75],
                                  description="Interstitial close button", clickable=True))
        self.assertIsNone(self.cycle.close_marker(w))

    def test_lower_close_caption_does_not_hide_overlapping_install_control(self):
        w = multiple_close_window()
        w["controls"].append(node(w, "android.widget.Button", [970, 0, 1080, 100],
                                  text="Install", clickable=True))
        self.assertIsNone(self.cycle.close_marker(w))

    def test_higher_window_still_blocks_native_x_selection(self):
        w = multiple_close_window()
        top = dict(w["windows"][0], window_id=5, window_layer=9, window_type="TYPE_SYSTEM",
                   root_package="android", window_bounds=[970, 0, 1080, 100])
        w["windows"].append(top)
        self.assertIsNone(self.cycle.close_marker(w))

    def test_countdown_or_disabled_x_never_becomes_a_native_close(self):
        for field, value in (("enabled", False), ("content_desc", "Close in 5")):
            w = multiple_close_window(); w["controls"][0][field] = value
            marker = self.cycle.close_marker(w)
            self.assertTrue(marker is None or marker[2] != (990, 5, 1060, 75))

    def test_stalled_complete_ad_hierarchy_uses_one_guarded_back_after_grace(self):
        w = window(); self.fresh = w
        self.assertFalse(self.cycle.recover_stalled_ad(w, 200))
        self.clock.now = m.AD_STALL_SECONDS - .01
        self.assertFalse(self.cycle.recover_stalled_ad(w, 200))
        self.assertFalse(self.device.adb_calls)
        self.clock.now = m.AD_STALL_SECONDS
        self.assertTrue(self.cycle.recover_stalled_ad(w, 200))
        self.assertEqual(len(self.device.adb_calls), 1)
        self.assertEqual(self.checks[0][0], "stalled-ad-back")
        self.assertFalse(self.device.taps)
        self.clock.now += 3
        self.cycle.recover_stalled_ad(w, 200)
        self.assertEqual(len(self.device.adb_calls), 1)
        self.clock.now += m.RECOVERY_SETTLE_SECONDS
        with self.assertRaisesRegex(RuntimeError, "remained after bounded"):
            self.cycle.recover_stalled_ad(w, 200)
        self.assertEqual(len(self.device.adb_calls), 1)

    def test_changed_ad_discards_old_recovery_target(self):
        w = window(); self.cycle.recover_stalled_ad(w, 200)
        self.clock.now = m.AD_STALL_SECONDS
        self.fresh = window(token="b456")
        self.cycle.recover_stalled_ad(w, 200)
        self.assertFalse(self.device.adb_calls)

    def test_ad_identity_failure_prevents_recovery_input(self):
        w = window(); self.cycle.recover_stalled_ad(w, 200)
        self.clock.now = m.AD_STALL_SECONDS
        self.cycle.verify_action_identity = lambda *a: (_ for _ in ()).throw(RuntimeError("changed"))
        with self.assertRaisesRegex(RuntimeError, "changed"):
            self.cycle.recover_stalled_ad(w, 200)
        self.assertFalse(self.device.adb_calls)

    def test_unconfirmed_ad_key_is_consumed_and_never_replayed(self):
        w = window(); self.fresh = w
        self.cycle.recover_stalled_ad(w, 200); self.clock.now = m.AD_STALL_SECONDS
        self.device.adb_error = TimeoutError("reply lost")
        with self.assertRaisesRegex(RuntimeError, "not confirmed"):
            self.cycle.recover_stalled_ad(w, 200)
        self.device.adb_error = None
        self.clock.now += 1
        self.cycle.recover_stalled_ad(w, 200)
        self.assertEqual(len(self.device.adb_calls), 1)

    def test_prior_unreadable_navigation_is_not_replayed_as_stall_recovery(self):
        w = window(); self.cycle.recover_stalled_ad(w, 200)
        self.clock.now = m.AD_STALL_SECONDS
        self.cycle.missing_ad_back_sent.add("a123")
        with self.assertRaisesRegex(RuntimeError, "limit reached"):
            self.cycle.recover_stalled_ad(w, 200)
        self.assertFalse(self.device.adb_calls)

    def test_store_needs_stable_focus_then_sends_only_one_back(self):
        w = window(STORE); self.fresh = w
        self.cycle.recover_store(w, 200)
        self.clock.now = 2; self.cycle.recover_store(w, 200)
        self.assertFalse(self.device.adb_calls)
        self.clock.now = m.STORE_GRACE_SECONDS; self.cycle.recover_store(w, 200)
        self.assertEqual(len(self.device.adb_calls), 1)
        self.assertEqual(self.cycle.store_return_pending, "a123")
        self.clock.now += 1; self.cycle.recover_store(w, 200)
        self.assertEqual(len(self.device.adb_calls), 1)
        self.clock.now += m.RECOVERY_SETTLE_SECONDS
        with self.assertRaisesRegex(RuntimeError, "Play Store remained"):
            self.cycle.recover_store(w, 200)

    def test_store_changed_focus_does_not_receive_a_key(self):
        w = window(STORE); self.cycle.recover_store(w, 200)
        self.clock.now = 4; self.fresh = window(MAIN, "b456")
        self.cycle.recover_store(w, 200)
        self.assertFalse(self.device.adb_calls)

    def test_store_unknown_reply_is_consumed_without_repeating_the_key(self):
        w = window(STORE); self.fresh = w
        self.cycle.recover_store(w, 200); self.clock.now = 4
        self.device.adb_error = TimeoutError("reply lost")
        with self.assertRaisesRegex(RuntimeError, "not confirmed"):
            self.cycle.recover_store(w, 200)
        self.device.adb_error = None; self.clock.now += 1
        self.cycle.recover_store(w, 200)
        self.assertEqual(len(self.device.adb_calls), 1)

    def test_store_guard_skip_does_not_authorize_a_launcher_reopen(self):
        w = window(STORE); self.fresh = w
        self.cycle.recover_store(w, 200); self.clock.now = 4
        self.device.reply = "KEY_SKIPPED"
        self.cycle.recover_store(w, 200)
        self.assertIsNone(self.cycle.store_return_pending)
        self.assertFalse(self.cycle.recover_store_return(window(m.LAUNCHER), 200))
        self.assertFalse(self.device.opens)

    def test_distinct_store_redirects_are_bounded(self):
        for token in ("a123", "b456"):
            w = window(STORE, token); self.fresh = w
            self.cycle.recover_store(w, 200); self.clock.now += 4
            self.cycle.recover_store(w, 200); self.clock.now += 4
        w = window(STORE, "c789"); self.fresh = w
        self.cycle.recover_store(w, 200); self.clock.now += 4
        with self.assertRaisesRegex(RuntimeError, "limit reached"):
            self.cycle.recover_store(w, 200)
        self.assertEqual(len(self.device.adb_calls), 2)

    def test_store_rejects_foreign_user_display_and_unverified_startup(self):
        for field, value in (("user", 10), ("display_id", 1), ("basis", "legacy"), ("elapsed_seconds", 61)):
            w = window(STORE); w["focus_observation"][field] = value
            self.assertIsNone(self.cycle.store_focus_key(w))
        self.cycle.vpn_setup = False
        self.assertIsNone(self.cycle.store_focus_key(window(STORE)))

    def test_store_reopen_is_bound_to_verified_launcher_and_once_per_run(self):
        self.cycle.store_return_pending = "a123"
        w = window(m.LAUNCHER, "b456"); self.fresh = w
        self.assertTrue(self.cycle.recover_store_return(w, 200))
        self.assertEqual(self.device.opens, 1)
        self.assertIsNone(self.cycle.store_return_pending)
        self.cycle.store_return_pending = "c789"
        with self.assertRaisesRegex(RuntimeError, "limit reached"):
            self.cycle.recover_store_return(w, 200)
        self.assertEqual(self.device.opens, 1)

    def test_no_reopen_if_launcher_changes_or_deadline_is_short(self):
        self.cycle.store_return_pending = "a123"
        w = window(m.LAUNCHER, "b456"); self.fresh = window(MAIN, "c789")
        self.cycle.recover_store_return(w, 200)
        self.assertEqual(self.device.opens, 0)
        self.fresh = w; self.clock.now = 195
        self.cycle.recover_store_return(w, 200)
        self.assertEqual(self.device.opens, 0)

    def test_guard_checks_current_user_and_window_inside_android_command(self):
        self.cycle.guarded_recovery_back(("a123", (1080, 2400, 0), AD, 0, 0))
        args, timeout = self.device.adb_calls[-1]
        self.assertEqual(timeout, 8)
        command = shlex.split(args[1])
        self.assertEqual(command[:6], ["timeout", "-s", "KILL", "5", "sh", "-c"])
        body, name, expected = command[6:]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scripts = {
                "am": '#!/bin/sh\nprintf "%s\\n" "$TEST_USER"\n',
                "dumpsys": '#!/bin/sh\nprintf "%s\\n" "$TEST_FOCUS"\n',
                "input": '#!/bin/sh\nprintf "%s\\n" "$*" >> "$TEST_KEYS"\n',
            }
            for filename, text in scripts.items():
                p = root / filename; p.write_text(text); p.chmod(0o700)
            log = root / "keys"
            env = dict(os.environ, PATH=str(root)+os.pathsep+os.environ.get("PATH", ""), TEST_KEYS=str(log))
            for user, focus, wanted in (("0", "mCurrentFocus="+expected, "KEY_SENT"),
                                        ("10", "mCurrentFocus="+expected, "KEY_SKIPPED"),
                                        ("0", "mCurrentFocus=Window{ffff u0 "+AD+"}", "KEY_SKIPPED")):
                log.unlink(missing_ok=True)
                env.update(TEST_USER=user, TEST_FOCUS=focus)
                result = subprocess.run(["/bin/sh", "-c", body, name, expected], env=env,
                                        capture_output=True, text=True, timeout=5, check=True)
                self.assertEqual(result.stdout.strip(), wanted)
                self.assertEqual(log.read_text().strip() if log.exists() else None,
                                 "keyevent 4" if wanted == "KEY_SENT" else None)

    def test_guard_rejects_non_recovery_windows_and_shell_metacharacters(self):
        for component in (MAIN, AD + "; id", "org.other/org.other.Main"):
            with self.assertRaisesRegex(RuntimeError, "Invalid recovery foreground"):
                self.cycle.guarded_recovery_back(("a123", (1080, 2400, 0), component, 0, 0))
        self.assertFalse(self.device.adb_calls)

    def enable_restart(self, w=None):
        self.cycle.reopened = False
        self.fresh = w or window()
        self.pids = ["1234", "1234"]
        identity = (0, 10001, 1)
        self.cycle.check = types.SimpleNamespace(identity=identity, _identity=lambda: identity,
            _shell=lambda *a: self.pids.pop(0) if self.pids else "1234")
        self.reopens = []
        self.cycle.reopen = lambda deadline: self.reopens.append(deadline)
        return self.cycle.ad_focus_key(self.fresh) if self.fresh["package"] == PACKAGE else self.cycle.store_focus_key(self.fresh)

    def test_persistent_ad_restarts_once_after_back_has_settled(self):
        w = window(); key = self.enable_restart(w)
        self.cycle.stalled_ad_observation = key, 0
        self.cycle.stalled_ad_back_sent = {key[0]: 45}
        self.clock.now = 58
        with self.assertRaises(m.ResumeObservation):
            self.cycle.recover_stalled_ad(w, 200)
        self.assertEqual(self.device.closes, 1)
        self.assertEqual(self.reopens, [200])
        self.assertEqual(self.cycle.connect_count, 1)
        self.assertTrue(self.cycle.reopened)
        with self.assertRaisesRegex(RuntimeError, "remained after bounded"):
            self.cycle.recover_stalled_ad(w, 200)
        self.assertEqual(self.device.closes, 1)

    def test_store_restart_uses_same_last_resort_and_original_deadline(self):
        w = window(STORE); key = self.enable_restart(w)
        self.cycle.store_observation = key, 0
        self.cycle.store_back_sent = {key[0]: 4}
        self.clock.now = 17
        with self.assertRaises(m.ResumeObservation):
            self.cycle.recover_store(w, 200)
        self.assertEqual((self.device.closes, self.reopens), (1, [200]))

    def test_restart_rejects_changed_identity_pid_focus_or_geometry(self):
        for change in ("identity", "pid", "focus", "geometry"):
            with self.subTest(change=change):
                key = self.enable_restart()
                self.device.closes = 0
                if change == "identity":
                    self.cycle.check._identity = lambda: (0, 10002, 1)
                elif change == "pid":
                    self.pids = ["1234", "5678"]
                elif change == "focus":
                    self.cycle.has_focus = lambda *a, **k: False
                else:
                    self.fresh["focus_observation"]["geometry"] = [720, 1280, 0]
                self.assertFalse(self.cycle.restart_blocked_overlay(key, 200, "advertisement"))
                self.assertEqual(self.device.closes, 0)
                self.assertFalse(self.reopens)
                self.cycle.has_focus = lambda *a, **k: True

    def test_restart_does_not_close_when_identity_read_fails(self):
        key = self.enable_restart()
        self.cycle.check._identity = lambda: (_ for _ in ()).throw(RuntimeError("identity unavailable"))
        with self.assertRaisesRegex(RuntimeError, "identity unavailable"):
            self.cycle.restart_blocked_overlay(key, 200, "advertisement")
        self.assertEqual(self.device.closes, 0)

    def test_restart_respects_remaining_connect_and_time_budgets(self):
        key = self.enable_restart()
        self.cycle.connect_count = m.MAX_CONNECTS
        self.assertFalse(self.cycle.restart_blocked_overlay(key, 200, "advertisement"))
        self.cycle.connect_count = 1
        self.clock.now = 140
        self.assertFalse(self.cycle.restart_blocked_overlay(key, 200, "advertisement"))
        self.assertEqual(self.device.closes, 0)

    def test_slow_final_focus_check_does_not_authorize_close(self):
        key = self.enable_restart()
        def delayed(*a, **k):
            self.clock.now += 6
            return True
        self.cycle.has_focus = delayed
        self.assertFalse(self.cycle.restart_blocked_overlay(key, 200, "advertisement"))
        self.assertEqual(self.device.closes, 0)

    def test_unknown_close_acknowledgement_is_consumed_without_replay(self):
        key = self.enable_restart()
        self.device.close_error = RuntimeError("unknown close result")
        with self.assertRaisesRegex(RuntimeError, "unknown close result"):
            self.cycle.restart_blocked_overlay(key, 200, "advertisement")
        self.device.close_error = None
        self.assertFalse(self.cycle.restart_blocked_overlay(key, 200, "advertisement"))
        self.assertEqual(self.device.closes, 1)
        self.assertFalse(self.reopens)

    def test_unknown_reopen_acknowledgement_is_not_replayed(self):
        key = self.enable_restart()
        def unknown(deadline):
            self.reopens.append(deadline)
            raise RuntimeError("unknown open result")
        self.cycle.reopen = unknown
        with self.assertRaisesRegex(RuntimeError, "unknown open result"):
            self.cycle.restart_blocked_overlay(key, 200, "advertisement")
        self.assertFalse(self.cycle.restart_blocked_overlay(key, 200, "advertisement"))
        self.assertEqual(self.device.closes, 1)
        self.assertEqual(self.reopens, [200])


if __name__ == "__main__":
    unittest.main()
