"""Replay the observed Continue header without running an app or sending input."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runtime = load("continue_test_runtime", ROOT / "qa/script_runtime.py")
with patch.dict(sys.modules, {"xenoid_device": types.SimpleNamespace(Device=runtime.Device)}):
    m = load("assigned_vpn_continue", ROOT / "addons/assigned-vpn/assigned_vpn.py")
FIXTURE = json.loads((ROOT / "tests/fixtures/ad_windows/assigned-continue-header.json").read_text())


class Clock:
    def __init__(self):
        self.now = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Device(m.PilotDevice):
    def __init__(self, clock):
        self.clock = clock
        self.logs = []
        self.taps = []
        self.failure = None

    def log(self, text):
        self.logs.append(text)

    def tap(self, x, y):
        self.taps.append((x, y, self.clock.now))
        if self.failure:
            raise RuntimeError(self.failure)

    def back(self):
        raise AssertionError("Continue must not fall back to Back")


class ContinueTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.enterContext(patch.object(m, "time", self.clock))
        self.device = Device(self.clock)
        self.cycle = object.__new__(m.Cycle)
        for name, value in {
            "device": self.device, "package": "org.example.vpn", "user": "current",
            "main": "org.example.vpn/org.example.MainActivity", "continue_sent": set(),
            "last_action": float("-inf"), "back_sent": {}, "pending_return": None,
            "overlay_notes": set(), "hint": None, "last_screen": None,
        }.items():
            setattr(self.cycle, name, value)
        self.identity_checks = []
        self.cycle.verify_action_identity = lambda *a: self.identity_checks.append(a)
        self.focus_ok = True
        self.cycle.has_focus = lambda *a, **kw: self.focus_ok
        self.fresh = copy.deepcopy(FIXTURE)
        self.cycle.observe = lambda: copy.deepcopy(self.fresh)

    def window(self):
        return copy.deepcopy(FIXTURE)

    @staticmethod
    def label(w):
        return next(n for n in w["controls"] if n.get("text") == "Continue")

    @staticmethod
    def button(w):
        return next(n for n in w["controls"] if n.get("bounds") == [1316, 42, 1403, 126])

    def test_actual_header_selects_only_observed_native_button(self):
        target = self.cycle.continue_target(self.window())
        self.assertIsNotNone(target)
        self.assertEqual(target[1], (1359, 84))
        self.assertIsNone(self.cycle.close_marker(self.window()))

    def test_directly_labelled_header_button(self):
        w = self.window()
        w["controls"].remove(self.label(w))
        self.button(w)["text"] = "Continue"
        self.assertEqual(self.cycle.continue_target(w)[1], (1359, 84))

    def test_any_assigned_package_uses_same_detection(self):
        w = self.window()
        text = json.dumps(w).replace("org.example.vpn", "org.another.vpn")
        self.cycle.package = "org.another.vpn"
        self.assertIsNotNone(self.cycle.continue_target(json.loads(text)))

    def test_missing_partner_or_duplicate_label_is_not_guessed(self):
        w = self.window()
        w["controls"].remove(self.button(w))
        self.assertIsNone(self.cycle.continue_target(w))
        w = self.window()
        w["controls"].append(copy.deepcopy(self.label(w)))
        self.assertIsNone(self.cycle.continue_target(w))

    def test_disabled_or_conflicting_action_is_rejected(self):
        for field, value in (("enabled", False), ("text", "Install"),
                             ("content_desc", "Try It Now"), ("package", "org.other")):
            with self.subTest(field=field):
                w = self.window()
                self.button(w)[field] = value
                self.assertIsNone(self.cycle.continue_target(w))

    def test_countdown_and_cta_labels_are_not_continue(self):
        for label in ("Continue in 3", "Continue to website", "Install", "Try It Now",
                      "Agree and continue", "Continue shopping"):
            with self.subTest(label=label):
                w = self.window()
                self.label(w)["text"] = label
                self.assertIsNone(self.cycle.continue_target(w))

    def test_ambiguous_interactive_control_at_button_is_rejected(self):
        w = self.window()
        other = copy.deepcopy(self.button(w))
        other["class_name"] = "android.view.View"
        other["text"] = "Open"
        w["controls"].append(other)
        self.assertIsNone(self.cycle.continue_target(w))

    def test_higher_window_covering_button_is_rejected(self):
        w = self.window()
        other = copy.deepcopy(w["windows"][0])
        other.update(window_id=999, window_layer=5, window_bounds=[1000, 0, 1440, 250])
        w["windows"].append(other)
        self.assertIsNone(self.cycle.continue_target(w))

    def test_bottom_or_detached_continue_is_not_header_navigation(self):
        w = self.window()
        for n in w["controls"]:
            if n.get("bounds") in ([1130, 42, 1305, 126], [1316, 42, 1403, 126]):
                n["bounds"] = [n["bounds"][0], n["bounds"][1]+2200,
                               n["bounds"][2], n["bounds"][3]+2200]
        self.assertIsNone(self.cycle.continue_target(w))

    def test_wrong_foreground_stale_snapshot_and_missing_root_rejected(self):
        for field, value in (("component", "org.example.vpn/org.example.MainActivity"),
                             ("package", "org.other"), ("stable", False), ("windows", [])):
            with self.subTest(field=field):
                w = self.window(); w[field] = value
                self.assertIsNone(self.cycle.continue_target(w))
        for field, value in (("elapsed_seconds", 5.1), ("exact_match", False),
                             ("active_application_windows", 2)):
            with self.subTest(field=field):
                w = self.window(); w["focus_observation"][field] = value
                self.assertIsNone(self.cycle.continue_target(w))

    def test_accessibility_ids_do_not_change_semantic_identity(self):
        w = self.window()
        for source in ("windows", "controls", "navigation_controls"):
            for n in w.get(source, []):
                n["window_id"] += 100
        self.assertEqual(self.cycle.continue_target(w), self.cycle.continue_target(self.window()))
        self.fresh = w
        self.cycle.advance_overlay(self.window(), 60)
        self.assertEqual(len(self.device.taps), 1)

    def test_continue_is_tapped_once_then_final_close_requires_observation(self):
        self.cycle.advance_overlay(self.window(), 60)
        self.assertEqual(self.device.taps, [(1359, 84, 5)])
        self.assertTrue(self.identity_checks)
        self.assertIsNone(self.cycle.pending_return)
        self.assertEqual(self.cycle.back_sent, {})
        self.cycle.advance_overlay(self.window(), 60)
        self.assertEqual(len(self.device.taps), 1)
        self.assertFalse(any("completed successfully" in line for line in self.device.logs))

    def test_changed_fresh_target_or_focus_sends_no_input(self):
        self.button(self.fresh)["bounds"][0] += 3
        self.cycle.advance_overlay(self.window(), 60)
        self.assertEqual(self.device.taps, [])
        self.fresh = self.window(); self.focus_ok = False
        self.cycle.advance_overlay(self.window(), 60)
        self.assertEqual(self.device.taps, [])

    def test_short_budget_sends_no_input(self):
        self.cycle.advance_overlay(self.window(), 9)
        self.assertEqual(self.device.taps, [])

    def test_existing_close_takes_priority_over_continue(self):
        w = self.window()
        close = copy.deepcopy(self.button(w))
        close.update(text="Close", bounds=[20, 42, 105, 126])
        w["controls"].append(close)
        with patch.object(self.cycle, "advance_overlay") as advance:
            self.cycle.dismiss_overlay(w, 9)
        advance.assert_not_called()
        self.assertEqual(self.device.taps, [])

    def test_uncertain_input_is_consumed_and_never_replayed(self):
        self.device.failure = "test delivery unknown"
        with self.assertRaises(RuntimeError):
            self.cycle.advance_overlay(self.window(), 60)
        self.device.failure = None
        self.cycle.advance_overlay(self.window(), 60)
        self.assertEqual(len(self.device.taps), 1)


if __name__ == "__main__":
    unittest.main()
