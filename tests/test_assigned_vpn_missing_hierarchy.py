"""Bounded native navigation when an ad omits its accessibility hierarchy."""
import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import test_assigned_vpn_continue as support

m = support.m
WINDOW = json.loads((Path(__file__).parent / "fixtures/ad_windows/assigned-missing-ad-hierarchy.json").read_text())


class Device(support.Device):
    def __init__(self, clock):
        super().__init__(clock)
        self.navigation = []
        self.backs = []
        self.back_failure = None
        self.result = {"handled": True, "input_sent": True, "action": "back", "official_backend": "xenoid_native"}

    def click_window_action(self, offer, action):
        self.navigation.append((offer, action, self.clock.now))
        if self.failure:
            raise RuntimeError(self.failure)
        return self.result.copy()

    def back(self):
        self.backs.append(self.clock.now)
        if self.back_failure:
            raise RuntimeError(self.back_failure)


class MissingHierarchyTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock()
        self.enterContext(patch.object(m, "time", self.clock))
        self.device = Device(self.clock)
        self.cycle = object.__new__(m.Cycle)
        for key, value in {
            "device": self.device, "package": "org.example.vpn", "user": "current",
            "main": "org.example.vpn/org.example.MainActivity", "last_action": float("-inf"),
            "missing_ad_observation": None, "missing_ad_back_sent": set(),
            "pending_return": None, "back_sent": {}, "continue_sent": set(),
            "hint": None, "last_screen": None, "overlay_notes": set(),
            "retry_observation": None,
        }.items():
            setattr(self.cycle, key, value)
        self.checks = []
        self.cycle.verify_action_identity = lambda *a: self.checks.append(a)
        self.fresh = copy.deepcopy(WINDOW)
        self.cycle.observe = lambda: copy.deepcopy(self.fresh)
        self.focus_ok = True
        self.cycle.has_focus = lambda *a, **kw: self.focus_ok
        self.guarded_keys = []
        self.guarded_answer = "KEY_SENT"
        self.guarded_error = None
        def guarded(key):
            self.guarded_keys.append(key)
            if self.guarded_error: raise self.guarded_error
            return self.guarded_answer
        self.cycle.guarded_recovery_back = guarded

    def window(self):
        return copy.deepcopy(WINDOW)

    def prepare(self):
        self.assertTrue(self.cycle.recover_missing_ad_hierarchy(self.window(), 90))
        self.assertEqual(self.device.navigation, [])
        self.clock.now = 31

    def test_real_partial_window_uses_one_fresh_sdk_back_after_grace(self):
        self.prepare()
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.device.navigation), 1)
        self.assertEqual(self.device.navigation[0][:2],
                         ({"observation": WINDOW["native_navigation_observation"]}, "back"))
        self.assertTrue(self.checks)
        self.assertFalse(self.device.taps)
        self.assertIsNone(self.cycle.pending_return)
        self.assertFalse(any("completed successfully" in x for x in self.device.logs))
        self.clock.now = 70
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.device.navigation), 1)

    def test_no_action_before_full_grace_period(self):
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.clock.now = m.MISSING_AD_HIERARCHY_GRACE_SECONDS - .01
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertFalse(self.device.navigation)

    def test_legacy_read_does_not_authorize_navigation(self):
        w = self.window()
        w["focus_observation"]["basis"] = "legacy_compound_uncredited"
        self.assertIsNone(self.cycle.missing_ad_key(w))

    def test_slow_independent_hierarchy_read_keeps_fresh_navigation_offer(self):
        for duration in (8, 20):
            with self.subTest(duration=duration):
                self.cycle.missing_ad_observation = None
                self.cycle.missing_ad_back_sent.clear()
                self.cycle.last_action = float("-inf")
                self.clock.now = 0
                w = self.window()
                w["focus_observation"]["elapsed_seconds"] = duration
                self.fresh = copy.deepcopy(w)
                self.assertIsNotNone(self.cycle.missing_ad_key(w))
                self.cycle.recover_missing_ad_hierarchy(w, 90)
                self.clock.now = 31
                before = len(self.device.navigation)
                self.cycle.recover_missing_ad_hierarchy(w, 90)
                self.assertEqual(len(self.device.navigation), before + 1)

    def test_delay_after_fresh_offer_returns_expires_before_dispatch(self):
        self.prepare()
        choose = self.cycle.observed_navigation_back
        def delayed(w):
            value = choose(w)
            self.clock.now += 6
            return value
        with patch.object(self.cycle, "observed_navigation_back", side_effect=delayed):
            self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertFalse(self.device.navigation)

    def test_non_ad_foreign_user_or_foreground_is_rejected(self):
        for field, value in (("package", "org.other"), ("component", "org.example.vpn/org.example.MainActivity"),
                             ("stable", False), ("truncated", True)):
            with self.subTest(field=field):
                w = self.window(); w[field] = value
                self.assertIsNone(self.cycle.missing_ad_key(w))
        for field, value in (("user", 10), ("display_id", 1), ("exact_match", False),
                             ("geometry_match", False), ("geometry", [0, 0, 0]),
                             ("hierarchy_state", "partial_application_owner_mismatch")):
            with self.subTest(field=field):
                w = self.window(); w["focus_observation"][field] = value
                self.assertIsNone(self.cycle.missing_ad_key(w))

    def test_available_ui_and_exposed_app_controls_disable_fallback(self):
        w = self.window(); w["focus_observation"]["hierarchy_state"] = "available"
        self.assertIsNone(self.cycle.missing_ad_key(w))

    def stale_window(self):
        w = self.window()
        root = dict(w["windows"][0], window_id=999, window_layer=0, window_type="TYPE_APPLICATION",
                    window_title="Example", window_bounds=[0, 0, 1440, 3120],
                    window_active=True, window_focused=True, root_package="org.example.vpn")
        w["windows"].append(root)
        w["controls"] = [dict(root, package="org.example.vpn", text="Close", clickable=True,
                              enabled=True, bounds=[1300, 40, 1400, 130])]
        w["focus_observation"].update(hierarchy_state="available", application_windows=1,
                                      active_application_windows=1, elapsed_seconds=16.4)
        return w

    def test_slow_available_hierarchy_keeps_same_ad_grace_without_using_its_controls(self):
        self.prepare()
        w = self.stale_window()
        self.assertEqual(self.cycle.missing_ad_key(w), self.cycle.missing_ad_key(self.window()))
        self.cycle.recover_missing_ad_hierarchy(w, 90)
        self.assertEqual(len(self.device.navigation), 1)
        self.assertFalse(self.device.taps)
        w["focus_observation"]["elapsed_seconds"] = .2
        self.assertIsNone(self.cycle.missing_ad_key(w))

    def test_stale_hierarchy_requires_one_complete_owned_root(self):
        for field, value in (("window_focused", False), ("window_active", False),
                             ("root_package", "org.other"), ("root_node_present_in_XML", False),
                             ("window_id", True), ("window_layer", None),
                             ("window_bounds", [0, 0, 100, 100])):
            with self.subTest(field=field):
                w = self.stale_window(); w["windows"][-1][field] = value
                self.assertIsNone(self.cycle.missing_ad_key(w))
        w = self.stale_window(); w["windows"].append(copy.deepcopy(w["windows"][-1]))
        self.assertIsNone(self.cycle.missing_ad_key(w))
        w = self.stale_window(); w["focus_observation"]["elapsed_seconds"] = 61
        self.assertIsNone(self.cycle.missing_ad_key(w))
        w = self.window(); w["controls"] = [{"text": "Install", "package": "org.example.vpn", "clickable": True}]
        self.assertIsNone(self.cycle.missing_ad_key(w))

    def test_changed_window_resets_grace_and_changed_fresh_window_sends_nothing(self):
        self.prepare()
        self.fresh["focus_observation"]["token"] = "bb12"
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertFalse(self.device.navigation)
        self.cycle.recover_missing_ad_hierarchy(self.fresh, 90)
        self.assertFalse(self.device.navigation)

    def test_changed_fresh_geometry_sends_no_navigation(self):
        self.prepare()
        self.fresh["focus_observation"]["geometry"] = [1440, 3200, 0]
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertFalse(self.device.navigation)

    def test_same_ad_with_freshly_available_ui_keeps_verified_native_back_offer(self):
        self.prepare()
        self.fresh = self.stale_window()
        self.fresh["focus_observation"]["elapsed_seconds"] = .2
        self.assertIsNone(self.cycle.missing_ad_key(self.fresh))
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.device.navigation), 1)
        self.assertFalse(self.device.taps)
        self.cycle.recover_missing_ad_hierarchy(self.fresh, 90)
        self.assertEqual(len(self.device.navigation), 1)

    def test_missing_duplicate_or_disabled_system_back_is_rejected(self):
        self.prepare()
        for mutation in ("absent", "duplicate", "disabled", "foreign", "root_absent"):
            with self.subTest(mutation=mutation):
                self.fresh = self.window()
                back = next(n for n in self.fresh["navigation_controls"]
                            if n.get("resource_id") == "com.android.systemui:id/back")
                if mutation == "absent": self.fresh["navigation_controls"].remove(back)
                elif mutation == "duplicate": self.fresh["navigation_controls"].append(copy.deepcopy(back))
                elif mutation == "disabled": back["enabled"] = False
                elif mutation == "foreign": back["package"] = "org.other"
                else: self.fresh["windows"] = []
                self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
                self.assertFalse(self.device.navigation)

    def test_unconfirmed_dispatch_is_consumed_and_never_replayed(self):
        self.prepare(); self.device.failure = "test delivery unknown"
        with self.assertRaises(RuntimeError):
            self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.device.failure = None
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.device.navigation), 1)

    def test_rejected_native_offer_is_not_success_or_unbounded_retry(self):
        self.prepare()
        self.device.result = {"handled": False, "input_sent": False, "action": "back",
                              "official_backend": "xenoid_native", "reason": "navigation_back_node_changed_or_unproven"}
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.device.navigation), 1)
        self.assertEqual(len(self.guarded_keys), 1)
        self.assertFalse(self.device.backs)
        self.assertIsNone(self.cycle.pending_return)

    def test_explicit_unsent_touch_routing_failure_uses_one_reverified_key_back(self):
        self.prepare()
        self.device.result.update(handled=False, input_sent=False, reason="navigation_routing_changed_or_unproven")
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.device.navigation), 1)
        self.assertEqual(len(self.guarded_keys), 1)
        self.assertFalse(self.device.backs)
        self.assertFalse(self.device.taps)
        self.assertIsNone(self.cycle.pending_return)
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.guarded_keys), 1)

    def test_key_back_never_follows_changed_focus_or_other_rejection(self):
        self.prepare(); self.focus_ok = False
        self.device.result.update(handled=False, input_sent=False, reason="navigation_routing_changed_or_unproven")
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertFalse(self.device.backs)
        self.assertFalse(self.guarded_keys)
        for reason in ("navigation_focus_changed", "navigation_native_mapping_changed", "unknown"):
            self.cycle.missing_ad_back_sent.clear(); self.cycle.last_action = float("-inf")
            self.focus_ok = True; self.device.result["reason"] = reason
            self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertFalse(self.device.backs)
        self.assertFalse(self.guarded_keys)

    def test_uncertain_key_back_is_never_replayed(self):
        self.prepare()
        self.device.result.update(handled=False, input_sent=False, reason="navigation_routing_changed_or_unproven")
        self.guarded_error = RuntimeError("test key reply lost")
        with self.assertRaises(RuntimeError):
            self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.guarded_error = None
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.guarded_keys), 1)
        self.assertFalse(self.device.backs)

    def test_explicit_node_change_uses_one_guarded_key_and_skipped_is_not_success(self):
        self.prepare()
        self.device.result.update(handled=False, input_sent=False, reason="navigation_back_node_changed_or_unproven")
        self.guarded_answer = "KEY_SKIPPED"
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.guarded_keys), 1)
        self.assertTrue(any("no input sent" in line for line in self.device.logs))
        self.assertFalse(any("Verified Android Back requested" in line for line in self.device.logs))

    def test_post_rejection_changed_window_or_geometry_sends_no_key(self):
        for field, value in (("token", "changed"), ("geometry", [720, 1600, 0])):
            self.cycle.missing_ad_observation = None; self.cycle.missing_ad_back_sent.clear()
            self.cycle.last_action = float("-inf"); self.clock.now = 0
            self.fresh = self.window(); self.prepare()
            def reject(offer, action):
                self.fresh["focus_observation"][field] = value
                return {"handled":False,"input_sent":False,"action":"back","official_backend":"xenoid_native",
                        "reason":"navigation_back_node_changed_or_unproven"}
            self.device.click_window_action = reject
            self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
            self.assertFalse(self.guarded_keys)

    def test_fallback_requires_eight_seconds_after_all_fresh_reads(self):
        self.prepare()
        self.device.result.update(handled=False, input_sent=False, reason="navigation_back_node_changed_or_unproven")
        original = self.cycle.has_focus
        def slow(*args, **kwargs): self.clock.now = 83; return original(*args, **kwargs)
        self.cycle.has_focus = slow
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertFalse(self.guarded_keys)

    def test_malformed_no_input_response_never_reaches_fallback(self):
        self.prepare()
        self.device.result.update(handled=False, input_sent=True, reason="navigation_back_node_changed_or_unproven")
        with self.assertRaises(RuntimeError): self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertFalse(self.guarded_keys)

    def test_expired_deadline_sends_no_navigation(self):
        self.prepare()
        self.cycle.recover_missing_ad_hierarchy(self.window(), 31)
        self.assertFalse(self.device.navigation)

    def test_accessibility_id_changes_keep_the_same_grace_and_attempt_limit(self):
        self.prepare()
        for source in ("windows", "navigation_controls"):
            for n in self.fresh[source]:
                n["window_id"] += 100
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.device.navigation), 1)
        self.assertFalse(self.device.taps)

    def test_intervening_missing_snapshot_restarts_full_grace(self):
        self.prepare()
        self.cycle.process(None, 90)
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertFalse(self.device.navigation)
        self.clock.now = 62
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.device.navigation), 1)

    def test_visible_continue_restarts_grace_before_same_unreadable_token(self):
        self.prepare()
        visible = copy.deepcopy(support.FIXTURE)
        visible["focus_observation"]["token"] = WINDOW["focus_observation"]["token"]
        self.cycle.dismiss_overlay(visible, 35)
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertFalse(self.device.navigation)
        self.clock.now = 62
        self.cycle.recover_missing_ad_hierarchy(self.window(), 90)
        self.assertEqual(len(self.device.navigation), 1)


if __name__ == "__main__":
    unittest.main()
