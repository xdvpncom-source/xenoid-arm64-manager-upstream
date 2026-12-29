"""Replay the native disclosure sheet without accepting its terms or consent."""
import copy
import json
import unittest

import test_assigned_vpn_continue as support

m = support.m
PACKAGE = "org.example.vpn"
MAIN = PACKAGE + "/org.example.MainActivity"


def window():
    # Sanitized geometry observed in the native 1440x3120 sheet. The unnamed
    # square is the visible X; AGREE AND CONTINUE is a separate lower button.
    root = dict(display_id=0, window_id=4, window_layer=0, window_type="TYPE_APPLICATION",
                window_active=True, window_focused=True, window_bounds=[0, 0, 1440, 3120],
                root_package=PACKAGE, root_node_present_in_XML=True)
    base = {k: v for k, v in root.items() if not k.startswith("root_")}
    base.update(package=PACKAGE, enabled=True, resource_id="", text="", content_desc="")

    def node(cls, box, label="", clickable=False):
        return dict(base, class_name=cls, bounds=box, content_desc=label, clickable=clickable)

    nodes = [node("android.widget.FrameLayout", [0, 0, 1440, 3120]),
             node("android.view.View", [0, 726, 1440, 2952]),
             node("android.widget.Button", [63, 754, 231, 922], clickable=True),
             node("android.widget.ImageView", [650, 975, 790, 1115]),
             node("android.view.View", [63, 1174, 1377, 1272], "Data Collection Disclosure"),
             node("android.widget.Button", [789, 2217, 1193, 2329], "Terms of Service", True),
             node("android.widget.Button", [537, 2329, 876, 2441], "Privacy Policy", True),
             node("android.widget.Button", [63, 2469, 1377, 2637], "AGREE AND CONTINUE", True),
             node("android.view.View", [0, 0, 1440, 726], "Scrim", True)]
    navigation = dict(root, window_id=5, window_layer=2, window_type="TYPE_SYSTEM",
                      window_active=False, window_focused=False, root_package="com.android.systemui",
                      window_bounds=[0, 2952, 1440, 3120])
    proof = dict(schema="xenoid.wm-focus-observation/v1", exact_match=True,
                 geometry_match=True, basis="independent_wm_focus_pair", token="a123",
                 user=0, display_id=0, package=PACKAGE, component=MAIN, geometry=[1440, 3120, 0],
                 elapsed_seconds=2.65, hierarchy_state="available",
                 active_application_windows=1, application_windows=1)
    return dict(package=PACKAGE, component=MAIN, stable=True, display_id=0, truncated=False,
                controls=nodes, windows=[root, navigation], focus_observation=proof)


class Device:
    def __init__(self):
        self.taps, self.logs = [], []
        self.backs = 0
        self.error = None

    def log(self, text):
        self.logs.append(text)

    def tap(self, x, y):
        self.taps.append((x, y))
        if self.error:
            raise self.error

    def back(self):
        self.backs += 1


class DisclosureTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock()
        self.enterContext(support.patch.object(m, "time", self.clock))
        self.device = Device()
        self.cycle = object.__new__(m.Cycle)
        for key, value in dict(device=self.device, package=PACKAGE, main=MAIN, user="current",
                               dismissed_sheets=set(), hint=None, last_action=float("-inf")).items():
            setattr(self.cycle, key, value)
        self.identity_checks = []
        self.cycle.verify_action_identity = lambda *a: self.identity_checks.append(a)
        self.focus_ok = True
        self.cycle.has_focus = lambda *a, **k: self.focus_ok
        self.fresh = window()
        self.cycle.observe = lambda: copy.deepcopy(self.fresh)

    @staticmethod
    def close(w):
        return w["controls"][2]

    def test_selects_observed_close_not_agree(self):
        target = self.cycle.disclosure_close(window())
        self.assertIsNotNone(target)
        self.assertEqual(target[1], (147, 838))
        self.assertNotEqual(target[1], m.center(m.bounds(window()["controls"][7])))

    def test_works_for_another_assigned_package(self):
        w = json.loads(json.dumps(window()).replace(PACKAGE, "org.another.vpn"))
        self.cycle.package = "org.another.vpn"
        self.cycle.main = "org.another.vpn/org.example.MainActivity"
        self.assertIsNotNone(self.cycle.disclosure_close(w))

    def test_scaled_geometry_retains_relationships(self):
        w = window()
        w["focus_observation"]["geometry"] = [2880, 6240, 0]
        for n in w["windows"] + w["controls"]:
            n["window_bounds"] = [v * 2 for v in n["window_bounds"]]
            if "bounds" in n:
                n["bounds"] = [v * 2 for v in n["bounds"]]
        self.assertEqual(self.cycle.disclosure_close(w)[1], (294, 1676))

    def test_missing_or_changed_title_and_agree_are_rejected(self):
        for index, value in ((4, "Advertisement"), (7, "Continue"), (7, "Consent")):
            with self.subTest(index=index, value=value):
                w = window()
                w["controls"][index]["content_desc"] = value
                self.assertIsNone(self.cycle.disclosure_close(w))

    def test_ambiguous_title_agree_or_close_is_rejected(self):
        for index in (2, 4, 7):
            with self.subTest(index=index):
                w = window()
                w["controls"].append(copy.deepcopy(w["controls"][index]))
                self.assertIsNone(self.cycle.disclosure_close(w))

    def test_disabled_labelled_or_wrong_root_close_is_rejected(self):
        for field, value in (("enabled", False), ("clickable", False), ("content_desc", "Install"),
                             ("resource_id", "org.example:id/buy"), ("package", "org.other"),
                             ("window_id", 99), ("window_active", False), ("display_id", 1)):
            with self.subTest(field=field):
                w = window()
                self.close(w)[field] = value
                self.assertIsNone(self.cycle.disclosure_close(w))

    def test_anonymous_button_elsewhere_is_not_inferred_as_close(self):
        for box in ([1200, 754, 1368, 922], [63, 1800, 231, 1968], [63, 754, 900, 922]):
            with self.subTest(box=box):
                w = window()
                self.close(w)["bounds"] = box
                self.assertIsNone(self.cycle.disclosure_close(w))

    def test_overlap_with_another_clickable_control_is_rejected(self):
        w = window()
        n = copy.deepcopy(self.close(w))
        n.update(class_name="android.view.View", content_desc="Open", bounds=[0, 700, 500, 1000])
        w["controls"].append(n)
        self.assertIsNone(self.cycle.disclosure_close(w))

    def test_unknown_clickable_bounds_are_rejected(self):
        w = window()
        w["controls"][-1].pop("bounds")
        self.assertIsNone(self.cycle.disclosure_close(w))

    def test_higher_or_equal_layer_covering_window_is_rejected(self):
        for layer in (0, 5):
            with self.subTest(layer=layer):
                w = window()
                other = dict(w["windows"][1], window_layer=layer, window_bounds=[0, 700, 500, 1000])
                w["windows"].append(other)
                self.assertIsNone(self.cycle.disclosure_close(w))

    def test_stale_partial_rotated_or_multiple_application_roots_are_rejected(self):
        for field, value in (("elapsed_seconds", 5.01), ("hierarchy_state", "partial_application_root_missing"),
                             ("geometry", [1440, 3120, 1]), ("application_windows", 2)):
            with self.subTest(field=field):
                w = window()
                w["focus_observation"][field] = value
                self.assertIsNone(self.cycle.disclosure_close(w))

    def test_dispatch_rechecks_identity_and_never_taps_agree(self):
        self.assertTrue(self.cycle.dismiss_sheet(window(), 90))
        self.assertEqual(self.identity_checks, [("disclosure-close", 90)])
        self.assertEqual(self.device.taps, [(147, 838)])
        self.assertEqual(self.device.backs, 0)
        self.cycle.dismiss_sheet(window(), 90)
        self.assertEqual(self.device.taps, [(147, 838)])

    def test_accessibility_window_id_may_change_between_reads(self):
        for n in self.fresh["controls"] + self.fresh["windows"]:
            if n["window_id"] == 4:
                n["window_id"] = 44
        self.cycle.dismiss_sheet(window(), 90)
        self.assertEqual(self.device.taps, [(147, 838)])

    def test_changed_fresh_target_or_focus_sends_nothing(self):
        self.close(self.fresh)["bounds"] = [64, 754, 232, 922]
        self.cycle.dismiss_sheet(window(), 90)
        self.assertFalse(self.device.taps)
        self.assertEqual(self.device.backs, 0)
        self.fresh = window()
        self.focus_ok = False
        self.cycle.dismiss_sheet(window(), 90)
        self.assertFalse(self.device.taps)

    def test_identity_change_and_exhausted_budget_send_nothing(self):
        def changed(*args):
            raise RuntimeError("identity changed")
        self.cycle.verify_action_identity = changed
        with self.assertRaises(RuntimeError):
            self.cycle.dismiss_sheet(window(), 90)
        self.assertFalse(self.device.taps)
        self.cycle.verify_action_identity = lambda *a: None
        self.cycle.dismiss_sheet(window(), 1)
        self.assertFalse(self.device.taps)

    def test_unknown_dispatch_outcome_is_consumed_without_fallback(self):
        self.device.error = RuntimeError("unknown transport result")
        with self.assertRaises(RuntimeError):
            self.cycle.dismiss_sheet(window(), 90)
        self.device.error = None
        self.cycle.dismiss_sheet(window(), 90)
        self.assertEqual(self.device.taps, [(147, 838)])
        self.assertEqual(self.device.backs, 0)

    def test_missing_proven_close_keeps_single_back_fallback(self):
        w = window()
        w["controls"].remove(self.close(w))
        self.fresh = copy.deepcopy(w)
        self.cycle.dismiss_sheet(w, 90)
        self.cycle.dismiss_sheet(w, 90)
        self.assertFalse(self.device.taps)
        self.assertEqual(self.device.backs, 1)


if __name__ == "__main__":
    unittest.main()
