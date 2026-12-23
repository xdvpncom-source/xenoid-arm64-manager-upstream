"""Replay a UMP hierarchy with the pinned test app's foreground and window metadata."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from . import ROOT
from .test_debug import ConnectionDevice, e


def privacy_form():
    w = ConnectionDevice().inspect_window()
    fixture = ROOT / "tests/fixtures/ad_windows/actual-ump-consent.json"
    nodes = json.loads(fixture.read_text())["window"]["controls"]
    for n in nodes:
        n.update(package=e["DEBUG_PACKAGE"])
        n["text"] = n.get("text", "").replace("V2 VPN", "Publisher Test Ads")
    w["controls"] = nodes
    w["windows"][0].update({k: v for k, v in nodes[0].items() if k.startswith("window_")})
    return w


def negative(w):
    return next(c for c in w["controls"] if c.get("text") == "Do not consent")


class FormDevice(ConnectionDevice):
    def __init__(self):
        super().__init__()
        self.form = privacy_form()
        self.refusals = []

    def inspect_window(self, **kw):
        if self.form is not None:
            self.sleep(0.1)
            return deepcopy(self.form)
        return super().inspect_window(**kw)

    def tap(self, x, y):
        if self.form is None:
            super().tap(x, y)
            return
        self.refusals.append((x, y))
        self.form = None


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        self.dev = FormDevice()
        self.cycle = e["Cycle"](self.dev)
        clock = patch.dict(e, {"time": self.dev.clock})
        clock.start()
        self.addCleanup(clock.stop)

    def test_refusal_precedes_connect_and_both_verifications(self):
        self.cycle.run(360)
        self.assertEqual(self.dev.refusals, [(540, 1884)])
        self.assertEqual(self.dev.actions, ["open", "connect", "close"])
        self.assertIn("Foxi final connection verified for current attempt", self.dev.logs)
        self.assertIn("Input sent: Do not consent on Foxi privacy form", self.dev.logs)

    def test_ids_are_per_snapshot_and_coordinates_are_read_from_current_target(self):
        negative(self.dev.form)["bounds"] = [175, 1810, 675, 1910]
        old = deepcopy(self.dev.form)
        for n in self.dev.form["controls"] + self.dev.form["windows"]:
            n["window_id"] += 1
        self.cycle.process(old, 360)
        self.assertEqual(self.dev.refusals, [(425, 1860)])
        self.dev.form = old
        self.cycle.process(old, 360)
        self.assertEqual(len(self.dev.refusals), 1)
        self.assertFalse(self.dev.actions)

    def test_ambiguous_disabled_or_overlapped_refusal(self):
        for mode in ("ambiguous", "disabled", "mixed", "foreign", "covered", "window", "no-title",
                     "no-options", "not-button", "hidden", "outside", "no-webview", "truncated"):
            w = privacy_form()
            n = negative(w)
            if mode == "ambiguous":
                w["controls"].append(dict(n, bounds=[50, 1500, 150, 1550]))
            if mode == "disabled":
                n["enabled"] = False
            if mode == "mixed":
                n["content_desc"] = "Consent"
            if mode == "foreign":
                n["package"] = "another.app"
            if mode == "covered":
                w["controls"].append(dict(n, text="Allow"))
            if mode == "window":
                w["windows"].append(dict(window_id=92, window_layer=5, window_bounds=n["bounds"]))
            if mode == "no-title":
                w["controls"] = [c for c in w["controls"] if "asks for" not in c.get("text", "")]
            if mode == "no-options":
                w["controls"] = [c for c in w["controls"] if c.get("text") != "Manage options"]
            if mode == "not-button":
                n["class_name"] = "android.widget.TextView"
            if mode == "hidden":
                n["visible"] = False
            if mode == "outside":
                n["bounds"] = [10, 2500, 150, 2700]
            if mode == "no-webview":
                w["controls"] = [c for c in w["controls"] if "WebView" not in c["class_name"]]
            if mode == "truncated":
                w["truncated"] = True
            with self.subTest(mode=mode):
                self.assertIsNone(self.cycle.privacy_target(w))
                self.cycle.process(w, 360)
                self.assertFalse(self.dev.refusals or self.dev.actions)

    def test_reject_stale_snapshot_or_focus_change(self):
        first = privacy_form()
        for change in ({"user": 10}, {"token": "b987"}, {"elapsed_seconds": 6}, {"geometry_match": False}):
            self.dev.form = deepcopy(first)
            self.dev.form["focus_observation"].update(change)
            self.cycle.process(first, 360)
        self.dev.form = deepcopy(first)
        negative(self.dev.form)["bounds"] = [170, 1820, 780, 1930]
        self.cycle.process(first, 360)
        self.dev.form = deepcopy(first)
        self.cycle.process(first, self.dev.now + 1)
        self.dev.focus = "mCurrentFocus=Window{f33 u0 " + e["MAIN"] + "}"
        self.cycle.process(first, 360)
        self.assertFalse(self.dev.refusals or self.dev.actions)

    def test_no_interaction_if_app_changed(self):
        self.dev.uid = "10333"
        with self.assertRaises(e["DebugBuildRequired"]):
            self.cycle.process(self.dev.form, 360)
        self.assertFalse(self.dev.refusals or self.dev.actions)
