"""Offline geometry validation for the adapted Android 15 input reader."""
import ast
import math
from pathlib import Path
import re
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
adapt_native_input = runpy.run_path(str(ROOT / "control/upstream_input.py"))["adapt_native_input"]
WORKER = (ROOT / "qa/script_host.py").read_text()
HELPER = (ROOT / "qa/qa_input_ready.py").read_text()
PROFILE = {"input": {"name": "sec_touchscreen", "x": {"minimum": 0, "maximum": 1439},
                     "y": {"minimum": 0, "maximum": 3119}}}
VIEWPORT = ("Viewport INTERNAL: displayId=0, uniqueId=local:0, port=0, orientation=0, "
            "logicalFrame=[0, 0, 1440, 3120], physicalFrame=[0, 0, 1440, 3120], "
            "deviceSize=[1440, 3120], isActive=[1]")
READER = (VIEWPORT, "DisplayBounds: 1440x3120", "InputDeviceOrientation: Rotation0",
          "RawToDisplay Transform: (ROT_0) (IDENTITY)", "RawRotation Transform: (ROT_0) (IDENTITY)",
          "PhysicalFrameInRotatedDisplay: Rect{0, 0, 1440, 3120}")
SIZE = "    logicalSize=1440x3120"


def android15_dump():
    source = Path(__file__).with_name("test_native_input_fixture.txt").read_text()
    start = source.index("      Viewport INTERNAL:")
    end = source.index("      Last Raw Button State:", start)
    text = source[:start] + "".join(f"      {field}\n" for field in READER) + source[end:]
    text = re.sub(r"^        Viewport INTERNAL:.*$", "        " + VIEWPORT, text, flags=re.M)
    text = text.replace("max=719.000", "max=1439.000").replace("max=1279.000", "max=3119.000")
    return text[:text.index("    logicalSize=")] + SIZE + "\n        transform (ROT_0) (IDENTITY)\n"


class Android15InputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        adapted, _ = adapt_native_input(WORKER, HELPER)
        # Execute just the pure mapper and its exception class, with no broker or service.
        tree = ast.parse(adapted)
        tree.body = [node for node in tree.body if getattr(node, "name", None)
                     in ("native_touch_point", "TransportUnavailable")]
        namespace = {"math": math, "re": re}
        exec(compile(tree, "script_host.py", "exec"), namespace)
        cls.point = staticmethod(namespace["native_touch_point"])
        cls.unavailable = namespace["TransportUnavailable"]
        cls.dump = android15_dump()

    def test_identity_mapping_and_readiness_centre(self):
        for coords, expected in (((0, 0), (0, 0)), ((1439, 3119), (1439, 3119)),
                                 ((None, None), (719, 1559))):
            with self.subTest(coords=coords):
                x, y, mapping = self.point(self.dump, PROFILE, *coords)
                self.assertEqual((x, y), expected)
                self.assertEqual(mapping, {"device_id": 2, "display_id": 0,
                                           "logical_size": [1440, 3120], "orientation": 0})

    def test_mismatched_reader_frames_and_orientation_are_rejected(self):
        for before, after in (("DisplayBounds: 1440x3120", "DisplayBounds: 1441x3120"),
                              ("logicalFrame=[0, 0, 1440", "logicalFrame=[0, 0, 1439"),
                              ("physicalFrame=[0, 0, 1440", "physicalFrame=[0, 0, 1441"),
                              ("deviceSize=[1440, 3120]", "deviceSize=[1440, 3119]"),
                              ("Rect{0, 0, 1440, 3120}", "Rect{1, 0, 1440, 3120}"),
                              ("Rotation0", "Rotation90"), ("isActive=[1]", "isActive=[0]"),
                              ("RawToDisplay Transform: (ROT_0) (IDENTITY)", "RawToDisplay Transform: (ROT_0) (SCALE)"),
                              ("RawRotation Transform: (ROT_0) (IDENTITY)", "RawRotation Transform: (ROT_90) (ROTATE)")):
            with self.subTest(before=before), self.assertRaisesRegex(self.unavailable, "Android 15"):
                self.point(self.dump.replace(before, after, 1), PROFILE, None, None)

    def test_matched_profile_and_raw_axis_still_have_to_fit_the_frame(self):
        profile = {"input": {**PROFILE["input"], "x": {"minimum": 0, "maximum": 1438}}}
        dump = self.dump.replace("X: min=0, max=1439,", "X: min=0, max=1438,")
        with self.assertRaisesRegex(self.unavailable, "native input and viewport geometry disagree"):
            self.point(dump, profile, None, None)

    def test_duplicate_reader_fields_are_ambiguous_even_if_identical(self):
        for field in READER:
            with self.subTest(field=field), self.assertRaisesRegex(self.unavailable, "ambiguous"):
                self.point(self.dump.replace(field, field + "\n      " + field, 1), PROFILE, None, None)

    def test_dispatcher_must_agree_with_reader(self):
        for size in ("1440x3119", "1439x3120"):
            with self.subTest(size=size), self.assertRaisesRegex(self.unavailable, "dispatcher and reader"):
                self.point(self.dump.replace(SIZE, "    logicalSize=" + size), PROFILE, None, None)

    def test_duplicate_dispatcher_size_is_ambiguous(self):
        for extra in (SIZE, "    logicalSize=720x1280"):
            with self.subTest(extra=extra), self.assertRaises(self.unavailable):
                self.point(self.dump.replace(SIZE, SIZE + "\n" + extra), PROFILE, None, None)

    def test_modified_helper_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unexpected native input helper version"):
            adapt_native_input(WORKER, HELPER + "\n")


if __name__ == "__main__":
    unittest.main()
