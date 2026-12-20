"""Verify the standalone installer without changing any system path."""
from pathlib import Path
from legacy_entrypoints import legacy_entrypoint
import os
import runpy
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
ADDON = ROOT / "addons/model-ram"
MANAGE = runpy.run_path(str(ADDON / "install.py"))["manage"]


class ModelRamInstall(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name).resolve()
        self.target = self.directory / "xenoid-model-ram"
        self.source = ADDON / self.target.name

    def apply(self, action):
        return MANAGE(action, self.source, self.target, legacy_entrypoint('xenoid-fleet'), os.getuid())

    def test_round_trip(self):
        self.assertFalse(self.apply("check")["installed"])
        self.assertFalse(self.target.exists())
        self.assertTrue(self.apply("install")["changed"])
        self.assertEqual(self.target.read_bytes(), self.source.read_bytes())
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o755)
        self.assertFalse(self.apply("install")["changed"])
        self.assertTrue(self.apply("status")["installed"])
        self.assertTrue(self.apply("rollback")["changed"])
        self.assertFalse(self.apply("rollback")["changed"])
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_drift(self):
        self.apply("install")
        self.target.write_bytes(b"edited")
        for action in ("install", "status", "check", "rollback"):
            with self.assertRaises(ValueError):
                self.apply(action)
        self.assertEqual(self.target.read_bytes(), b"edited")

    def test_symlink(self):
        self.target.symlink_to(self.source)
        for action in ("install", "rollback"):
            with self.assertRaises(ValueError):
                self.apply(action)
        self.assertTrue(self.target.is_symlink())

    def test_tampered_source(self):
        self.source = self.directory / "other"
        self.source.write_bytes(b"untrusted")
        with self.assertRaises(ValueError):
            self.apply("install")
        self.assertFalse(self.target.exists())

    def test_failed_publication(self):
        with patch("os.link", side_effect=OSError("test failure")), self.assertRaises(OSError):
            self.apply("install")
        self.assertEqual(list(self.directory.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
