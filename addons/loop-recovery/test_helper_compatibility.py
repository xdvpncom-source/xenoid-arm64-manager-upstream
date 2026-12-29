"""The native owner recovery pin must not admit unknown or writable helpers."""
import hashlib
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import host


ROOT = Path(__file__).resolve().parents[2]
OLD = "23df019e4699d8687401858bf38f4629794637bcc84fb46697f1f6c8d71e7bf3"
NEW = "dbb5349342a3a886bfe4528c565f1f210195815961f13b2d1a301bd8a95d3f8e"


class ReachedNativeSetup(Exception):
    pass


class HelperFile:
    def __init__(self, path):
        self.raw = path.read_bytes()
        self.symlink, self.owner, self.mode = False, 0, stat.S_IFREG | 0o755

    def is_symlink(self):
        return self.symlink

    def stat(self):
        return SimpleNamespace(st_uid=self.owner, st_mode=self.mode)

    def read_bytes(self):
        return self.raw


class HelperCompatibility(unittest.TestCase):
    def setUp(self):
        self.files = {name: HelperFile(ROOT / "qa" / name) for name in host.PINS}
        self.h = SimpleNamespace(UPSTREAM=Path("/fixture"), adopt_native_environment=Mock())

    def inspect(self):
        files = self.files
        class Sources:
            def __truediv__(self, name):
                return files[name]
            def __str__(self):
                return "/fixture/helpers"
        with patch.object(host, "SCRIPTS", Sources()), \
                patch.object(host, '_worker_input_source', side_effect=lambda value: host.hashlib.sha256(value.read_bytes()).hexdigest()), \
                patch.object(sys, "path", list(sys.path)), \
                patch.dict(sys.modules, script_host=self.h, identity_reservations=SimpleNamespace()), \
                patch.object(host.os, "chdir", side_effect=ReachedNativeSetup):
            try:
                host.inspect_one({}, False)
            finally:
                self.h.adopt_native_environment.assert_not_called()

    def test_new_actual_native_module_is_admitted_without_changing_other_pins(self):
        self.assertEqual(host.PINS["identity_reservations.py"], (OLD, NEW))
        self.assertEqual(hashlib.sha256(self.files["identity_reservations.py"].raw).hexdigest(), NEW)
        with self.assertRaises(ReachedNativeSetup):
            self.inspect()

    def test_previous_native_pin_remains_admitted_during_staged_rollout(self):
        original = hashlib.sha256
        target = self.files["identity_reservations.py"].raw
        def digest(raw):
            return SimpleNamespace(hexdigest=lambda: OLD) if raw == target else original(raw)
        with patch.object(host.hashlib, "sha256", side_effect=digest), self.assertRaises(ReachedNativeSetup):
            self.inspect()

    def test_unknown_native_bytes_or_changed_reader_are_rejected_before_native_setup(self):
        for name in ("identity_reservations.py", "qa_ui_reader.py"):
            source = self.files[name]
            original = source.raw
            source.raw += b"\n# unreviewed content\n"
            with self.subTest(name=name), self.assertRaisesRegex(host.Blocked, "helper_changed"):
                self.inspect()
            source.raw = original

    def test_links_wrong_owner_or_writable_new_module_remain_rejected(self):
        source = self.files["identity_reservations.py"]
        for key, value in (("symlink", True), ("owner", 1), ("mode", stat.S_IFREG | 0o777)):
            original = getattr(source, key)
            setattr(source, key, value)
            with self.subTest(key=key), self.assertRaisesRegex(host.Blocked, "helper_changed"):
                self.inspect()
            setattr(source, key, original)

    def official_hashes(self, *, changed=None):
        self.files['script_runtime.py'] = HelperFile(ROOT / 'qa' / 'script_runtime.py')
        pins = {item.raw: host.OFFICIAL_PINS[name] for name, item in self.files.items()}
        if changed:
            pins[self.files[changed].raw] = '0' * 64
        return lambda raw: SimpleNamespace(hexdigest=lambda: pins[raw])

    def test_exact_official_worker_reader_identity_runtime_bundle_is_admitted(self):
        with patch.object(host.hashlib, 'sha256', side_effect=self.official_hashes()), \
                self.assertRaises(ReachedNativeSetup):
            self.inspect()

    def test_official_bundle_cannot_mix_old_reader_or_changed_runtime(self):
        for name in ('qa_ui_reader.py', 'script_runtime.py'):
            with self.subTest(name=name), \
                    patch.object(host.hashlib, 'sha256', side_effect=self.official_hashes(changed=name)), \
                    self.assertRaisesRegex(host.Blocked, 'helper_changed'):
                self.inspect()


if __name__ == "__main__":
    unittest.main()
