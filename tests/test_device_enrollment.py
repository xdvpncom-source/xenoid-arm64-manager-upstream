"""Offline tests for official, create-scoped Debug 45 enrollment."""
import hashlib
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]


class RemoteError(Exception):
    pass


class Library:
    def __init__(self, storage):
        self.storage = storage

    def path(self, blob):
        return self.storage.directory / (blob + ".apk")


with patch.dict(sys.modules, {"remote": SimpleNamespace(RemoteError=RemoteError),
                              "apks": SimpleNamespace(ApkLibrary=Library)}):
    module = runpy.run_path(str(ROOT / "control/device_enrollment.py"))
enroll = module["enroll_created"]


def device(number):
    return {"id": number, "status": "running", "instance_id": f"00000000-0000-0000-0000-{number:012x}",
            "resource_tag": f"{number:012x}", "container_id": f"{number:064x}"}


class Scripts:
    def __init__(self):
        self.shared = {"enabled": True, "effective_settings": {"verify_apk": True},
                       "source": (ROOT / "addons/foxi-network/debug-pilot/foxi-debug-vpn.py").read_text()}

    def get_shared(self, _):
        return {"shared": self.shared}

    def queue_startup(self, *_):
        raise AssertionError("Only the existing panel inventory callback may queue startup")

    @staticmethod
    def _eligible_runtime(row):
        return row["status"] == "running" and bool(row.get("container_id"))


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.storage = Mock(directory=Path(tmp.name))
        self.scripts = Scripts()
        self.jobs = SimpleNamespace(storage=self.storage, on_inventory=self.scripts.queue_startup,
                                    _install_apk=Mock())
        self.log, self.ssh = Mock(), object()
        self.host = {"id": 13}
        self.path = self.storage.directory / "fixture.apk"
        fixture = b"small offline fixture"
        self.path.write_bytes(fixture)
        self.digest = hashlib.sha256(fixture).hexdigest()
        # Exercise the entire file verification path with a tiny local stand-in.
        pins = patch.dict(enroll.__globals__, DEBUG_APK_SHA256=self.digest, DEBUG_APK_SIZE=len(fixture))
        pins.start()
        self.addCleanup(pins.stop)
        self.scripts.shared["source"] = self.scripts.shared["source"].replace(module["DEBUG_APK_SHA256"], self.digest)
        self.apk = {"id": 41, "sha256": self.digest, "size": len(fixture)}
        self.storage.apks.return_value = [dict(self.apk, id=43, sha256="a" * 64), self.apk]
        self.storage.get_apk.return_value = dict(self.apk, blob="fixture")
        self.storage.installed_apk_binding.return_value = None

    def enroll(self, ids=(2,), existing=frozenset(), after=None, **options):
        if after is None:
            after = [device(2)]
        return enroll(self.jobs, self.host, self.ssh, ids, existing, after, self.log,
                      **{"enabled": True, **options})

    def test_warm_network_requires_verified_install_and_current_binding(self):
        import time
        cache = self.storage.directory / "cache.json"
        cache.write_text(json.dumps({"active": True, "devices": {"13:2": {"seen": int(time.time()) + 15,
                        "digest": "a" * 64}}, "published": {"13:2": "a" * 64}}))
        params = dict(enrollment_only=True, sha256=self.digest, identities={13: {2: device(2)}})
        self.log.device_results = {2: {"status": "succeeded"}}
        self.storage.installed_apk_binding.return_value = dict(device(2), sha256=self.digest)
        ssh = Mock()
        ssh.root.return_value = SimpleNamespace(code=0, stdout=b"Starting")
        warm = module["warm_network"]
        warm(self.jobs, 13, ssh, dict(params, enrollment_only=False), self.log, cache=cache)
        ssh.root.assert_not_called()
        warm(self.jobs, 13, ssh, params, self.log, cache=cache, timeout=1)
        ssh.root.assert_called_once()
        self.assertEqual(ssh.root.call_args.args[0][-1], module["DEBUG_PACKAGE"] + "/com.xdvpn.app.MainActivity")
        self.assertIn("acknowledged", self.log.write.call_args.args[0])
        self.storage.installed_apk_binding.return_value["instance_id"] = "changed"
        with self.assertRaises(RemoteError):
            warm(self.jobs, 13, ssh, params, self.log, cache=cache)
        ssh.root.assert_called_once()

    def test_reused_number_is_scoped_to_a_verified_different_instance(self):
        def row(index):
            d = device(index)
            tag = hashlib.sha256(b"xenoid-instance/v1\0" + d["instance_id"].encode()).hexdigest()[:12]
            return dict(d, id=2, resource_tag=tag)

        old, fresh = row(1), row(2)
        prior = dict(old, host_id=13, device_id=2, apk_id=7, install_job_id=21)
        self.storage.installed_apk_binding.return_value = prior
        self.assertEqual(self.enroll(existing={2}, after=[fresh]), [])
        self.assertEqual(self.enroll(after=[old]), [])
        self.assertEqual(self.enroll(after=[dict(fresh, resource_tag="0"*12)]), [])
        self.assertEqual(self.enroll(after=[fresh]), [2])
        params = self.jobs._install_apk.call_args.args[3]
        self.assertEqual(params["retired_bindings"], {2: prior})
        self.assertEqual(params["identities"][13][2]["instance_id"], fresh["instance_id"])
        self.assertFalse(params["allow_recovery"])

    def test_explicit_new_device_excludes_old_and_unrequested(self):
        old = set(range(1, 74))
        after = [device(i) for i in range(1, 76)]
        self.assertEqual(self.enroll([2, 74, 74], old, after), [74])
        self.storage.installed_apk_binding.assert_called_once_with(13, 74)
        self.storage.get_apk.assert_called_once_with(41, private=True)
        row = device(74)
        ident = {key: row[key] for key in ("instance_id", "resource_tag", "container_id")}
        self.jobs._install_apk.assert_called_once_with(
            self.host, self.ssh, [74],
            {"source": self.path, "sha256": self.digest, "apk_id": 41, "identities": {13: {74: ident}},
             "allow_recovery": False, "enrollment_only": True}, self.log, official_runtime=True)
        self.storage.set_apk_deployment.assert_not_called()
        self.storage.bind_installed_apk.assert_not_called()

    def test_new_host_sends_only_missing_ids_once_and_replay_skips(self):
        after = [device(i) for i in (1, 2, 3)]
        bound = {2: {"apk_id": 7, "instance_id": "old"}}
        self.storage.installed_apk_binding.side_effect = lambda host, number: bound.get(number)

        def installer(host, ssh, ids, params, log, **kwargs):
            bound.update({number: {"apk_id": params["apk_id"]} for number in ids})

        self.jobs._install_apk.side_effect = installer
        self.assertEqual(self.enroll([3, 2, 1], set(), after), [1, 3])
        self.assertEqual(self.enroll([3, 2, 1], set(), after), [])
        self.assertEqual(bound[2]["apk_id"], 7)
        self.jobs._install_apk.assert_called_once()
        self.storage.apks.assert_called_once()

    def test_off_by_default_and_no_implicit_targets(self):
        self.assertEqual(enroll(self.jobs, self.host, self.ssh, [2], set(), [device(2)], self.log), [])
        self.assertEqual(self.enroll(enabled=1), [])
        self.assertEqual(self.enroll(ids=[]), [])
        self.assertEqual(self.enroll(existing={2}), [])
        self.jobs.on_inventory = None
        self.assertEqual(self.enroll(), [])
        self.storage.apks.assert_not_called()
        self.jobs._install_apk.assert_not_called()

    def test_requires_matching_enabled_effective_shared_settings(self):
        shared = self.scripts.shared
        for override in (None, {"enabled": False}, {"effective_settings": {}},
                         {"effective_settings": {"verify_apk": False}, "settings": {"verify_apk": True}},
                         {"effective_settings": {"verify_apk": True, "package": "another.app"}},
                         {"effective_settings": {"verify_apk": True, "android_user": "10"}},
                         {"source": "RUN_SETTINGS = {'verify_apk': True}"},
                         {"source": shared["source"].replace(self.digest, "a" * 64)},
                         {"source": shared["source"] + "\nDEBUG_PACKAGE = 'another.app'"},
                         {"source": "malformed("}):
            self.scripts.shared = {**shared, **override} if override else None
            self.assertEqual(self.enroll(), [])
        self.storage.apks.assert_not_called()
        self.jobs._install_apk.assert_not_called()

    def test_disabled_during_file_verification(self):
        self.log.check.side_effect = lambda: self.scripts.shared.update(enabled=False)
        self.assertEqual(self.enroll(), [])
        self.jobs._install_apk.assert_not_called()

    def test_unverified_ownership_or_malformed_scope_does_not_install(self):
        for args in ({"after": []}, {"after": [device(2), device(2)]},
                     {"after": [dict(device(2), status="stopped")]},
                     {"after": [dict(device(2), container_id=None)]},
                     {"existing": None}, {"ids": [True]}, {"ids": [-1]}):
            with self.assertRaises(RemoteError):
                self.enroll(**args)
        self.jobs._install_apk.assert_not_called()

    def test_wrong_upload_or_changed_record_does_not_fall_back(self):
        for private in (None, dict(self.apk, id=42), dict(self.apk, sha256="0" * 64), dict(self.apk, size=1)):
            self.storage.get_apk.return_value = private
            with self.assertRaises(RemoteError):
                self.enroll()
        self.storage.apks.return_value = [dict(self.apk, sha256="a" * 64)]
        with self.assertRaisesRegex(RemoteError, "Upload"):
            self.enroll()
        self.jobs._install_apk.assert_not_called()

    def test_local_file_corrupt_missing_or_symlink(self):
        self.path.write_bytes(b"X" * self.apk["size"])
        with self.assertRaisesRegex(RemoteError, "checksum"):
            self.enroll()
        self.path.unlink()
        with self.assertRaises(RemoteError):
            self.enroll()
        target = self.path.with_suffix(".file")
        target.write_bytes(b"small offline fixture")
        self.path.symlink_to(target)
        with self.assertRaises(RemoteError):
            self.enroll()
        self.jobs._install_apk.assert_not_called()

    def test_failed_install_is_not_retried_or_bound(self):
        self.jobs._install_apk.side_effect = RemoteError("installation failed")
        with self.assertRaisesRegex(RemoteError, "installation failed"):
            self.enroll()
        self.jobs._install_apk.assert_called_once()
        self.storage.bind_installed_apk.assert_not_called()

    def interrupt(self, ids=(2,)):
        self.jobs._install_apk.side_effect = RemoteError("interrupted")
        with self.assertRaisesRegex(RemoteError, "interrupted"):
            self.enroll(ids, set(), [device(i) for i in ids])
        self.jobs._install_apk.reset_mock(side_effect=True)
        return self.storage.directory / "debug-enrollment-13.json"

    def test_explicit_retry_resumes_only_exact_interrupted_instance_once(self):
        state = self.interrupt()
        self.assertEqual(state.stat().st_mode & 0o077, 0)
        record = json.loads(state.read_bytes())
        self.assertEqual(list(record), ["2"])
        self.assertRegex(record["2"], r"^[a-f0-9]{64}$")
        # Even a new controller object must be able to resume. Never infer
        # permission to install on other existing slots in the same request.
        self.jobs = SimpleNamespace(storage=self.storage, on_inventory=self.scripts.queue_startup,
                                    _install_apk=Mock())
        rows = [device(1), dict(device(2), container_id="f" * 64), device(3)]
        self.assertEqual(self.enroll([1], {1, 2, 3}, rows), [])
        self.assertTrue(state.exists())
        self.assertEqual(self.enroll([1, 2, 3], {1, 2, 3}, rows), [2])
        self.assertFalse(state.exists())
        self.assertEqual(self.enroll([2], {1, 2, 3}, rows), [])
        self.jobs._install_apk.assert_called_once()
        args = self.jobs._install_apk.call_args.args
        self.assertEqual(args[2], [2])
        self.assertEqual(args[3]["identities"][13][2]["container_id"], "f" * 64)

    def test_no_retry_after_recreation_on_same_slot_or_different_host(self):
        for field in ("instance_id", "resource_tag"):
            state = self.interrupt()
            self.host = {"id": 14}
            self.assertEqual(self.enroll(existing={2}), [])
            self.host = {"id": 13}
            replacement = {**device(2), field: device(3)[field]}
            self.assertEqual(self.enroll([1, 2], {1, 2}, [device(1), replacement]), [])
            self.assertFalse(state.exists())
            self.assertEqual(self.enroll(existing={2}), [])
            self.jobs._install_apk.assert_not_called()

    def test_retry_respects_disabled_script_stopped_device_and_new_binding(self):
        state = self.interrupt()
        self.scripts.shared["enabled"] = False
        self.assertEqual(self.enroll(existing={2}), [])
        self.scripts.shared["enabled"] = True
        self.assertEqual(self.enroll(existing={2}, after=[dict(device(2), status="stopped")]), [])
        self.storage.installed_apk_binding.return_value = {"apk_id": 7}
        self.assertEqual(self.enroll(existing={2}), [])
        self.assertFalse(state.exists())
        self.jobs._install_apk.assert_not_called()

    def test_partial_failure_retains_only_unconfirmed_slots(self):
        self.log.device_results = {2: {"status": "succeeded"}, 3: {"status": "failed"}}
        state = self.interrupt([2, 3])
        self.assertEqual(list(json.loads(state.read_bytes())), ["3"])
        self.assertEqual(self.enroll([2, 3], {2, 3}, [device(2), device(3)]), [3])
        self.assertFalse(state.exists())

    def test_corrupt_or_overfull_state_fails_closed(self):
        state = self.interrupt()
        original = state.read_bytes()
        with patch.dict(enroll.__globals__, MAX_PENDING=1):
            with self.assertRaisesRegex(RemoteError, "Too many"):
                self.enroll([3], {2}, [device(2), device(3)])
        self.assertEqual(state.read_bytes(), original)
        state.write_bytes(b'{"2": true}')
        with self.assertRaisesRegex(RemoteError, "Invalid"):
            self.enroll(existing={2})
        self.jobs._install_apk.assert_not_called()

    def test_failed_atomic_write_retains_previous_pointer(self):
        state = self.interrupt()
        original = state.read_bytes()
        with patch("os.replace", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                self.enroll([3], {2}, [device(2), device(3)])
        self.assertEqual(state.read_bytes(), original)
        self.assertEqual(set(self.storage.directory.iterdir()), {state, self.path})
        self.jobs._install_apk.assert_not_called()


if __name__ == "__main__":
    unittest.main()
