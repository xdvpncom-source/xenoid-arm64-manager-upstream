"""Offline checks for the one-use debug status shared across worker startup."""
from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_upstream_resources as resources

worker = resources.worker
APK = "624c98ba4ce6b80697c1e1c2e16008647e2b5340e005f2771043c9771c7f3972"
BASE = "/data/app/fixture/base.apk"
PACKAGE = ("pm", "path", "--user", "0", "com.foxivpn.company")
DIGEST = ("sha256sum", BASE)
BOOT = ("getprop", "sys.boot_completed")


class DebugSnapshotTests(unittest.TestCase):
    def setUp(self):
        fixture = self.fixture = resources.TestOfficialResources()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.manager, self.broker = fixture.manager, fixture.broker
        self.manager.instance_operation_lock.side_effect = lambda **kw: nullcontext()
        self.broker.manager = self.manager
        self.broker.android_user.return_value = "current"
        self.broker.stopping.is_set.return_value = False
        self.broker.resolved_app = "com.foxivpn.company"
        self.broker.config.update(
            script_id=8, shared_app=True, verify_apk=True, identity_reservations=True,
            assigned_apk={"sha256": APK}, assigned_apk_size=100197720, run_id="a" * 32,
            instance_id=self.manager.context.instance_id, resource_tag=self.manager.context.resource_tag,
            expected_container_id=fixture.cid)
        self.scope = SimpleNamespace(folder=Path("1"), iteration=2, run=self.broker.config["run_id"])
        self.broker.regeneration_receipts = self.scope
        fixture.responses.update({PACKAGE: "package:" + BASE, DIGEST: f"{APK}  {BASE}", BOOT: "1"})
        self.pending = Mock(return_value=False)
        self.process = Mock(return_value={"pid": 42, "start_ticks": 8})
        modules = {"qa_graphics": SimpleNamespace(pending=self.pending, worker_owner=Mock()),
                   "identity_reservations": SimpleNamespace(process_binding=self.process,
                                                            run_folder=Mock(return_value=None))}
        self.enterContext(patch.dict(sys.modules, modules))
        self.now = Mock(return_value=100.0)
        self.status = Mock(side_effect=lambda name: deepcopy(fixture.status))
        self.enterContext(patch.dict(worker.worker_boundary.__globals__, _official_status=self.status,
                                     time=SimpleNamespace(monotonic=self.now)))

    def boundary(self):
        with tempfile.TemporaryFile() as lock:
            return worker.worker_boundary(1, self.broker.config, self.manager, lock.fileno())

    def start(self):
        self.assertFalse(self.boundary()["deferred"])
        worker.verify_official_start(self.scope.folder, self.broker.config, self.manager)

    def apply(self, force=True):
        return self.fixture.apply(force=force, broker=self.broker)

    def commands(self):
        return [tuple(call.args[1]) for call in self.broker.native_display_exec.call_args_list]

    def assert_fallback(self, *, probes=False, force=True):
        self.manager.status.reset_mock()
        self.broker.native_display_exec.reset_mock()
        result = self.apply(force)
        self.assertTrue(result["ok"])
        self.assertNotIn("foxi_debug_start_verified", result)
        self.manager.status.assert_called_once_with()
        self.assertEqual(PACKAGE in self.commands(), probes)

    def test_verified_start_is_consumed_once_and_still_checks_the_display(self):
        self.start()
        self.now.return_value = 108.0
        result = self.apply()
        self.assertTrue(result["foxi_debug_start_verified"])
        self.status.assert_called_once_with("phone-1")
        self.manager.status.assert_not_called()
        self.assertEqual(self.commands()[:3], [PACKAGE, DIGEST, BOOT])
        self.assertIn(("wm", "size"), self.commands())
        self.assertIn(("dumpsys", "SurfaceFlinger", "--latency"), self.commands())
        self.assert_fallback()

    def test_unverified_or_deferred_boundary_cannot_supply_a_snapshot(self):
        self.assertFalse(self.boundary()["deferred"])
        self.assert_fallback()
        self.start()
        self.pending.return_value = True
        self.assertTrue(self.boundary()["deferred"])
        self.pending.return_value = False
        self.assert_fallback()

    def test_expired_or_future_snapshot_is_discarded(self):
        for timestamp in (108.01, 99.99):
            with self.subTest(timestamp=timestamp):
                self.start()
                self.now.return_value = timestamp
                self.assert_fallback()
                self.now.return_value = 100.0
                self.assert_fallback()

    def test_snapshot_can_expire_during_apk_verification(self):
        self.start()
        self.now.side_effect = [107.9, 108.1]
        self.assert_fallback(probes=True)
        self.assertIn(BOOT, self.commands())

    def test_changed_process_resources_or_pending_transaction_prevent_reuse(self):
        self.start()
        self.process.return_value = {"pid": 42, "start_ticks": 9}
        self.assert_fallback()
        self.start()
        self.fixture.owned["HostConfig"]["MemorySwap"] += 1
        self.assert_fallback()
        self.start()
        self.pending.return_value = True
        self.assert_fallback()

    def test_change_during_boundary_status_invalidates_previous_start(self):
        self.start()

        def changed(name):
            self.fixture.owned["HostConfig"]["MemorySwap"] += 1
            return deepcopy(self.fixture.status)

        self.status.side_effect = changed
        self.assertEqual(self.boundary(), {"ok": False, "code": "official_worker_runtime_changed"})
        self.assert_fallback()

    def test_wrong_iteration_run_folder_user_or_package_prevents_reuse(self):
        for obj, key, value in ((self.scope, "iteration", 1), (self.scope, "run", "b" * 32),
                                (self.scope, "folder", Path("2")), (self.broker, "resolved_app", "other"),
                                (self.broker.android_user, "return_value", "10")):
            with self.subTest(key=key):
                self.start()
                with patch.object(obj, key, value):
                    self.assert_fallback()
                self.assert_fallback()

    def test_non_debug_assignment_is_ineligible_at_capture_and_consumption(self):
        for change in ({"script_id": 7}, {"shared_app": False}, {"verify_apk": False},
                       {"assigned_apk": {"sha256": "b" * 64}}, {"assigned_apk_size": 100197721}):
            with self.subTest(change=change):
                with patch.dict(self.broker.config, change):
                    self.start()
                self.assert_fallback()
                self.start()
                with patch.dict(self.broker.config, change):
                    self.assert_fallback()

    def test_timer_and_host_vm_changes_require_live_status(self):
        self.start()
        self.assert_fallback(force=False)
        self.start()
        self.fixture.guard.return_value = {"ok": True, "changed": True}
        self.assert_fallback()

    def test_ambiguous_path_wrong_digest_or_incomplete_boot_uses_live_status(self):
        for key, response in ((PACKAGE, f"package:{BASE}\npackage:/data/app/fixture/split.apk"),
                              (DIGEST, "b" * 64 + "  " + BASE), (DIGEST, APK + "  /other.apk"),
                              (BOOT, "0"), (BOOT, "1" * 65)):
            with self.subTest(key=key, response=response):
                self.start()
                with patch.dict(self.fixture.responses, {key: response}):
                    self.assert_fallback(probes=True)
                self.assert_fallback()

    def test_read_errors_fall_back_without_masking_failed_live_status(self):
        def read(active, args, **kw):
            if tuple(args) == PACKAGE:
                raise RuntimeError("command failed")
            return self.fixture.read(active, args, **kw)

        self.broker.native_display_exec.side_effect = read
        self.start()
        self.assert_fallback(probes=True)
        self.start()
        self.manager.status.side_effect = lambda: {"ok": False}
        with self.assertRaisesRegex(ValueError, "official_resource_status_unproven"):
            self.apply()

    def test_stop_and_transport_exceptions_propagate_and_consume_snapshot(self):
        class TransportUnavailable(RuntimeError):
            pass

        for stopping, error in ((True, RuntimeError("stopping")), (False, TransportUnavailable("deadline"))):
            with self.subTest(error=error):
                self.start()
                with patch.object(self.broker.stopping, "is_set", return_value=stopping), \
                        patch.object(self.broker, "native_display_exec", side_effect=error):
                    with self.assertRaises(type(error)) as raised:
                        self.apply()
                self.assertIs(raised.exception, error)
                self.manager.status.assert_not_called()
                self.assert_fallback()
                self.manager.status.reset_mock()

    def test_snapshot_must_pass_full_resource_status_validation(self):
        for change in ({"migrationPending": True},
                       {"runtimeIdentity": {**self.fixture.status["runtimeIdentity"], "imageId": "other"}}):
            with self.subTest(change=change):
                with patch.dict(self.fixture.status, change):
                    self.start()
                with self.assertRaisesRegex(ValueError, "official_resource_status_unproven"):
                    self.apply()
                self.manager.status.assert_not_called()


if __name__ == "__main__":
    unittest.main()
