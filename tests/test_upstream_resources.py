"""Official resources keep native limits and compositor under the worker lock."""
from contextlib import nullcontext
import copy
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
worker = SimpleNamespace(**runpy.run_path(str(ROOT / "control/upstream_worker.py")))
input_geometry = runpy.run_path(str(ROOT / "qa/qa_input_ready.py"))["validate_display_geometry"]


class TestOfficialResources(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cid = "a" * 64
        self.owned = {"Id": self.cid, "Image": "sha256:" + "b" * 64,
                      "State": {"Running": True, "Pid": 42, "StartedAt": "2026-12-20T00:00:00Z"},
                      "HostConfig": {"NanoCpus": 2_000_000_000, "Memory": 2048 * 1024 * 1024,
                                     "MemorySwap": 4096 * 1024 * 1024}}
        self.manager = Mock()
        self.manager.context = SimpleNamespace(instance_name="phone-1", instance_id="test-instance-id",
                                               resource_tag="test-resource-tag", state_root=Path(temporary.name))
        self.manager.cfg = SimpleNamespace(device_archetype="pixel-6-pro-a15", cpus=2, memory_mb=2048,
                                           gpu_mode="guest", display_refresh_hz=60)
        self.manager._owned_container_record.side_effect = lambda **_kw: (copy.deepcopy(self.owned), None)
        self.status = {"ok": True, "running": True, "containerContractMatches": True,
                       "recommendedAction": "no-op", "driftReasons": [], "pendingJournalPhase": None,
                       "runtimeIdentity": {"instanceId": "test-instance-id", "containerId": self.cid,
                                           "imageId": self.owned["Image"]}}
        self.manager.status.side_effect = lambda: copy.deepcopy(self.status)
        self.broker = Mock()
        self.broker.container_id = self.cid
        self.broker.config = {"command_timeout": 0}
        self.broker.owned_manager.side_effect = lambda **_kw: nullcontext(self.manager)
        self.broker.native_display_exec.side_effect = self.read
        self.profile = {"display": {"width": 1440, "height": 3120, "densityDpi": 560},
                        "input": {"x": {"minimum": 0, "maximum": 1439},
                                  "y": {"minimum": 0, "maximum": 3119}}}
        self.responses = {("wm", "size"): "Physical size: 1440x3120\n",
                          ("wm", "density"): "Physical density: 560\n",
                          ("dumpsys", "SurfaceFlinger", "--latency"): "16666666\n0 0 0\n"}
        self.guard = Mock(return_value={"ok": True, "changed": False})
        self.pending = Mock(return_value=False)
        self.broker_factory = Mock(return_value=self.broker)
        self.command_budget = Mock(side_effect=lambda *_args: nullcontext())
        modules = {"qa_host_memory": SimpleNamespace(ensure_guest_guard=self.guard),
                   "qa_resource_runtime": SimpleNamespace(pending_profile=self.pending),
                   "qa_input_ready": SimpleNamespace(validate_display_geometry=input_geometry),
                   "script_host": SimpleNamespace(Broker=self.broker_factory),
                   "xenoid.util": SimpleNamespace(command_timeout=self.command_budget)}
        self.patcher = patch.dict(sys.modules, modules)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.config = {"enabled": True, "fps": 60, "render_fps": 15, "scale": None,
                       "dpi": 420, "min_side": 1080, "memory_reserve_mib": 0, "timeout": 0}

    def read(self, active, args, **options):
        self.assertIs(active, self.manager)
        self.assertTrue(options["check"])
        if args == ["cat", "/data/local/tmp/xenoid-profile/effective.json"]:
            value = json.dumps(self.profile)
        else:
            # A write, low-level composer call or app command cannot be served.
            value = self.responses[tuple(args)]
        return SimpleNamespace(stdout=value.encode(), returncode=0)

    def apply(self, **kw):
        return worker.official_resources("phone-1", self.config, self.manager, **kw)

    def test_stale_bluejay_policy_reports_actual_native_resources(self):
        before = copy.deepcopy(self.config)
        result = self.apply(force=True, broker=self.broker)
        self.assertTrue(result["ok"])
        self.assertTrue(result["native_runtime"])
        self.assertFalse(result["legacy_policy_applied"])
        self.assertFalse(result["changed"])
        self.assertFalse(result["restarted"])
        self.assertEqual(result["unsupported_legacy_fields"],
                         {"render_fps": 15, "dpi": 420, "min_side": 1080})
        effective = result["effective"]
        self.assertEqual((effective["cpus"], effective["memory_mb"], effective["gpu_mode"]), (2, 2048, "guest"))
        self.assertEqual((effective["display_refresh_hz"], effective["render_fps"]), (60, None))
        self.assertEqual((effective["size"], effective["dpi"]), ([1440, 3120], 560))
        self.assertEqual(self.config, before)
        self.guard.assert_called_once_with(self.manager, self.cid)
        self.manager.status.assert_called_once_with()
        self.broker.set_frame_rate.assert_not_called()
        self.manager.soft_reboot.assert_not_called()
        self.manager.reconcile_bootstrap.assert_not_called()
        self.manager.reconcile_proxy_desired.assert_not_called()

    def test_timer_and_explicit_force_use_same_native_readback(self):
        for force in (False, True):
            with self.subTest(force=force):
                result = self.apply(force=force)
                self.assertTrue(result["ok"])
        self.assertEqual(self.broker_factory.call_count, 2)
        self.broker_factory.assert_called_with(self.manager, unittest.mock.ANY,
                                             config={"expected_container_id": self.cid, "command_timeout": 0})

    def test_profile_pending_defers_before_host_guard_or_display(self):
        self.pending.return_value = True
        result = self.apply(broker=self.broker)
        self.assertTrue(result["deferred"])
        self.guard.assert_not_called()
        self.manager.status.assert_not_called()
        self.broker.native_display_exec.assert_not_called()

    def test_native_transaction_defers_before_host_guard(self):
        for journal in ("device-regenerate-v3.json", "convergence-v1.json", "device-regenerate-v2.json",
                        "device-regenerate.json"):
            path = self.manager.context.state_root / journal
            path.touch()
            try:
                self.assertTrue(self.apply(broker=self.broker)["deferred"])
            finally:
                path.unlink()
        self.guard.assert_not_called()

    def test_guard_failure_cannot_be_hidden_by_native_status(self):
        self.guard.side_effect = RuntimeError("host_vm_unknown_producer")
        with self.assertRaisesRegex(RuntimeError, "host_vm_unknown_producer"):
            self.apply(broker=self.broker)
        self.manager.status.assert_not_called()
        self.broker.native_display_exec.assert_not_called()

    def test_unproven_guard_is_failure(self):
        self.guard.return_value = {"ok": False}
        with self.assertRaisesRegex(ValueError, "host_vm_unproven"):
            self.apply(broker=self.broker)

    def test_status_binding_or_runtime_drift_is_rejected(self):
        changes = ({"ok": False}, {"running": False}, {"containerContractMatches": False},
                   {"recommendedAction": "recreate"}, {"driftReasons": ["changed"]},
                   {"pendingJournalPhase": "prepared"}, {"migrationPending": True},
                   {"runtimeIdentity": {**self.status["runtimeIdentity"], "instanceId": "other"}},
                   {"runtimeIdentity": {**self.status["runtimeIdentity"], "containerId": "c" * 64}},
                   {"runtimeIdentity": {**self.status["runtimeIdentity"], "imageId": "other"}})
        original = copy.deepcopy(self.status)
        for change in changes:
            with self.subTest(change=change):
                self.status = {**original, **change}
                with self.assertRaisesRegex(ValueError, "status_unproven"):
                    self.apply(broker=self.broker)
        self.broker.native_display_exec.assert_not_called()

    def test_native_cfg_or_docker_caps_cannot_be_overridden_by_saved_panel_policy(self):
        for key, value in (("cpus", 1), ("memory_mb", 4096), ("gpu_mode", "auto"),
                           ("device_archetype", "pixel-6-pro"), ("display_refresh_hz", 120)):
            original = getattr(self.manager.cfg, key)
            setattr(self.manager.cfg, key, value)
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError, "configuration_changed"):
                    self.apply(broker=self.broker)
            setattr(self.manager.cfg, key, original)
        self.owned["HostConfig"]["NanoCpus"] = 1_000_000_000
        with self.assertRaisesRegex(ValueError, "runtime_changed"):
            self.apply(broker=self.broker)
        self.guard.assert_not_called()

    def test_changes_during_readback_are_rejected(self):
        original = self.broker.native_display_exec.side_effect
        def changed(active, args, **options):
            answer = original(active, args, **options)
            if args == ["dumpsys", "SurfaceFlinger", "--latency"]:
                self.owned["State"]["Pid"] += 1
            return answer
        self.broker.native_display_exec.side_effect = changed
        with self.assertRaisesRegex(ValueError, "binding_changed"):
            self.apply(broker=self.broker)

    def test_native_configuration_drift_during_status_is_rejected(self):
        def changed():
            self.manager.cfg.display_refresh_hz = 120
            return self.status
        self.manager.status.side_effect = changed
        with self.assertRaisesRegex(ValueError, "configuration_changed"):
            self.apply(broker=self.broker)
        self.broker.native_display_exec.assert_not_called()

    def test_any_docker_host_config_drift_during_status_is_rejected(self):
        def changed():
            self.owned["HostConfig"]["MemoryReservation"] = 1024 * 1024 * 1024
            return self.status
        self.manager.status.side_effect = changed
        with self.assertRaisesRegex(ValueError, "binding_changed"):
            self.apply(broker=self.broker)
        self.broker.native_display_exec.assert_not_called()

    def test_host_guard_change_is_reported_without_claiming_resource_tuning(self):
        self.guard.return_value = {"ok": True, "changed": True}
        result = self.apply(broker=self.broker)
        self.assertTrue(result["changed"])
        self.assertFalse(result["resource_policy_changed"])
        self.assertFalse(result["display"]["changed"])
        self.assertFalse(result["metrics"]["changed"])

    def test_broker_cannot_read_another_container(self):
        self.broker.container_id = "c" * 64
        with self.assertRaisesRegex(ValueError, "binding_changed"):
            self.apply(broker=self.broker)
        self.guard.assert_not_called()

    def test_invalid_display_or_refresh_is_failure(self):
        for key, text, error in ((('wm', 'size'), 'Physical size: 1080x2400', 'profile_mismatch'),
                                 (('wm', 'size'), 'Physical size: 1440x3120\nPhysical size: 1440x3120', 'ambiguous'),
                                 (('wm', 'density'), 'Physical density: 420', 'profile_mismatch'),
                                 (('dumpsys', 'SurfaceFlinger', '--latency'), '8333333', 'refresh_mismatch')):
            original = self.responses[key]
            self.responses[key] = text
            with self.subTest(key=key, text=text):
                with self.assertRaisesRegex(ValueError, error):
                    self.apply(broker=self.broker)
            self.responses[key] = original

    def test_explicit_timeout_is_forwarded_to_read_only_native_transport(self):
        self.config["timeout"] = 20
        self.assertTrue(self.apply(broker=self.broker)["ok"])
        self.command_budget.assert_called_once()
        self.assertGreater(self.command_budget.call_args.args[0], 0)
        self.assertLessEqual(self.command_budget.call_args.args[0], 20)
        for call in self.broker.native_display_exec.call_args_list:
            self.assertIsInstance(call.kwargs["deadline"], float)

    def test_frame_rate_preserves_none_native_and_already_selected_60(self):
        for fps in (None, 0, 60):
            with self.subTest(fps=fps):
                result = worker.official_frame_rate(self.broker, fps)
                self.assertEqual(result["fps"], 60)
                self.assertEqual(result["requested_fps"], fps)
                self.assertIsNone(result["render_fps"])
                self.assertFalse(result["changed"])
                self.assertFalse(result["restarted"])
        self.broker.set_frame_rate.assert_not_called()
        self.guard.assert_not_called()

    def test_frame_rate_rejects_unsupported_request_before_any_command(self):
        for fps in (15, 20, 90, 120, -1, True, 60.0):
            with self.subTest(fps=fps):
                with self.assertRaisesRegex(ValueError, "dynamic_frame_rate_unsupported"):
                    worker.official_frame_rate(self.broker, fps)
        self.guard.assert_not_called()
        self.broker.owned_manager.assert_not_called()

    def test_frame_rate_refuses_a_pending_native_transaction(self):
        for journal in ("device-regenerate-v3.json", "convergence-v1.json", "device-regenerate-v2.json",
                        "device-regenerate.json"):
            path = self.manager.context.state_root / journal
            path.touch()
            try:
                with self.subTest(journal=journal):
                    with self.assertRaisesRegex(ValueError, "native_runtime_pending"):
                        worker.official_frame_rate(self.broker, 60)
            finally:
                path.unlink()
        self.guard.assert_not_called()

    def test_completed_profile_can_assert_fps_before_its_controller_marker_is_removed(self):
        # qa_profile_runtime.complete removes this marker only after its FPS
        # assertion and final profile readback. Verification cannot wait on it.
        marker = self.manager.context.state_root / "test-instance-id.pending.json"
        marker.write_text(json.dumps({"container_id": self.cid}))
        self.pending.side_effect = lambda *_args: marker.exists()
        self.assertTrue(self.apply(broker=self.broker)["deferred"])
        self.pending.reset_mock()
        result = worker.official_frame_rate(self.broker, 60)
        self.assertEqual(result["fps"], 60)
        self.assertFalse(result["changed"])
        self.assertFalse(result["restarted"])
        self.assertTrue(marker.exists())
        self.guard.assert_not_called()
        self.pending.assert_not_called()
        self.manager.soft_reboot.assert_not_called()
        self.manager.reconcile_bootstrap.assert_not_called()
        self.manager.reconcile_proxy_desired.assert_not_called()
        self.broker.set_frame_rate.assert_not_called()

    def test_frame_rate_does_not_depend_on_or_mutate_host_vm_guard(self):
        self.guard.side_effect = AssertionError("frame verification called resource mutation")
        self.assertEqual(worker.official_frame_rate(self.broker, 60)["fps"], 60)
        self.guard.assert_not_called()

    def test_never_launches_the_lock_taking_status_cli(self):
        with patch.object(worker.official_resources.__globals__["subprocess"], "run",
                          side_effect=AssertionError("resource path invoked a subprocess")):
            self.assertTrue(self.apply(broker=self.broker)["ok"])


if __name__ == "__main__":
    unittest.main()
