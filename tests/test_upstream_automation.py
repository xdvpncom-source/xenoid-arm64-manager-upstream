"""Exercise the same staged helper payload that the Fleet scheduler sends."""
from contextlib import nullcontext
import ast
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
with patch.dict(sys.modules, {"remote": SimpleNamespace(RemoteError=RuntimeError)}):
    panel = SimpleNamespace(**runpy.run_path(str(ROOT/"control/upstream_panel.py")))
profile = runpy.run_path(str(ROOT/"scripts/upstream-run.py"))["official_descriptor"]()


class TestAutomation(unittest.TestCase):
    def setUp(self):
        self.payload = {name:(ROOT/"qa"/name).read_text() for name in
                        ["script_host.py", "script_runtime.py", "qa_graphics.py", "identity_reservations.py",
                         "qa_ui_preferences.py"]}
        self.ssh = Mock()
        self.ssh.root.return_value = SimpleNamespace(stdout=json.dumps(profile).encode(), code=0)
        self.staged = panel.automation_files(self.ssh, self.payload)
        self.mod = mod = ModuleType("qa_graphics")
        mod.__file__ = "qa_graphics.py"
        patcher = patch.dict(sys.modules, {"qa_graphics": mod})
        patcher.start()
        self.addCleanup(patcher.stop)
        exec(compile(self.staged["qa_graphics.py"], "qa_graphics.py", "exec"), mod.__dict__)
        self.cid = "a"*64
        self.config = {"expected_container_id":self.cid}
        self.host = Mock()
        self.host.context = SimpleNamespace(instance_name="phone-1", instance_id="abc")
        self.host.instance_operation_lock.side_effect = lambda **kw: nullcontext()
        self.host._owned_container_record.return_value = ({"State":{"Running":True},"Id":self.cid},None)
        self.status = {"ok":True,"running":True,"recommendedAction":"no-op","containerContractMatches":True,
                       "runtimeIdentity":{"instanceId":"abc","containerId":self.cid}}
        mod.worker_owner = Mock()
        mod.pending = Mock(return_value=False)
        mod.reconcile_one = Mock(side_effect=AssertionError("legacy renderer invoked"))
        mod._official_status = Mock(return_value=self.status)

    def managed(self):
        helper = ModuleType("identity_reservations")
        helper.__file__ = "identity_reservations.py"
        patcher = patch.dict(sys.modules, {"identity_reservations": helper})
        patcher.start()
        self.addCleanup(patcher.stop)
        exec(compile(self.staged[helper.__file__], helper.__file__, "exec"), helper.__dict__)
        self.config.update(identity_reservations=True, instance_id="abc", run_id="a"*32,
                           resource_tag="test-tag")
        self.host.context.resource_tag = "test-tag"
        helper.run_folder = Mock(return_value=None)
        helper.process_binding = Mock(return_value={"pid": 42, "start_ticks": 8})
        return helper

    def test_managed_three_rounds_no_hardware_profile(self):
        helper = self.managed()
        helper.observe = Mock(side_effect=AssertionError("legacy readback invoked"))
        helper.replace_owned = Mock(side_effect=AssertionError("legacy observation written"))
        for _ in range(3):
            self.assertTrue(self.verify()["ok"])
            helper.publish_observation("/test/1", self.config, self.host)
            with self.assertRaisesRegex(ValueError, "proof_missing"):
                helper.publish_observation("/test/1", self.config, self.host)
        self.assertEqual(self.mod._official_status.call_count, 3)
        self.assertEqual(helper.process_binding.call_count, 9)

    def test_profile_and_recovery_unchanged(self):
        old = self.payload["identity_reservations.py"]
        new = self.staged["identity_reservations.py"]
        prefix = new[:new.index("def publish_observation(")]
        profile = new[new.index("def publish_profile_observation("):]
        self.assertIn("publish_profile_observation(self.folder, self.config, self.manager)", profile)
        self.assertEqual(old, prefix + profile.replace("publish_profile_observation(", "publish_observation("))
        helper = self.managed()
        self.assertIn("publish_profile_observation", helper.NativeGate.finalize.__code__.co_names)
        self.assertNotIn("publish_observation", helper.NativeGate.finalize.__code__.co_names)

    def test_reject_unknown_identity_helper(self):
        with self.assertRaisesRegex(RuntimeError, "identity helper"):
            panel.automation_files(self.ssh, {**self.payload,"identity_reservations.py":"different"})

    def test_preferences_adaptation_changes_only_known_native_notices(self):
        original = self.payload["qa_ui_preferences.py"]
        adapted = self.staged["qa_ui_preferences.py"]
        self.assertEqual(adapted.replace('    "kernel_telemetry", "telemetry",\n', '', 1), original)
        before, after = {}, {}
        exec(compile(original, "qa_ui_preferences.py", "exec"), before)
        exec(compile(adapted, "qa_ui_preferences.py", "exec"), after)
        self.assertEqual(after["_OVERLAY_NOTICES"] - before["_OVERLAY_NOTICES"],
                         {"kernel_telemetry", "telemetry"})
        self.assertFalse(before["_OVERLAY_NOTICES"] - after["_OVERLAY_NOTICES"])

    def test_preferences_accepts_complete_official_notice_prefix(self):
        preferences = {}
        exec(compile(self.staged["qa_ui_preferences.py"], "qa_ui_preferences.py", "exec"), preferences)
        notices = (
            "cpu_sysfs", "cpuinfo", "kernel_telemetry", "random_sysctls", "version", "cmdline",
            "kernel_proc_misc", "kernel_hardening_sysctls", "proc_identity_tables", "storage_proc",
            "block_sysfs", "kallsyms_tracing", "virtualization_texts", "kernel_device_tables", "devicetree",
            "dmi_hypervisor", "build_props", "extra_build_props", "telemetry", "framebuffer",
            "backlight_leds", "usb_identity", "input_devices", "network_identity")
        snapshot = {
            "schema": preferences["SNAPSHOT_SCHEMA"], "user_id": 0,
            "values": {"locales": ["en-US"], "timezone": "Asia/Singapore",
                       "font_scale": 1.0, "night_mode": 1},
            "settings": {"system": {"system_locales": "en-US", "font_scale": "1.0",
                                    "time_12_24": None, "date_format": None},
                         "global": {"auto_time_zone": "1", "xenoid_qa_ui_preferences_v1": None}},
            "properties": {"locale": "en-US", "timezone": "Asia/Singapore"}}
        answer = {"ok": True, "snapshot": snapshot}
        prefix = "".join(name + "=ok\n" for name in notices)
        parsed = preferences["_helper_reply"]((prefix + json.dumps(answer)).encode())
        self.assertEqual(parsed, answer)
        self.assertEqual(preferences["_snapshot"](parsed["snapshot"]), snapshot)
        invalid_prefixes = (
            prefix.replace("kernel_telemetry=ok\n", "kernel_telemetry=fail\n", 1),
            prefix.replace("\ntelemetry=ok\n", "\ntelemetry=fail\n", 1),
            prefix + "unknown_notice=ok\n", prefix + "telemetry=ok\n")
        for invalid in invalid_prefixes:
            with self.subTest(prefix=invalid):
                with self.assertRaisesRegex(preferences["PreferencesPending"],
                                            "ui_preferences_helper_response_invalid"):
                    preferences["_helper_reply"]((invalid + json.dumps(answer)).encode())

    def test_reject_unknown_preferences_helper(self):
        with self.assertRaisesRegex(RuntimeError, "preferences helper"):
            panel.automation_files(self.ssh, {**self.payload, "qa_ui_preferences.py": "different"})

    def test_process_change_between_status_and_launch(self):
        helper = self.managed()
        self.assertTrue(self.verify()["ok"])
        helper.process_binding.return_value = {"pid": 42, "start_ticks": 9}
        with self.assertRaisesRegex(ValueError, "binding_changed"):
            helper.publish_observation("/test/1", self.config, self.host)

    def test_never_accept_a_different_run_or_owner(self):
        helper = self.managed()
        for patch_key, value in (("run_id", "b"*32), ("instance_id", "other"),
                                 ("resource_tag", "other"), ("expected_container_id", "c"*64)):
            self.assertTrue(self.verify()["ok"])
            with self.assertRaisesRegex(ValueError, "binding_changed"):
                helper.publish_observation("/test/1", {**self.config, patch_key:value}, self.host)

    def test_managed_deferral_invalidates_prior_proof(self):
        helper = self.managed()
        self.assertTrue(self.verify()["ok"])
        self.mod.pending.return_value = True
        self.assertTrue(self.verify()["deferred"])
        with self.assertRaisesRegex(ValueError, "proof_missing"):
            helper.publish_observation("/test/1", self.config, self.host)

    def test_active_legacy_transaction_is_not_ignored(self):
        helper = self.managed()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            helper.run_folder.return_value = root
            for name in ("active.json", "observation.json"):
                (root/name).touch()
                self.assertTrue(self.verify()["ok"])
                with self.assertRaisesRegex(ValueError, "pending_legacy"):
                    helper.publish_observation("/test/1", self.config, self.host)
                (root/name).unlink()

    def verify(self):
        with tempfile.TemporaryFile() as lock:
            return self.mod.worker_boundary(1, self.config, self.host, lock.fileno())

    def test_payload_preserves_sdk_and_adapts_only_worker_entry(self):
        self.assertEqual(self.payload.keys(), self.staged.keys())
        self.assertEqual(self.payload["script_runtime.py"], self.staged["script_runtime.py"])
        self.assertNotEqual(self.payload["qa_graphics.py"], self.staged["qa_graphics.py"])
        before, after = self.payload["script_host.py"], self.staged["script_host.py"]
        marker, end = "    @staticmethod\n    def regeneration_cli():", "\n    def regeneration_binding("
        old_import = before[before.index(marker):before.index(end, before.index(marker))]
        new_import = after[after.index(marker):after.index(end, after.index(marker))]
        restored = after.replace(new_import, old_import).replace(
            "cli._write_up_progress = lambda _event, **_options: None",
            "cli._write_up_progress = lambda _event: None")
        marker, end = "    def managed_identity_gate(", "\n    def _regenerate("
        old_gate = before[before.index(marker):before.index(end, before.index(marker))]
        new_gate = restored[restored.index(marker):restored.index(end, restored.index(marker))]
        restored = restored.replace(new_gate, old_gate).replace(
            "            from qa_graphics import official_operation_id\n"
            "            operation_id = official_operation_id(self.config, operation_key, receipt, live_state)\n", "")
        restored = restored.replace("dry_run=False, json_output=True, _operation_lock_held=True, operation_id=operation_id)",
                                    "dry_run=False, _operation_lock_held=True)")
        restored = restored.replace(
            "            self.managed_identity_gate(manager, store, operation_key, receipt or {}, deadline)\n", "")
        self.assertEqual(restored, before)

    def test_worker_calls_private_loader_and_accepts_progress_keyword(self):
        tree = ast.parse(self.staged["script_host.py"])
        broker = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Broker")
        method = next(node for node in broker.body
                      if isinstance(node, ast.FunctionDef) and node.name == "regeneration_cli")
        method.decorator_list = []
        namespace = {"UPSTREAM": object()}
        exec(compile(ast.Module(body=[method], type_ignores=[]), "script_host.py", "exec"), namespace)
        self.mod.load_cli = Mock(return_value=object())
        self.assertIs(namespace["regeneration_cli"](), self.mod.load_cli.return_value)
        self.mod.load_cli.assert_called_once_with(namespace["UPSTREAM"])
        progress = next(node.value for node in ast.walk(broker)
                        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda)
                        and any(ast.unparse(target) == "cli._write_up_progress" for target in node.targets))
        callback = eval(compile(ast.Expression(progress), "script_host.py", "eval"))
        self.assertIsNone(callback({"phase": "check"}, human=True))

    def test_unknown_script_host_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "script host"):
            panel.automation_files(self.ssh, {**self.payload, "script_host.py": "different"})

    def test_unmarked_host_preserves_entire_payload(self):
        self.ssh.root.return_value = SimpleNamespace(stdout=b"legacy", code=0)
        self.assertIs(panel.automation_files(self.ssh, self.payload), self.payload)

    def test_unknown_controller_version_is_rejected(self):
        with self.assertRaises(RuntimeError):
            panel.automation_files(self.ssh, {**self.payload,"qa_graphics.py":"different"})

    def test_healthy_official_worker(self):
        self.assertEqual(self.verify(), {"ok":True, "deferred":False, "instance":"phone-1"})
        self.assertEqual(self.mod.worker_owner.call_count, 2)
        self.assertEqual(self.host._owned_container_record.call_count, 2)
        self.mod._official_status.assert_called_once_with("phone-1")
        self.mod.reconcile_one.assert_not_called()

    def test_changing_container(self):
        self.host._owned_container_record.side_effect = [
            self.host._owned_container_record.return_value, ({"State":{"Running":True},"Id":"b"*64},None)]
        self.assertFalse(self.verify()["ok"])

    def test_missing_ownership_is_rejected(self):
        self.mod.worker_owner.side_effect = ValueError()
        self.assertFalse(self.verify()["ok"])
        self.mod._official_status.assert_not_called()

    def test_wrong_device(self):
        self.host.context.instance_name = "phone-2"
        self.assertFalse(self.verify()["ok"])
        self.mod._official_status.assert_not_called()

    def test_pending_transaction_waits(self):
        self.mod.pending.return_value = True
        self.assertTrue(self.verify()["deferred"])
        self.mod._official_status.assert_not_called()

    def test_rejects_stale_runtime_proof(self):
        for value in ({"running":False}, {"recommendedAction":"up"}, {"containerContractMatches":False},
                      {"pendingJournalPhase":"prepare"}, {"driftReasons":["changed"]}, {"runtimeIdentity":{}}):
            self.mod._official_status.return_value = {**self.status, **value}
            self.assertFalse(self.verify()["ok"])
        self.mod.reconcile_one.assert_not_called()


if __name__ == "__main__":
    unittest.main()
