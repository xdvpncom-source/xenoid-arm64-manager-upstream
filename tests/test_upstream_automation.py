"""Exercise the same staged helper payload that the Fleet scheduler sends."""
from contextlib import nullcontext
import ast
import base64
import copy
import hashlib
import json
import os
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
                         "qa_ui_preferences.py", "qa_host_memory.py", "qa_resource_runtime.py",
                         "qa_profile_runtime.py", "qa_ui_reader.py", "qa_input_ready.py"]}
        self.ssh = Mock()
        self.ssh.root.return_value = SimpleNamespace(stdout=json.dumps(profile).encode(), code=0)
        module = SimpleNamespace(**runpy.run_path(str(ROOT / "control/upstream_input.py")))
        imports = patch.dict(sys.modules, {"upstream_input": module})
        imports.start()
        self.addCleanup(imports.stop)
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

    def test_worker_limit_pinned_to_reviewed_host_descriptor(self):
        self.assertEqual(self.mod._OFFICIAL_MEMORY_MB, 2048)
        for invalid in (4096.0, 3072, '4096', None):
            self.ssh.root.return_value.stdout = json.dumps({**profile, 'memory_mb': invalid}).encode()
            with self.assertRaisesRegex(RuntimeError, 'runtime differs'):
                panel.automation_files(self.ssh, self.payload)
        self.ssh.root.return_value.stdout = json.dumps({**profile, 'memory_mb': 4096}).encode()
        code = panel.automation_files(self.ssh, self.payload)['qa_graphics.py']
        mod = ModuleType("qa_graphics")
        mod.__file__ = "qa_graphics.py"
        exec(compile(code, mod.__file__, 'exec'), mod.__dict__)
        self.assertEqual(mod._OFFICIAL_MEMORY_MB, 4096)
        context = SimpleNamespace(instance_id='abc', resource_tag='phone', instance_name='phone-1',
                                  state_root=Path('/example'))
        cfg = SimpleNamespace(device_archetype='pixel-6-pro-a15', memory_mb=4096, cpus=2,
                              gpu_mode='guest', display_refresh_hz=60)
        manager = SimpleNamespace(cfg=cfg, context=context)
        owned = {'Id': self.cid, 'Image': 'test', 'State': {'Running': True, 'Pid': 12, 'StartedAt': 'test'},
                 'HostConfig': {'NanoCpus': 2_000_000_000, 'Memory': 4*1024**3}}
        self.assertEqual(mod._official_resource_binding(manager, owned)['configuration']['memory_mb'], 4096)
        owned['HostConfig']['Memory'] = 2*1024**3
        with self.assertRaisesRegex(ValueError, 'runtime_changed'):
            mod._official_resource_binding(manager, owned)
        cfg.memory_mb = 2048
        with self.assertRaisesRegex(ValueError, 'configuration_changed'):
            mod._official_resource_binding(manager, owned)
        self.assertEqual(self.mod._official_resource_binding(manager, owned)['configuration']['memory_mb'], 2048)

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

    def test_official_ui_reader_preserves_host_owner_and_embeds_matching_guest(self):
        original = self.payload["qa_ui_reader.py"]
        adapted = self.staged["qa_ui_reader.py"]
        names = ("JAR_SHA256 = ", "JAR_GZIP_BASE64 = ")
        self.assertEqual([line for line in original.splitlines() if not line.startswith(names)],
                         [line for line in adapted.splitlines() if not line.startswith(names)])
        namespace = {"__name__": "official_ui_reader_test"}
        exec(compile(adapted, "qa_ui_reader.py", "exec"), namespace)
        artifact = namespace["jar_bytes"]()
        self.assertTrue(artifact.startswith(b"PK\x03\x04"))
        self.assertEqual(hashlib.sha256(artifact).hexdigest(), panel.UI_JAR_SHA256)
        self.assertEqual(hashlib.sha256((ROOT/"native/xenoid-ui-reader/StockUiServer.java").read_bytes()).hexdigest(),
                         panel.UI_SOURCE_SHA256)
        self.assertNotEqual(namespace["JAR_SHA256"], "a16ec9acfc003aad1f5fa4d5103dc7932aec5cc48ef3231c5337444328bac2ca")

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

    def test_scoped_host_vm_accepts_only_the_verified_android15_original(self):
        original, adapted = self.payload["qa_host_memory.py"], self.staged["qa_host_memory.py"]
        old = "34f2a6bfe655d913d81434da1aa7bab9ff56ed5685eed791f5f033f6879f28f9"
        new = "333225bca070b6a86f0f9ca936466e447537a18409a6ed54f6f6850f70200c3a"
        self.assertEqual(adapted.replace(new, old).replace("Exact stock Android 15", "Exact stock Android 13"), original)
        source = (ROOT / "tests/fixtures/extra_free_kbytes_android15.sh").read_bytes()
        self.assertEqual(len(source), 5231)
        self.assertEqual(hashlib.sha256(source).hexdigest(), new)
        helper = self.host_vm_helper()
        self.assertEqual(helper.STOCK_SHA256, new)
        with tempfile.TemporaryDirectory() as folder, patch.object(helper.os, "listxattr", return_value=[], create=True):
            root = Path(folder)
            (root / "system/bin").mkdir(parents=True)
            target, backup = root / helper.SCRIPT, root / "original.json"
            target.write_bytes(source)
            target.chmod(0o755)
            before = target.stat()
            result = helper.patch_producer(root, backup, required_owner=os.getuid())
            self.assertEqual(result["original_sha256"], new)
            self.assertEqual(target.read_bytes(), helper.GUARD)
            saved = json.loads(backup.read_text())
            self.assertEqual(saved["sha256"], new)
            self.assertEqual(base64.b64decode(saved["body_base64"]), source)
            self.assertEqual((saved["mode"], saved["uid"], saved["gid"]),
                             (0o755, before.st_uid, before.st_gid))
            saved_bytes = backup.read_bytes()
            self.assertFalse(helper.patch_producer(root, backup, required_owner=os.getuid())["changed"])
            self.assertEqual(backup.read_bytes(), saved_bytes)
            restored = helper.restore_producer(root, backup, required_owner=os.getuid())
            self.assertEqual(restored["restored_sha256"], new)
            self.assertEqual(target.read_bytes(), source)
            self.assertEqual((target.stat().st_mode & 0o777, target.stat().st_uid, target.stat().st_gid),
                             (0o755, before.st_uid, before.st_gid))
            self.assertFalse(helper.restore_producer(root, backup, required_owner=os.getuid())["changed"])

    def host_vm_helper(self):
        helper = ModuleType("official_test_host_vm")
        helper.__file__ = "qa_host_memory.py"
        exec(compile(self.staged["qa_host_memory.py"], helper.__file__, "exec"), helper.__dict__)
        return helper

    def test_android15_guard_rejects_unknown_source_and_corrupt_restore_backup(self):
        helper = self.host_vm_helper()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "system/bin").mkdir(parents=True)
            target, backup = root / helper.SCRIPT, root / "original.json"
            target.write_bytes(b"unknown producer")
            target.chmod(0o755)
            with self.assertRaisesRegex(RuntimeError, "host_vm_unknown_producer"):
                helper.patch_producer(root, backup, required_owner=os.getuid())
            self.assertEqual(target.read_bytes(), b"unknown producer")
            self.assertFalse(backup.exists())
            target.write_bytes(helper.GUARD)
            backup.write_text(json.dumps({"sha256": helper.STOCK_SHA256,
                "body_base64": base64.b64encode(b"tampered original").decode(), "uid": os.getuid()}))
            with self.assertRaisesRegex(RuntimeError, "host_vm_restore_backup_invalid"):
                helper.restore_producer(root, backup, required_owner=os.getuid())
            self.assertEqual(target.read_bytes(), helper.GUARD)

    def test_android15_existing_live_guard_validates_its_original_backup(self):
        helper = self.host_vm_helper()
        source = (ROOT / "tests/fixtures/extra_free_kbytes_android15.sh").read_bytes()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "proc/42/root" / helper.SCRIPT
            target.parent.mkdir(parents=True)
            target.write_bytes(helper.GUARD)
            backup = root / "state/originals/abc.json"
            backup.parent.mkdir(parents=True)
            saved = {"sha256": helper.STOCK_SHA256, "body_base64": base64.b64encode(source).decode(),
                     "uid": 0, "gid": target.stat().st_gid}
            backup.write_text(json.dumps(saved))
            owned = {"Id": self.cid, "Image": "image", "State": {"Running": True, "Pid": 42}}
            manager = SimpleNamespace(context=SimpleNamespace(instance_id="abc"),
                                      _owned_container_record=lambda **_: (owned, None))
            real_lstat = Path.lstat
            def metadata(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_gid=info.st_gid, st_nlink=1)
            with patch.object(helper, "STATE", root / "state"), \
                 patch.object(helper, "Path", side_effect=lambda value: root / "proc" if value == "/proc" else Path(value)), \
                 patch.object(helper, "process_start", return_value=8), \
                 patch.object(Path, "lstat", metadata):
                self.assertFalse(helper.guard_running(manager, owned)["changed"])
                backup.write_text(json.dumps({**saved, "body_base64": base64.b64encode(b"wrong").decode()}))
                with self.assertRaisesRegex(RuntimeError, "host_vm_original_backup_conflict"):
                    helper.guard_running(manager, owned)

    def test_resources_delegate_to_official_owner_and_keep_other_helper_code(self):
        original, adapted = self.payload["qa_resource_runtime.py"], self.staged["qa_resource_runtime.py"]
        start, end = original.index("def reconcile_owned("), original.index("def apply_for_broker(")
        after_start, after_end = adapted.index("def reconcile_owned("), adapted.index("def apply_for_broker(")
        old_log = '        selected = "generated profile" if "profile_sha256" in result.get("key", {}) else "panel defaults"'
        new_log = ('        selected = ("native Android 15 runtime" if result.get("native_runtime") is True else\n'
                   '                    "generated profile" if "profile_sha256" in result.get("key", {}) else "panel defaults")')
        self.assertEqual((adapted[:after_start] + original[start:end] + adapted[after_end:]).replace(new_log, old_log), original)
        namespace = {}
        exec(adapted[after_start:after_end], namespace)
        self.mod.official_resources = Mock(return_value={"ok": True, "native_runtime": True})
        result = namespace["reconcile_owned"]("phone-1", self.config, self.host, force=True, broker="broker")
        self.assertIs(result, self.mod.official_resources.return_value)
        self.mod.official_resources.assert_called_once_with("phone-1", self.config, self.host, force=True, broker="broker")

    def test_profile_capture_filters_only_missing_empty_legacy_fields(self):
        original, adapted = self.payload["qa_profile_runtime.py"], self.staged["qa_profile_runtime.py"]
        inserted = '    resource = {**resource, "render_fps": None}\n'
        validate = '    policy = validate_policy(raw, [actual])\n'
        start = adapted.index('    optional_fields = {')
        end = adapted.index('    if not policy["enabled"]:', start)
        restored = adapted[:start] + validate + adapted[end:]
        self.assertEqual(restored.replace(inserted, "", 1), original)
        method = next(node for node in ast.parse(adapted).body if isinstance(node, ast.FunctionDef) and node.name == "capture_plan")
        with tempfile.TemporaryDirectory() as folder:
            policy_path, resource_path = Path(folder) / "policy", Path(folder) / "resource"
            policy_path.touch(); resource_path.touch()
            resource = {"render_fps": 15, "fps": 60, "timeout": 120, "dpi": 560}
            profile = {"display": {"peakRefreshRateHz": 60}, "input": {"x": {}, "y": {}}}
            namespace = {"Path": Path, "copy": copy, "CONFIG": policy_path, "RESOURCE_CONFIG": resource_path,
                         "PLAN_SCHEMA": "plan", "ProfilePending": RuntimeError, "_now": lambda: "now",
                         "_read_json": lambda path: resource if path == resource_path else {"enabled": True},
                         "_effective": Mock(return_value=profile), "_execute": Mock(return_value=""),
                         "_properties": Mock(return_value={}), "validate_policy": Mock(return_value={"enabled": True}),
                         "_display": Mock(return_value={"physical_size": [1440, 3120], "physical_density": 560,
                                                       "size": [1440, 3120], "density": 560}),
                         "_display_period": Mock(return_value=16666666), "validate_profile": Mock(),
                         "_fresh_contract": Mock(), "_property_capacities": Mock(return_value={}),
                         "_preflight_profile": Mock(return_value={}), "profile_sha256": Mock(return_value="digest")}
            exec(compile(ast.Module(body=[method], type_ignores=[]), "qa_profile_runtime.py", "exec"), namespace)
            plan = namespace["capture_plan"]("broker", "manager", {"container": "same"}, None)
            self.assertEqual(plan["resource_config"], {**resource, "render_fps": None,
                             "physical_size": [1440, 3120], "physical_density": 560})
            self.assertEqual(resource["render_fps"], 15)
            self.assertIsNone(namespace["_fresh_contract"].call_args.args[0]["render_fps"])
            fields = {
                "build.baseband": {"enabled": False, "values": []},
                "build.date_utc": {"enabled": True, "values": []},
                "build.user": {"enabled": True, "values": ["test"]},
                "build.host": {"enabled": False, "values": [], "other": 1},
                "provenance.sensorRegistry": {"enabled": 1, "values": []},
                "other": {"enabled": True, "values": []},
            }
            raw = {"enabled": True, "fields": fields}
            previous = copy.deepcopy(raw)
            namespace["field_catalog"] = lambda current: [{"path": "build.date_utc"}]
            namespace["_read_json"] = lambda path: resource if path == resource_path else raw
            validate = namespace["validate_policy"]
            validate.return_value = {"enabled": False}
            self.assertIsNone(namespace["capture_plan"]("broker", "manager", {}, None))
            seen = validate.call_args.args[0]
            self.assertEqual(seen["fields"], {k: v for k, v in fields.items() if k != "build.baseband"})
            self.assertEqual(raw, previous)
            validate.side_effect = ValueError("unrecognized field")
            with self.assertRaisesRegex(RuntimeError, "profile_policy_incompatible"):
                namespace["capture_plan"]("broker", "manager", {}, None)

    def test_new_scoped_helper_source_pins_reject_unknown_versions(self):
        for name, message in (("qa_host_memory.py", "host VM helper"),
                              ("qa_resource_runtime.py", "resource helper"),
                              ("qa_profile_runtime.py", "profile helper"),
                              ("qa_ui_reader.py", "UI reader")):
            with self.subTest(helper=name), self.assertRaisesRegex(RuntimeError, message):
                panel.automation_files(self.ssh, {**self.payload, name: "different"})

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

    def test_payload_preserves_sdk_and_limits_changes_to_worker_and_touch_adapters(self):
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
        for config in ("self.config", "config"):
            guard = ("        from qa_graphics import require_regeneration_allowed\n"
                     f"        require_regeneration_allowed({config})\n")
            self.assertEqual(restored.count(guard), 1)
            restored = restored.replace(guard, "")
        marker, end = "    def set_frame_rate(self, fps, timeout=None):", "\n    def adb("
        old_rate = before[before.index(marker):before.index(end, before.index(marker))]
        new_rate = restored[restored.index(marker):restored.index(end, restored.index(marker))]
        restored = restored.replace(new_rate, old_rate)
        baseline, helper = sys.modules['upstream_input'].adapt_native_input(
            before, self.payload['qa_input_ready.py'])
        self.assertEqual(restored, baseline)
        self.assertEqual(self.staged['qa_input_ready.py'], helper)

    def test_optional_maintenance_migration_is_explicit_and_idempotent(self):
        change = self.mod.preserve_optional_maintenance
        source = ("PRESERVE_DEVICE_DATA = True\nGOOGLE_DATA_RESET_ENABLED = False\n"
                  "REGENERATE_ENABLED = True\nraise AssertionError()\n")
        protected = change(source)
        self.assertEqual(protected, source.replace("REGENERATE_ENABLED = True", "REGENERATE_ENABLED = False"))
        self.assertEqual(change(protected), protected)
        for unsafe in (source.replace("DATA = True", "DATA = False"),
                       source.replace("False", "True"), source + "REGENERATE_ENABLED = True\n",
                       source.replace("= True", "= read_config()"), ""):
            with self.subTest(unsafe=unsafe), self.assertRaises(ValueError):
                change(unsafe)

    def test_preservation_directive_is_read_without_executing_script(self):
        check = self.mod.require_regeneration_allowed
        for source in ("raise AssertionError()", "# PRESERVE_DEVICE_DATA = True",
                       "message = 'PRESERVE_DEVICE_DATA = True'", "PRESERVE_DEVICE_DATA=False"):
            with self.subTest(source=source):
                self.assertIsNone(check({"source": source}))
        for source in ("PRESERVE_DEVICE_DATA=True  # keep data", "PRESERVE_DEVICE_DATA: bool = True"):
            with self.subTest(source=source), self.assertRaisesRegex(RuntimeError, "regeneration_blocked_data_loss"):
                check({"source": source})

    def test_preservation_blocks_direct_regeneration_and_prior_run_replay(self):
        tree = ast.parse(self.staged["script_host.py"])
        broker = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Broker")
        direct = next(n for n in broker.body if isinstance(n, ast.FunctionDef) and n.name == "regenerate")
        resume = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "resume_regeneration_receipts")
        config = {"run_id": "current", "source": "PRESERVE_DEVICE_DATA = True"}
        self.host.context.resource_tag = "tag"
        receipt = {"binding": {"instance_id": "abc", "resource_tag": "tag"},
                   "status": "pending", "post_google": {"clear_packages": ["com.example"]}}
        original = copy.deepcopy(receipt)
        store = Mock()
        store.pending.return_value = [("old", 1, "key", receipt)]
        ns = {"RegenerationReceipts": Mock(return_value=store), "recovery_current": Mock(),
              "trusted_device": Mock(return_value=self.host), "regeneration_replay_config": Mock()}
        exec(compile(ast.Module(body=[direct, resume], type_ignores=[]), "script_host.py", "exec"), ns)
        device = Mock(config=config)
        with self.assertRaisesRegex(RuntimeError, "regeneration_blocked_data_loss"):
            ns["regenerate"](device, operation_key="key")
        device._regenerate.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "regeneration_blocked_data_loss"):
            ns["resume_regeneration_receipts"]("/test", 1, config, 0, {})
        ns["regeneration_replay_config"].assert_not_called()
        store.save.assert_not_called()
        self.assertEqual(receipt, original)

    def test_frame_rate_sdk_delegates_to_official_native_owner(self):
        tree = ast.parse(self.staged["script_host.py"])
        broker = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Broker")
        method = next(node for node in broker.body if isinstance(node, ast.FunctionDef) and node.name == "set_frame_rate")
        namespace = {}
        exec(compile(ast.Module(body=[method], type_ignores=[]), "script_host.py", "exec"), namespace)
        self.mod.official_frame_rate = Mock(return_value={"native_runtime": True})
        self.assertIs(namespace["set_frame_rate"]("broker", 60, timeout=7), self.mod.official_frame_rate.return_value)
        self.mod.official_frame_rate.assert_called_once_with("broker", 60, timeout=7)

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
