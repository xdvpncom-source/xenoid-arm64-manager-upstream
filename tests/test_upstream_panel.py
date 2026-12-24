"""Offline panel dispatch, installer and binding contracts for official hosts."""
import io
import json
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
def module(name):
    return SimpleNamespace(**runpy.run_path(str(ROOT/name)))
bridge = module("control/install_upstream_panel.py")
profile = module("scripts/upstream-run.py").official_descriptor()
with patch.dict(sys.modules, {"remote": SimpleNamespace(RemoteError=RuntimeError)}):
    panel = module("control/upstream_panel.py")


def result(payload, code=0):
    return SimpleNamespace(stdout=payload if isinstance(payload, bytes) else json.dumps(payload).encode(),
                           code=code)


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.log, self.jobs, self.ssh = Mock(), Mock(), Mock()
        self.ssh.root.return_value = result(profile)
        self.jobs._inventory.return_value = []
        self.host = {"id": 5, "devices": []}
        self.row = dict(id=2, instance_id="abc", resource_tag="123", status="running", container_id="f"*64)
        self.receipt = dict(schema="dev.xenoid.research-app/v1", action="install",
                            ok=True, packageName="org.example.app", sha256="a"*64, sizeBytes=123, apkCount=1)
        self.expected = {"sha256": "a"*64, "size": 123}

    def dispatch(self, action, ids, **params):
        return panel.dispatch(self.jobs, self.host, self.ssh, action, ids, params, self.log)

    def test_safe_cold_retry_preserves_committed_device(self):
        calls = []
        def attempt(ssh, args, log, **kwargs):
            calls.append(args)
            if len(calls) == 1:
                stream = log.ring()
                stream(b"convergence_image_")
                stream(b"input_unavailable")
                raise RuntimeError("xenoid-fleet exited with status 1")

        self.jobs._fleet.side_effect = attempt
        self.jobs._inventory.side_effect = [[], [self.row], [self.row], [self.row]]
        with patch("time.sleep"):
            self.assertTrue(self.dispatch("create", [2]))
        self.assertEqual(calls, [["create", "2"], ["create", "2"]])

    def test_changed_device_or_non_image_error_is_not_retried(self):
        for changed in (False, True):
            def attempt(ssh, args, log, **kwargs):
                if changed:
                    log.ring()(b"convergence_image_input_unavailable")
                raise RuntimeError("xenoid-fleet exited with status 1")

            self.jobs._fleet.reset_mock()
            self.jobs._fleet.side_effect = attempt
            self.jobs._inventory.side_effect = [[], [self.row], [dict(self.row, instance_id="other")]]
            with patch("time.sleep"), self.assertRaises(RuntimeError):
                self.dispatch("create", [2])
            self.jobs._fleet.assert_called_once()

    def test_verified_partial_can_resume_install_without_reboot(self):
        self.ssh.root.side_effect = [result(b"", 2), result(b"resume"), result(b"resume"), result(profile)]
        self.jobs._present.return_value = False
        prepare = Mock(return_value=self.ssh)
        install = Mock()
        with patch.dict(sys.modules, {"first_boot": SimpleNamespace(prepare=prepare)}), \
                patch.dict(panel.dispatch.__globals__, install=install), \
                patch.object(Path, "read_bytes", return_value=b"fixture"):
            self.assertTrue(self.dispatch("install", [], count=0))
        self.assertFalse(prepare.call_args.kwargs["fresh"])
        install.assert_called_once()
        self.jobs._fleet.assert_not_called()

    def test_cold_committed_before_container_allocation(self):
        tag = "a" * 12
        device = dict(id=1, instance_id=None, resource_tag=tag, status="stopped",
                      container_id=None, detail="No owned runtime container is present.")
        registry = dict(instanceName="phone-1", instanceId="12345678", resourceTag=tag, state="committed")
        service = SimpleNamespace(native_registry=Mock(return_value=[registry]),
                                  owned_containers=Mock(return_value=[]))
        with patch.dict(sys.modules, {"jobs": service}):
            self.assertEqual(panel._cold_allocations(self.ssh, {1: device}, [1]),
                             {1: ("12345678", tag, None)})
            service.owned_containers.return_value = [[None] * 4 + ["phone-1", "", tag, ""]]
            with self.assertRaises(RuntimeError):
                panel._cold_allocations(self.ssh, {1: device}, [1])
            service.owned_containers.return_value = []
            registry["state"] = "pending"
            with self.assertRaises(RuntimeError):
                panel._cold_allocations(self.ssh, {1: device}, [1])

    def test_existing_or_unrecognized_host_never_uses_resume(self):
        self.ssh.root.side_effect = [result(b"", 2), result(b"unsafe", 2)]
        with self.assertRaises(RuntimeError):
            self.dispatch("install", [], count=1)
        self.jobs._fleet.assert_not_called()

    def test_exact_runtime(self):
        self.assertTrue(panel.official(self.ssh))
        for key in ("cpus", "memory_mb", "base_image", "source_commit", "source_repository", "archetype"):
            self.ssh.root.return_value = result({**profile, key: "unknown"})
            with self.assertRaises(RuntimeError):
                panel.official(self.ssh)

    def test_legacy_and_partial_install(self):
        self.ssh.root.return_value = result(b"legacy")
        self.assertFalse(self.dispatch("start", [5]))
        self.ssh.root.return_value = result(b"", 2)
        with self.assertRaises(RuntimeError):
            self.dispatch("start", [5])
        self.jobs._fleet.assert_not_called()

    def test_install_missing_only(self):
        self.jobs._inventory.return_value = [{"id": 2}]
        self.assertTrue(self.dispatch("install", [], count=3))
        self.assertEqual(self.jobs._fleet.call_args.args[1], ["create", "1,3"])
        self.jobs._install.assert_not_called()

    def proxy_proof(self):
        return result((panel.PROXY_BOOTSTRAP_SHA256 +
                       "  /opt/xenoid-fleet/upstream/src/xenoid/proxy_controller.py\n").encode())

    def test_create_stages_default_before_first_boot(self):
        self.ssh.root.side_effect = [result(profile), self.proxy_proof()]
        default = {"enabled": True, "udpAllowed": False}
        self.assertTrue(self.dispatch("create", [1], proxy_default=default))
        self.jobs._configure_proxy_default.assert_called_once_with(self.ssh, default, self.log)
        calls = [c[0] for c in self.jobs.method_calls]
        self.assertLess(calls.index("_configure_proxy_default"), calls.index("_fleet"))

    def test_global_set_stages_for_future_devices_only_when_requested(self):
        self.ssh.root.side_effect = [result(profile), result(profile), self.proxy_proof()]
        self.assertTrue(self.dispatch("proxy_set", [1]))
        self.jobs._configure_proxy_default.assert_not_called()
        self.assertTrue(self.dispatch("proxy_set", [1], global_default={"enabled": True}))
        self.jobs._configure_proxy_default.assert_called_once()

    def test_unsupported_host_or_failed_staging_blocks_managed_boot(self):
        self.ssh.root.side_effect = [result(profile), result(b"unknown"), result(profile), self.proxy_proof()]
        with self.assertRaises(RuntimeError):
            self.dispatch("create", [1], proxy_default={"enabled": True})
        self.jobs._configure_proxy_default.assert_not_called()
        self.jobs._configure_proxy_default.side_effect = RuntimeError("stage failed")
        with self.assertRaises(RuntimeError):
            self.dispatch("create", [1], proxy_default={"enabled": True})
        self.jobs._fleet.assert_not_called()

    def test_install_guard_existing_inventory(self):
        self.ssh.root.return_value = result(b"legacy")
        self.jobs._present.return_value = False
        self.host["devices"].append(self.row)
        with self.assertRaises(RuntimeError):
            self.dispatch("install", [], count=3)

    def test_start_and_delete(self):
        self.assertTrue(self.dispatch("start", [1, 2]))
        self.assertEqual(self.jobs._fleet.call_args.args[1], ["run", "1,2", "--", "up"])
        self.assertTrue(self.dispatch("delete", [2], dry_run=True))
        self.assertEqual(self.jobs._fleet.call_args.args[1], ["delete", "2", "--dry-run"])

    def test_apk_job_selects_official_installer(self):
        self.assertTrue(self.dispatch("apk_install", [2]))
        self.assertTrue(self.jobs._install_apk.call_args.kwargs["official_runtime"])

    def test_legacy_policy_on_official_host(self):
        with self.assertRaises(RuntimeError):
            self.dispatch("qa_graphics", [1])
        self.jobs._fleet.assert_not_called()

    def deploy(self, rows, sha="a"*64):
        self.ssh.root.side_effect = [result(self.receipt), result(b"package:/data/app/abc/base.apk\n"),
                                     result((sha+"  /data/app/abc/base.apk\n").encode())]
        return panel.install_apk(self.ssh, 2, self.row, "/tmp/test.apk", self.expected, Mock(side_effect=rows))

    def test_apk_real_readback(self):
        self.assertEqual(self.deploy([[self.row], [self.row]]), (self.receipt, True))
        self.assertEqual(self.ssh.root.call_count, 3)

    def test_apk_rejects_replaced_or_duplicate_runtime(self):
        for rows in ([[self.row], [dict(self.row, container_id="a"*64)]], [[self.row, self.row]], [[]]):
            with self.assertRaises(RuntimeError):
                self.deploy(rows)

    def test_apk_rejects_wrong_disk_bytes(self):
        with self.assertRaises(RuntimeError):
            self.deploy([[self.row]], "b"*64)

    def test_apk_rejects_wrong_receipt(self):
        self.receipt["sizeBytes"] += 1
        with self.assertRaises(RuntimeError):
            self.deploy([[self.row]])
        self.assertEqual(self.ssh.root.call_count, 1)


class Installer(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        jobs = ("class Jobs:\n" + bridge.OPERATE + "        pass\n" + bridge.APKMETHOD +
                '        self._transfer_apk(ssh, host["id"], {device_id: current[device_id] for device_id in eligible}, parameters, log)\n' +
                bridge.TRANSFER + "        if True:\n" + bridge.BINDING + bridge.OLD)
        (self.root/"jobs.py").write_text(jobs)
        (self.root/"qa_graphics.py").write_bytes((ROOT/"qa/qa_graphics.py").read_bytes())
        (self.root/"device_scripts.py").write_text("class Scripts:\n    def _prepare(self, ssh):\n"+bridge.PREPARE+"\n")
        (self.root/"preview_remote.py").write_text("def main():\n    " + bridge.BOUNDS + "\n        raise ValueError\n" + bridge.WORKERS + "\n        pass\n")
        (self.root/"preview_capture.py").write_text(bridge.EDGE + "\n    pass\n")

    def snapshot(self):
        return {p.name:p.read_bytes() for p in self.root.iterdir() if p.is_file()}

    def installed_state(self):
        return {str(p.relative_to(self.root)): (p.read_bytes(), p.stat().st_mode & 0o777)
                for p in self.root.rglob('*') if p.is_file()}

    def previous_bridge(self):
        bridge.apply(self.root)
        manifest_path = self.root/bridge.BACKUP/'manifest.json'
        manifest = json.loads(manifest_path.read_text())
        (self.root/'upstream_regeneration.py').unlink()
        del manifest['after']['upstream_regeneration.py']
        previous = b'# Previous verified controller adapter\n'
        (self.root/'upstream_panel.py').write_bytes(previous)
        (self.root/'upstream_panel.py').chmod(0o640)
        manifest['after']['upstream_panel.py'] = bridge.digests({'adapter': previous})['adapter']
        manifest_path.write_text(json.dumps(manifest))
        manifest_path.chmod(0o600)
        return manifest

    def test_dry_run_apply_and_rollback(self):
        old = self.snapshot()
        bridge.apply(self.root, check=True)
        self.assertEqual(old, self.snapshot())
        bridge.apply(self.root)
        after = self.snapshot()
        self.assertIn(b"official_runtime=official_runtime", after["jobs.py"])
        self.assertIn(b"upstream_panel.automation_files", after["device_scripts.py"])
        self.assertEqual(after["upstream_regeneration.py"],
                         (ROOT/"control/upstream_regeneration.py").read_bytes())
        self.assertEqual(old["qa_graphics.py"], after["qa_graphics.py"])
        self.assertIn(b"max_edge=640", after["preview_remote.py"])
        self.assertIn(b"width <= 640 and 1 <= height <= 640", after["preview_remote.py"])
        self.assertIn(b'if action == "apk_uninstall":', after["jobs.py"])
        self.assertEqual(after["upstream_input.py"], (ROOT/"control/upstream_input.py").read_bytes())
        bridge.apply(self.root)
        self.assertEqual(after, self.snapshot())
        bridge.apply(self.root, rollback=True)
        self.assertEqual(old, self.snapshot())

    def test_unknown_revision_and_drift_do_not_overwrite(self):
        (self.root/"jobs.py").write_text("pass\n")
        with self.assertRaises(ValueError):
            bridge.apply(self.root)
        self.assertFalse((self.root/bridge.BACKUP).exists())

    def test_upgrade_v102_preserves_preexisting_controller_helpers_through_rollback(self):
        helpers = {name: (ROOT/'control'/name).read_bytes() for name in bridge.CONTROLLER_HELPERS}
        before = self.snapshot()
        bridge.apply(self.root)
        manifest_path = self.root/bridge.BACKUP/'manifest.json'
        manifest = json.loads(manifest_path.read_text())
        manifest.pop("preserved")
        for name in helpers:
            del manifest["after"][name]
        manifest_path.write_text(json.dumps(manifest))
        existing = {name: (self.root/name).stat().st_ino for name in helpers}
        self.assertEqual(bridge.apply(self.root, check=True), 'Controller bridge upgrade validated')
        self.assertEqual(bridge.apply(self.root), 'Upgraded the controller bridge')
        self.assertEqual(bridge.apply(self.root), 'Verified existing bridge')
        self.assertEqual(json.loads(manifest_path.read_text())["preserved"], sorted(helpers))
        bridge.apply(self.root, rollback=True)
        self.assertEqual(self.snapshot(), {**before, **helpers})
        self.assertEqual(existing, {name: (self.root/name).stat().st_ino for name in helpers})

    def test_unrelated_or_linked_controller_helper_is_never_claimed(self):
        helper = self.root/'upstream_input.py'
        helper.write_text('# different controller helper\n')
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, 'Unrecognized existing'):
            bridge.apply(self.root)
        self.assertEqual(self.snapshot(), before)
        helper.unlink()
        helper.symlink_to(ROOT/'control/upstream_input.py')
        with self.assertRaisesRegex(ValueError, 'regular file'):
            bridge.apply(self.root, check=True)
        self.assertTrue(helper.is_symlink())

    def test_previous_bridge_upgrade_check_apply_and_rollback(self):
        original = self.snapshot()
        manifest = self.previous_bridge()
        old = self.installed_state()
        self.assertEqual(bridge.apply(self.root, check=True), 'Controller bridge upgrade validated')
        self.assertEqual(old, self.installed_state())
        self.assertEqual(bridge.apply(self.root), 'Upgraded the controller bridge')
        updated = self.installed_state()
        current = json.loads((self.root/bridge.BACKUP/'manifest.json').read_text())
        self.assertEqual(current['before'], manifest['before'])
        self.assertEqual(set(current['after']), set(bridge.ORIGINAL + bridge.ADDED))
        self.assertEqual((self.root/'upstream_regeneration.py').read_bytes(),
                         (ROOT/'control/upstream_regeneration.py').read_bytes())
        self.assertEqual((self.root/'upstream_panel.py').stat().st_mode & 0o777, 0o640)
        self.assertEqual(bridge.apply(self.root), 'Verified existing bridge')
        self.assertEqual(updated, self.installed_state())
        bridge.apply(self.root, rollback=True)
        self.assertEqual(original, self.snapshot())

    def test_previous_bridge_rolls_back_using_its_actual_managed_set(self):
        original = self.snapshot()
        self.previous_bridge()
        bridge.apply(self.root, rollback=True)
        self.assertEqual(original, self.snapshot())
        self.assertFalse((self.root/bridge.BACKUP).exists())

    def test_failed_upgrade_restores_installed_bytes_manifest_and_modes(self):
        self.previous_bridge()
        old = self.installed_state()
        original_replace = bridge.apply.__globals__['replace']
        replaced = []

        def fail_preview(path, data, reference):
            if path.parent.resolve() == self.root.resolve():
                replaced.append(path.name)
                if path.name == 'preview_remote.py':
                    raise OSError('simulated replacement failure')
            return original_replace(path, data, reference)

        with patch.dict(bridge.apply.__globals__, {'replace': fail_preview}):
            with self.assertRaisesRegex(OSError, 'simulated replacement failure'):
                bridge.apply(self.root)
        self.assertIn('upstream_regeneration.py', replaced)
        self.assertEqual(old, self.installed_state())
        self.assertFalse((self.root/'upstream_regeneration.py').exists())
        self.assertFalse(any(self.root.glob('.controller-upgrade-*')))
        self.assertEqual(bridge.apply(self.root), 'Upgraded the controller bridge')

    def test_current_managed_set_can_upgrade_content_with_original_provenance(self):
        bridge.apply(self.root)
        manifest_path = self.root/bridge.BACKUP/'manifest.json'
        manifest = json.loads(manifest_path.read_text())
        previous = b'# Prior loader\n'
        (self.root/'upstream_regeneration.py').write_bytes(previous)
        manifest['after']['upstream_regeneration.py'] = bridge.digests({'loader': previous})['loader']
        manifest_path.write_text(json.dumps(manifest))
        self.assertEqual(bridge.apply(self.root), 'Upgraded the controller bridge')
        current = json.loads(manifest_path.read_text())
        self.assertEqual(current['before'], manifest['before'])
        self.assertEqual((self.root/'upstream_regeneration.py').read_bytes(),
                         (ROOT/'control/upstream_regeneration.py').read_bytes())

    def test_upgrade_rejects_unknown_file_set_and_new_helper_collision(self):
        manifest = self.previous_bridge()
        manifest_path = self.root/bridge.BACKUP/'manifest.json'
        manifest['after']['unexpected.py'] = 'f' * 64
        manifest_path.write_text(json.dumps(manifest))
        old = self.installed_state()
        with self.assertRaisesRegex(ValueError, 'Invalid backup manifest'):
            bridge.apply(self.root)
        self.assertEqual(old, self.installed_state())
        del manifest['after']['unexpected.py']
        manifest_path.write_text(json.dumps(manifest))
        (self.root/'upstream_regeneration.py').write_text('# Independently managed helper\n')
        old = self.installed_state()
        with self.assertRaisesRegex(ValueError, 'unmanaged file'):
            bridge.apply(self.root, check=True)
        with self.assertRaisesRegex(ValueError, 'unmanaged file'):
            bridge.apply(self.root)
        self.assertEqual(old, self.installed_state())

    def test_rollback_protects_later_edits(self):
        bridge.apply(self.root)
        (self.root/"jobs.py").write_text("# later update\n")
        with self.assertRaises(ValueError):
            bridge.apply(self.root, rollback=True)
        self.assertEqual((self.root/"jobs.py").read_text(), "# later update\n")

    def test_controller_archive_contains_its_upload_ui_dependencies(self):
        names = {"control/apk_upload_progress.py", "control/apk_progress/upload.js",
                 "control/apk_progress/upload.css"}
        self.assertTrue(names.isdisjoint(bridge.HOST))
        with tarfile.open(fileobj=io.BytesIO(bridge.archive(bridge.RELEASE)), mode="r:gz") as archive:
            for name in names:
                self.assertEqual(archive.extractfile(name).read(), (ROOT/name).read_bytes())

    def test_clean_host_package(self):
        self.assertIn("control/upstream_regeneration.py", bridge.RELEASE)
        self.assertIn("control/android_tun.py", bridge.HOST)
        self.assertIn("control/android_webview.py", bridge.HOST)
        data = bridge.archive()
        self.assertEqual(data, bridge.archive())
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            self.assertEqual(archive.getnames(), list(bridge.HOST))
            self.assertIn("control/android_webview.py", archive.getnames())
            self.assertTrue(all(x.isfile() and x.uid == 0 for x in archive))
            self.assertLess(len(data), 16*1024*1024)


if __name__ == "__main__":
    unittest.main()
