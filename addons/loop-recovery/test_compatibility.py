"""Compatibility admission keeps reviewed upgrades and changed assignments distinct."""
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

import controller as c
import compatibility as compat


class AssignmentCompatibility(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.execute("CREATE TABLE hosts(id,installed,devices,host_key_fingerprint)")
        self.device = dict(id=2, container_id="a" * 64, instance_id="instance", resource_tag="tag")
        self.db.execute("INSERT INTO hosts VALUES (1,1,?,?)", (json.dumps([self.device]), "pinned"))
        self.row = dict(host_id=1, device_id=2, version=51, script_id=8,
                        identity_container_id="a" * 64, instance_id="instance", resource_tag="tag")
        self.revision = dict(enabled=1, script_id=8, version=51, source=b"encrypted")
        self.panel = Mock()
        self.panel._shared.return_value = self.revision
        self.panel._eligible_runtime.return_value = True
        self.panel.storage.vault.decrypt.return_value = b"reviewed workflow fixture"

    def assignment(self, digest=compat.CURRENT_WORKFLOW):
        with patch.object(c.hashlib, "sha256") as hasher:
            hasher.return_value.hexdigest.return_value = digest
            result = c.assignment(self.db, self.panel, self.row)
            if self.revision["enabled"] and self.revision["version"] == self.row["version"]:
                hasher.assert_called_once_with(b"reviewed workflow fixture")
            return result

    def test_current_workflow_and_legacy_workflows_are_accepted(self):
        self.assertEqual(compat.CURRENT_WORKFLOW,
                         "fba683a41ba79ff42ddf7750ef2e120e91719ff97d12a4e1908e1561f0986e91")
        for digest in (compat.CURRENT_WORKFLOW, c.WORKFLOW, c.LEGACY_WORKFLOW):
            with self.subTest(digest=digest):
                self.assertEqual(self.assignment(digest), (self.revision, self.device))

    def test_adaptive_source_pin_admits_only_reviewed_bytes_and_matching_revision(self):
        self.assertEqual(compat.ADAPTIVE_WORKFLOW,
                         "b74af34aabae15ce56a9223788972b2db7258db28d0fbdae058a52e5de731c2a")
        source = (Path(__file__).resolve().parents[2] / "examples" / "adaptive-vpn-cycle.py").read_bytes()
        self.assertEqual(hashlib.sha256(source).hexdigest(), compat.ADAPTIVE_WORKFLOW)
        self.row["version"] = self.revision["version"] = 53
        self.panel.storage.vault.decrypt.return_value = source
        self.assertEqual(c.assignment(self.db, self.panel, self.row),
                         (self.revision, self.device))
        self.panel._eligible_runtime.reset_mock()
        self.row["version"] = 52
        self.assertIsNone(c.assignment(self.db, self.panel, self.row))
        self.panel._eligible_runtime.assert_not_called()
        self.row["version"] = 53
        self.panel.storage.vault.decrypt.return_value = source + b"\n"
        self.assertIsNone(c.assignment(self.db, self.panel, self.row))
        self.panel._eligible_runtime.assert_not_called()

    def test_preceding_adaptive_revision_stays_accepted_during_rollout(self):
        self.assertEqual(compat.PREVIOUS_ADAPTIVE_WORKFLOW,
                         "eec2926c9dfce102d16e82968e44b3247101fda6b1b1315ff0b4c4f7ddb20cb5")
        self.row["version"] = self.revision["version"] = 52
        self.assertEqual(self.assignment(compat.PREVIOUS_ADAPTIVE_WORKFLOW),
                         (self.revision, self.device))

    def test_permission_source_requires_matching_revision_and_exact_bytes(self):
        source = (Path(__file__).parent.parent / 'assigned-vpn' / 'assigned_vpn.py').read_bytes()
        self.assertEqual(hashlib.sha256(source).hexdigest(), compat.ASSIGNED_PERMISSION_WORKFLOW)
        self.row['version'] = self.revision['version'] = 111
        self.panel.storage.vault.decrypt.return_value = source
        self.assertEqual(c.assignment(self.db, self.panel, self.row), (self.revision, self.device))
        self.panel._eligible_runtime.reset_mock()
        self.row['version'] = 110
        self.assertIsNone(c.assignment(self.db, self.panel, self.row))
        self.panel._eligible_runtime.assert_not_called()
        self.row['version'] = 111
        self.panel.storage.vault.decrypt.return_value = source + b'\n'
        self.assertIsNone(c.assignment(self.db, self.panel, self.row))
        self.panel._eligible_runtime.assert_not_called()

    def test_preceding_assigned_source_remains_admitted_during_rollout(self):
        self.assertEqual(compat.ASSIGNED_WORKFLOW,
                         'fd45292b7012e15063593aaf59aa887ca9876c7f1311a5012b92a8ecd7158b02')
        self.row['version'] = self.revision['version'] = 110
        self.assertEqual(self.assignment(compat.ASSIGNED_WORKFLOW), (self.revision, self.device))

    def test_unknown_workflow_is_not_admitted(self):
        self.assertIsNone(self.assignment("0" * 64))
        self.panel._eligible_runtime.assert_not_called()

    def test_reviewed_workflow_does_not_override_disabled_or_changed_revision(self):
        for key, value in (("enabled", 0), ("version", 52), ("script_id", 9)):
            with self.subTest(key=key):
                previous = self.revision[key]
                self.revision[key] = value
                self.assertIsNone(c.assignment(self.db, self.panel, self.row))
                self.revision[key] = previous
        self.panel._eligible_runtime.assert_not_called()

    def test_reviewed_workflow_does_not_override_changed_device_or_missing_host_pin(self):
        for change in ({"container_id": "b" * 64}, {"instance_id": "replacement"},
                       {"resource_tag": "replacement"}):
            with self.subTest(change=change):
                self.db.execute("UPDATE hosts SET devices=?", (json.dumps([{**self.device, **change}]),))
                self.assertIsNone(self.assignment())
        self.db.execute("UPDATE hosts SET devices=?,host_key_fingerprint=NULL", (json.dumps([self.device]),))
        self.assertIsNone(self.assignment())

    def test_duplicate_device_or_unready_runtime_is_not_admitted(self):
        self.db.execute("UPDATE hosts SET devices=?", (json.dumps([self.device, self.device]),))
        self.assertIsNone(self.assignment())
        self.db.execute("UPDATE hosts SET devices=?", (json.dumps([self.device]),))
        self.panel._eligible_runtime.return_value = False
        self.assertIsNone(self.assignment())


class PanelCompatibility(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.panel = Path(temporary.name)
        self.owner = self.panel.stat().st_uid
        self.api = b"reviewed controller with dependency\n"
        self.reader = b"reviewed reader\n"
        self.helper = b"reviewed immutable helper\n"
        self.api_pin = hashlib.sha256(self.api).hexdigest()
        self.reader_pin = hashlib.sha256(self.reader).hexdigest()
        self.helper_pin = hashlib.sha256(self.helper).hexdigest()
        self.helper_name = "panel_start_readiness_" + self.helper_pin + ".py"
        for name, raw in (("device_scripts.py", self.api), ("qa_ui_reader.py", self.reader),
                          (self.helper_name, self.helper)):
            (self.panel / name).write_bytes(raw)
        self.original_api_variants = dict(compat.TRUSTED_PANEL_APIS)
        self.original_reader = compat.READER
        for key, value in (("TRUSTED_PANEL_APIS", {self.api_pin: {self.helper_name: self.helper_pin}}),
                           ("READER", self.reader_pin)):
            override = patch.object(compat, key, value)
            override.start()
            self.addCleanup(override.stop)

    def validate(self):
        return compat.validate_panel(self.panel, owner=self.owner)

    def test_existing_rendered_controller_requires_exact_reader_and_immutable_dependency(self):
        result = self.validate()
        self.assertEqual(result, dict(controller=self.api_pin,
                                     dependencies={"qa_ui_reader.py": self.reader_pin,
                                                   self.helper_name: self.helper_pin}))
        (self.panel / self.helper_name).write_bytes(self.helper + b"changed")
        with self.assertRaisesRegex(RuntimeError, "dependency_changed"):
            self.validate()

    def test_unknown_controller_and_changed_reader_are_rejected(self):
        (self.panel / "device_scripts.py").write_bytes(self.api + b"changed")
        with self.assertRaisesRegex(RuntimeError, "panel_changed"):
            self.validate()
        (self.panel / "device_scripts.py").write_bytes(self.api)
        (self.panel / "qa_ui_reader.py").write_bytes(self.reader + b"changed")
        with self.assertRaisesRegex(RuntimeError, "reader_changed"):
            self.validate()

    def test_missing_dependency_is_not_an_accepted_upgrade(self):
        (self.panel / self.helper_name).unlink()
        with self.assertRaises(FileNotFoundError):
            self.validate()

    def test_source_links_and_writable_source_are_rejected(self):
        reader = self.panel / "qa_ui_reader.py"
        reader.rename(self.panel / "other.py")
        reader.symlink_to("other.py")
        with self.assertRaises(OSError):
            self.validate()
        reader.unlink()
        reader.write_bytes(self.reader)
        reader.chmod(0o666)
        with self.assertRaisesRegex(RuntimeError, "untrusted_source"):
            self.validate()

    def test_writable_or_wrong_owner_panel_is_rejected(self):
        self.panel.chmod(0o777)
        with self.assertRaisesRegex(RuntimeError, "untrusted_panel"):
            self.validate()
        self.panel.chmod(0o700)
        with self.assertRaisesRegex(RuntimeError, "untrusted_panel"):
            compat.validate_panel(self.panel, owner=self.owner + 1)

    def test_reviewed_real_api_variants_have_exact_expected_dependencies(self):
        expected = {
            'fd2ef802733ce7fe3f6e88d10616228f653b3ec198d3b456c88f8e2281ce47c2': compat.WORKER_INPUT_BRIDGE_DEPENDENCIES,
            'ca6f81f2df10272d15795f28a92b5475b7d2912b93cb0a4f9b6b440be86300c1': compat.STALE_SYSTEM_CLOSE_BRIDGE_DEPENDENCIES,
            'dafe365e2c7392a92fc1949c2b61da1350a536b29a843de9904c776ce44a6696': compat.STALE_SYSTEM_CLOSE_COMPOSED_BRIDGE_DEPENDENCIES,
            '90d050b74c5e1403f2d7c98d407986b56a911a565ce2e9dc27036a698fe0565f': compat.ORPHAN_PERMISSION_BRIDGE_DEPENDENCIES,
            '4943e0f6840080f407ba88d23f1ae412cecde0e54aa2267092a9440860eeb4cb': {
                **compat.ORPHAN_PERMISSION_BRIDGE_DEPENDENCIES,
                'worker_distribution.py': 'a9224e67e88f364b825a1f0dc65fc94dc4b2c1e6399b1b3f18594dc9cbeefdef',
                'failed_round_system_anr_close.py': 'a93d9afd54fe357aa14eddb405e07d525f2e15f3a9c28b5f55b2ea56fe3f204d',
                'failed_round_worker_input.py': 'd77f2b61346cf09b68b6ad66337943fede955bedc1a8ea9e4b405fc47f637580'},
            '3e620b9d336b0aede492e00b2f3b3cc85c9039cc3a21027194bb24301d68a60c': compat.FAILED_ROUND_BRIDGE_DEPENDENCIES,
            compat.STOP_INTENT_API: compat.OFFICIAL_START_DEPENDENCIES,
            compat.OFFICIAL_START_API: compat.OFFICIAL_START_DEPENDENCIES,
            compat.BASE_API: {},
            compat.START_API: {
                "panel_start_readiness_" + compat.START_MODULE + ".py": compat.START_MODULE},
            compat.NATIVE_OWNER_API: {
                "panel_start_readiness_" + compat.START_MODULE + ".py": compat.START_MODULE},
        }
        self.assertEqual(self.original_api_variants, expected)
        self.assertEqual(compat.START_API,
                         "93546bba1c6eb513d543de0955f25640a27560df3937343b1417988990c9cac1")
        self.assertEqual(compat.NATIVE_OWNER_API,
                         "3ed606deb9ba95f01a1d3f470c21715fa5acafa2d61dbb322545bce010da111a")
        for api_pin, dependency in expected.items():
            with self.subTest(api=api_pin):
                pins = [api_pin, self.original_reader, *dependency.values()]
                hashes = []
                for pin in pins:
                    digest = Mock()
                    digest.hexdigest.return_value = pin
                    hashes.append(digest)
                with patch.object(compat, "_read", return_value=b"fixture") as read, \
                        patch.object(compat, "TRUSTED_PANEL_APIS", self.original_api_variants), \
                        patch.object(compat, "READER", self.original_reader), \
                        patch.object(compat.hashlib, "sha256", side_effect=hashes):
                    answer = self.validate()
                self.assertEqual(answer, {"controller": api_pin,
                                         "dependencies": {"qa_ui_reader.py": self.original_reader, **dependency}})
                self.assertEqual([entry.args[0].name for entry in read.call_args_list],
                                 ["device_scripts.py", "qa_ui_reader.py", *dependency])

    def assigned_bridge(self, changes=None, missing=None):
        pins = {'device_scripts.py': compat.STOP_INTENT_API, 'qa_ui_reader.py': self.original_reader,
                **compat.ASSIGNED_BRIDGE_DEPENDENCIES, **(changes or {})}
        def read(path, *, owner):
            if path.name == missing:
                raise FileNotFoundError(path)
            return path.name.encode()
        def digest(raw):
            return Mock(hexdigest=Mock(return_value=pins.get(raw.decode(), '0' * 64)))
        with patch.object(compat, 'TRUSTED_PANEL_APIS', self.original_api_variants), \
                patch.object(compat, 'READER', self.original_reader), \
                patch.object(compat, '_read', side_effect=read), \
                patch.object(compat.hashlib, 'sha256', side_effect=digest):
            return self.validate()

    def test_exact_assigned_bridge_dependency_bundle_is_admitted(self):
        self.assertEqual(self.assigned_bridge(), {
            'controller': compat.STOP_INTENT_API,
            'dependencies': {'qa_ui_reader.py': self.original_reader, **compat.ASSIGNED_BRIDGE_DEPENDENCIES}})

    def test_assigned_bridge_rejects_mixed_missing_and_unreviewed_dependencies(self):
        for changes, missing in (({'upstream_panel.py': compat.IN_PLACE_STOP_DEPENDENCIES['upstream_panel.py']}, None),
                                 ({'device_profile_transport.py': '0' * 64}, None),
                                 ({}, 'maintenance_tail.py')):
            with self.subTest(changes=changes, missing=missing), self.assertRaisesRegex(RuntimeError, 'dependency_changed'):
                self.assigned_bridge(changes, missing)

    def test_manual_start_must_match_one_complete_release(self):
        key = compat.OFFICIAL_START_API
        current = compat.OFFICIAL_START_DEPENDENCIES
        previous = compat.PREVIOUS_START_DEPENDENCIES
        second = compat.V102_START_DEPENDENCIES
        third = compat.V103_START_DEPENDENCIES
        prior = compat.PRIOR_START_DEPENDENCIES
        upgraded = compat.IN_PLACE_CAPACITY_DEPENDENCIES
        self.assertEqual({name for name in prior if prior[name] != third[name]},
                         {"official_start_readiness.py"})
        changed = {"official-host.tar.gz", "upstream_worker.py", "upstream_panel.py"}
        capacity = compat.CAPACITY_DEPENDENCIES
        repaired = compat.IN_PLACE_RECOVERY_DEPENDENCIES
        boot = compat.BOOT_RECOVERY_DEPENDENCIES
        boot_in_place = compat.IN_PLACE_BOOT_RECOVERY_DEPENDENCIES
        for new, old in ((current, boot), (repaired, boot_in_place),
                         (boot, capacity), (boot_in_place, upgraded)):
            self.assertEqual(set(new), set(old))
            self.assertEqual({name for name in new if new[name] != old[name]},
                             {"official_start_readiness.py"})
        for new, old in ((capacity, prior), (upgraded, compat.IN_PLACE_START_DEPENDENCIES)):
            self.assertEqual(set(new), set(old))
            self.assertEqual({name for name in new if new[name] != old[name]}, changed)
        self.assertEqual(set(current) - set(previous), {"upstream_input.py", "apk_uninstall.py"})
        self.assertEqual(set(previous), set(second))

        def run(pins):
            digests = [key, self.original_reader, *(pins[name] for name in current if name in pins)]
            mocks = [Mock(hexdigest=Mock(return_value=pin)) for pin in digests]
            with patch.object(compat, "_read", return_value=b"fixture"), \
                    patch.object(compat, "TRUSTED_PANEL_APIS", self.original_api_variants), \
                    patch.object(compat, "READER", self.original_reader), \
                    patch.object(compat.hashlib, "sha256", side_effect=mocks):
                return self.validate()

        in_place = compat.IN_PLACE_START_DEPENDENCIES
        self.assertEqual(in_place, {**previous, 'official_start_readiness.py':
                                   prior['official_start_readiness.py']})
        releases = (current, repaired, boot, boot_in_place, capacity, upgraded, prior, in_place,
                    compat.SHELL_RETRY_DEPENDENCIES,
                    compat.IN_PLACE_SHELL_RETRY_DEPENDENCIES, compat.DEPLOY_RETRY_DEPENDENCIES,
                    compat.IN_PLACE_DEPLOY_RETRY_DEPENDENCIES,
                    compat.FIRST_RECOVERY_DEPENDENCIES, third, second, previous)
        for pins in releases:
            self.assertEqual(run(pins)['dependencies'], {'qa_ui_reader.py': self.original_reader, **pins})
            for name in pins:
                with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, 'dependency_changed'):
                    run({**pins, name: "0" * 64})
        for new in (current, repaired, boot, boot_in_place, capacity, upgraded):
            for old in releases:
                for name in new.keys() & old.keys():
                    mixed = {**new, name: old[name]}
                    if mixed not in releases:
                        with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, 'dependency_changed'):
                            run(mixed)
        with self.assertRaisesRegex(RuntimeError, 'dependency_changed'):
            run({**previous, 'official-host.tar.gz': second['official-host.tar.gz']})

    def test_native_owner_api_does_not_admit_changed_start_module_or_nearby_api(self):
        for controller, helper, reason in ((compat.NATIVE_OWNER_API, "0" * 64, "dependency_changed"),
                                           ("0" * 64, compat.START_MODULE, "panel_changed")):
            values = [controller, self.original_reader, helper]
            hashes = [Mock(hexdigest=Mock(return_value=value)) for value in values]
            with self.subTest(controller=controller, helper=helper), \
                    patch.object(compat, "_read", return_value=b"fixture"), \
                    patch.object(compat, "TRUSTED_PANEL_APIS", self.original_api_variants), \
                    patch.object(compat, "READER", self.original_reader), \
                    patch.object(compat.hashlib, "sha256", side_effect=hashes), \
                    self.assertRaisesRegex(RuntimeError, reason):
                self.validate()


if __name__ == "__main__":
    unittest.main()
