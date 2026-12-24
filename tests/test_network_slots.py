"""Network enrollment follows exact approved bindings in refreshed panel inventory."""
import hashlib
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch


MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "control/network_slots.py"))
approved_slots = MODULE["approved_slots"]
slots_from_hosts = MODULE["slots_from_hosts"]
BUILDS = {"a" * 64: 32, "b" * 64: 45, "c" * 64: "debug45"}


def device(did, digest="b" * 64, **changes):
    row = dict(id=did, instance_id="00000000-0000-0000-0000-000000000001",
               resource_tag="d" * 12, assigned_apk={"sha256": digest})
    row.update(changes)
    return row


def host(hid, *devices, **changes):
    row = dict(id=hid, devices=list(devices), host_key_fingerprint="pinned")
    row.update(changes)
    return row


class NetworkSlots(unittest.TestCase):
    def test_existing_devices_and_new_sparse_hosts(self):
        hosts = [host(i, *(device(j) for j in range(1, count + 1)))
                 for i, count in enumerate([3] * 24, 1)]
        hosts.extend([host(25, device(7), device(2)), host(119, device(99))])
        slots = slots_from_hosts(reversed(hosts), BUILDS)
        self.assertEqual(list(slots), list(range(1, 26)) + [119])
        self.assertEqual(slots[25], (2, 7))
        self.assertEqual(slots[119], (99,))
        self.assertEqual(sum(map(len, slots.values())), 75)

    def test_only_known_builds_and_current_assignments(self):
        items = [device(i, digest) for i, digest in enumerate(BUILDS, 1)]
        items += [device(4, "e"*64), device(5, assigned_apk=None),
                  device(6, assigned_apk={}), device(7, assigned_apk="invalid"),
                  device(8, "wrong"), device(9, "f"*64)]
        builds = dict(BUILDS, wrong=45)
        builds["f"*64] = None
        self.assertEqual(slots_from_hosts([host(25, *items)], builds), {25: (1, 2, 3)})
        self.assertEqual(slots_from_hosts([host(25, *items)], {}), {})

    def test_current_lookup_drops_removed_and_rebound_devices(self):
        panel = Mock()
        panel.hosts.side_effect = [
            [host(25, device(6), device(1)), host(26, device(11))],
            [host(25, device(6, assigned_apk=None), device(3))],
            [],
        ]
        self.assertEqual(approved_slots(panel, BUILDS), {25: (1, 6), 26: (11,)})
        self.assertEqual(approved_slots(panel, BUILDS), {25: (3,)})
        self.assertEqual(approved_slots(panel, BUILDS), {})

    def test_offline_inventory_preserved_without_trusting_missing_identity(self):
        items = [device(1, container_id=None), device(2, resource_tag=""),
                 device(3, instance_id=None), device(4, instance_id="malformed"),
                 device(5, resource_tag=[])]
        rows = [host(25, *items, state="offline", installed=None),
                host(26, device(8), host_key_fingerprint=None)]
        self.assertEqual(slots_from_hosts(rows, BUILDS), {25: (1,)})

    def outage_fixture(self):
        uid = device(7)["instance_id"]
        tag = hashlib.sha256(b"xenoid-instance/v1\0" + uid.encode()).hexdigest()[:12]
        self.offline = device(7, name="phone-7", resource_tag=tag, instance_id=None, container_id=None,
                              assigned_apk=None, status="unknown", detail="Docker runtime status unavailable.")
        self.binding = dict(host_id=25, device_id=7, instance_id=uid, resource_tag=tag, sha256="c" * 64)
        self.panel = Mock()
        self.panel.hosts.return_value = [host(25, self.offline, device(8))]
        self.panel.installed_apk_binding.return_value = self.binding
        self.cached = dict(digest="e" * 64, checked="f" * 64, seen=101)
        self.cache = Mock()
        self.cache.is_symlink.return_value = False
        self.cache.is_file.return_value = True
        self.ack = {"25:7": self.cached["digest"]}
        self.snapshot = dict(devices={"25:7": self.cached}, published=self.ack)
        self.cache.read_bytes.side_effect = lambda: json.dumps(self.snapshot).encode()
        clock = Mock()
        clock.time.return_value = 1000
        overrides = patch.dict(approved_slots.__globals__, CACHE=self.cache, time=clock)
        overrides.start()
        self.addCleanup(overrides.stop)

    def test_committed_outage_keeps_existing_policy_without_synthesizing_an_identity(self):
        self.outage_fixture()
        for state, detail in [("unknown", "Docker runtime status unavailable."),
                              ("stopped", "No owned runtime container is present.")]:
            self.offline.update(status=state, detail=detail)
            before = self.offline.copy()
            self.assertEqual(approved_slots(self.panel, BUILDS), {25: (7, 8)})
            self.panel.installed_apk_binding.assert_called_with(25, 7)
            self.assertEqual(self.offline, before)
            self.assertEqual(slots_from_hosts(self.panel.hosts(), BUILDS), {25: (8,)})

    def test_outage_cannot_enroll_unpublished_or_expired_entries(self):
        self.outage_fixture()
        for changed in [dict(seen=100), dict(seen=1001), dict(seen="101"), dict(checked=None),
                        dict(digest="f" * 64), dict(digest=None)]:
            with self.subTest(changed=changed), patch.dict(self.cached, changed):
                self.assertEqual(approved_slots(self.panel, BUILDS), {25: (8,)})
        for snapshot in (None, {}, dict(devices={}), dict(self.snapshot, published={}),
                         dict(self.snapshot, published={"25:6": self.cached["digest"]})):
            self.snapshot = snapshot
            self.assertEqual(approved_slots(self.panel, BUILDS), {25: (8,)})
        self.cache.read_bytes.side_effect = [OSError(), b"broken"]
        for _ in range(2):
            self.assertEqual(approved_slots(self.panel, BUILDS), {25: (8,)})
        self.panel.installed_apk_binding.assert_not_called()

    def test_outage_rejects_replaced_or_unapproved_binding(self):
        self.outage_fixture()
        for fields in [dict(device_id=8), dict(host_id=26), dict(resource_tag="1"*12),
                       dict(instance_id="00000000-0000-0000-0000-000000000002"),
                       dict(instance_id=None), dict(sha256="e"*64)]:
            with self.subTest(fields=fields), patch.dict(self.binding, fields):
                self.assertEqual(approved_slots(self.panel, BUILDS), {25: (8,)})
        self.panel.installed_apk_binding.return_value = None
        self.assertEqual(approved_slots(self.panel, BUILDS), {25: (8,)})

    def test_only_explicit_unavailable_results_can_use_the_cache(self):
        self.outage_fixture()
        for fields in [dict(name="phone-8"), dict(status="stopped"), dict(status="running"),
                       dict(detail="No owned runtime container is present."),
                       dict(detail="Runtime ownership is ambiguous."),
                       dict(detail="Xenoid registry entry is incomplete or unhealthy."),
                       dict(detail="Runtime ownership does not match the Xenoid registry."),
                       dict(assigned_apk={"sha256": "c" * 64}), dict(container_id="f"*64),
                       dict(instance_id="invalid"), dict(resource_tag=None)]:
            with self.subTest(fields=fields), patch.dict(self.offline, fields):
                self.assertEqual(approved_slots(self.panel, BUILDS), {25: (8,)})
        self.cache.read_bytes.assert_not_called()
        self.panel.installed_apk_binding.assert_not_called()

    def test_ids_are_positive_bounded_integers(self):
        bad = (False, True, 0, -1, None, "1", 1.0, 2147483648)
        rows = [host(i, device(1)) for i in bad]
        rows.append(host(2147483647, *(device(i) for i in (*bad, 101, 100, 1))))
        self.assertEqual(slots_from_hosts(rows, BUILDS), {2147483647: (1, 100)})

    def test_ambiguous_snapshot_is_never_published(self):
        for rows in ([host(1, device(1)), host(1, device(2))],
                     [host(2, device(7), device(7, assigned_apk=None))]):
            with self.assertRaises(ValueError):
                slots_from_hosts(rows, BUILDS)

    def test_capacity_is_enforced_without_truncating_the_manifest(self):
        rows = [host(i, *(device(j) for j in range(1, 65))) for i in range(1, 33)]
        self.assertEqual(sum(map(len, slots_from_hosts(rows, BUILDS).values())), 2048)
        rows.append(host(33, device(1)))
        with self.assertRaises(ValueError):
            slots_from_hosts(rows, BUILDS)


if __name__ == "__main__":
    unittest.main()
