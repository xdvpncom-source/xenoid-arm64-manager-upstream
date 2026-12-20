#!/usr/bin/env python3
"""Exercise actual native statfs leaf readiness, fences and command budgets."""
import copy
from pathlib import Path
import runpy
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

if len(sys.argv) != 2:
    raise SystemExit("usage: run.py <native-source-root>")
NATIVE = Path(sys.argv.pop()).resolve(strict=True)
sys.path.insert(0, str(NATIVE/"src"))
from xenoid import artifacts, protection, runtime_image, util

CID = "1" * 64
IMAGE = "sha256:" + "2" * 64
VALUE = "0123456789abcdef"
UNREADABLE = {"ok": False, "code": "statfs_fsid_leaf_unreadable", "error": "statfs_fsid_leaf_unreadable"}


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []
        self.after_sleep = None

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds
        if self.after_sleep:
            self.after_sleep()


class Runtime:
    def __init__(self, clock):
        self.context = SimpleNamespace(project_root=NATIVE)
        self.clock = clock
        self.owner = {"Id": CID, "Image": IMAGE,
                      "State": {"Running": True, "Pid": 1234, "StartedAt": "2026-12-20T22:36:25.123Z"}}
        self.cancellation_event = threading.Event()
        self.inspections = []

    def _owned_container_record(self, *, timeout=None):
        self.inspections.append(timeout)
        self.clock.now += min(0.001, timeout)
        return copy.deepcopy(self.owner), None

    def docker_exec(self, *args, **kwargs):
        raise AssertionError("Leaf reads must target the pinned CID, never a new lookup")


class Manager(protection.SharedProtectionManager):
    def __init__(self, runtime, responses):
        super().__init__(runtime)
        self.responses = responses
        self.reads = []
        self.after_read = None

    def _statfs_fsid_container_exec(self, cid, args, *, timeout=10.0):
        self.reads.append((cid, list(args), timeout))
        self.runtime.clock.now += min(0.01, timeout)
        if self.after_read:
            self.after_read()
        return dict(self.responses[min(len(self.reads)-1, len(self.responses)-1)])


class StatfsReadiness(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.runtime = Runtime(self.clock)
        self.time_patch = mock.patch.object(protection.time, "monotonic", lambda: self.clock.now)
        self.sleep_patch = mock.patch.object(protection.time, "sleep", self.clock.sleep)
        self.time_patch.start()
        self.sleep_patch.start()
        self.addCleanup(self.time_patch.stop)
        self.addCleanup(self.sleep_patch.stop)

    def manager(self, *responses):
        return Manager(self.runtime, responses or ({"ok": False},))

    def test_bootstrap_read_unavailable_twice_then_recovers_same_owned_epoch(self):
        manager = self.manager({"ok": False}, {"ok": False}, {"ok": True, "stdout": VALUE + "\n"})
        before = copy.deepcopy(self.runtime.owner)
        self.assertEqual(manager._statfs_fsid_leaf(), {"ok": True, "value": VALUE})
        self.assertEqual(len(manager.reads), 3)
        self.assertEqual({row[0] for row in manager.reads}, {CID})
        self.assertEqual(self.runtime.owner, before)
        self.assertLess(self.clock.now, 1)
        for cid, args, timeout in manager.reads:
            self.assertEqual(args[:2], ["sh", "-c"])
            self.assertIn("test -f " + protection.STATFS_FSID_LEAF, args[2])
            self.assertIn("test ! -L " + protection.STATFS_FSID_LEAF, args[2])
            self.assertIn("cat " + protection.STATFS_FSID_LEAF, args[2])
            self.assertNotIn("printf", args[2])
            self.assertLessEqual(timeout, 2.0)

    def test_absent_zero_valid_and_malformed_values_keep_original_semantics(self):
        for text, expected in [
            ("", {"ok": True, "value": None}),
            ("0000000000000000\n", {"ok": True, "value": "0000000000000000"}),
            (VALUE, {"ok": True, "value": VALUE}),
            ("invalid\n", {"ok": False, "code": "statfs_fsid_leaf_invalid", "error": "statfs_fsid_leaf_invalid"}),
            ("ABCDEF0123456789", {"ok": False, "code": "statfs_fsid_leaf_invalid", "error": "statfs_fsid_leaf_invalid"}),
        ]:
            with self.subTest(value=text):
                manager = self.manager({"ok": True, "stdout": text})
                self.assertEqual(manager._statfs_fsid_leaf(), expected)
                self.assertEqual(len(manager.reads), 1)

    def test_cid_image_pid_and_started_epoch_change_reject_even_successful_read(self):
        for field in ("cid", "image", "pid", "started"):
            with self.subTest(field=field):
                self.runtime.owner = Runtime(self.clock).owner
                manager = self.manager({"ok": True, "stdout": VALUE})
                def mutate():
                    if field == "cid":
                        self.runtime.owner["Id"] = "3" * 64
                    elif field == "image":
                        self.runtime.owner["Image"] = "sha256:" + "3" * 64
                    elif field == "pid":
                        self.runtime.owner["State"]["Pid"] += 1
                    else:
                        self.runtime.owner["State"]["StartedAt"] = "later"
                manager.after_read = mutate
                self.assertEqual(manager._statfs_fsid_leaf(), UNREADABLE)
                self.assertEqual([row[0] for row in manager.reads], [CID])

    def test_successor_during_backoff_is_not_read(self):
        manager = self.manager({"ok": False}, {"ok": True, "stdout": VALUE})
        self.clock.after_sleep = lambda: self.runtime.owner.update(Id="3" * 64)
        self.assertEqual(manager._statfs_fsid_leaf(), UNREADABLE)
        self.assertEqual(len(manager.reads), 1)

    def test_epoch_fence_refreshes_only_the_owned_container_observation_cache(self):
        self.runtime.lease = SimpleNamespace(container_name="owned-runtime")
        self.runtime._docker_inspect_lock = threading.RLock()
        key = ("container", "owned-runtime")
        unrelated = ("image", IMAGE)
        self.runtime._docker_inspect_cache = {key: (copy.deepcopy(self.runtime.owner), None),
                                               unrelated: "preserve"}
        original_owned = self.runtime._owned_container_record
        def cached_owned(*, timeout=None):
            cache = self.runtime._docker_inspect_cache
            if key not in cache:
                cache[key] = original_owned(timeout=timeout)
            return copy.deepcopy(cache[key])
        self.runtime._owned_container_record = cached_owned
        manager = self.manager({"ok": True, "stdout": VALUE})
        manager.after_read = lambda: self.runtime.owner["State"].update(StartedAt="new epoch")
        self.assertEqual(manager._statfs_fsid_leaf(), UNREADABLE)
        self.assertEqual(self.runtime._docker_inspect_cache[unrelated], "preserve")
        self.assertEqual(len(self.runtime.inspections), 2)

    def test_inspection_cache_lock_wait_honors_the_inherited_deadline(self):
        offered = []
        class BusyLock:
            def acquire(inner, *, timeout):
                offered.append(timeout)
                self.clock.now += timeout
                return False
        self.runtime._docker_inspect_lock = BusyLock()
        manager = self.manager({"ok": True, "stdout": VALUE})
        with util.command_timeout(0.35):
            self.assertEqual(manager._statfs_fsid_leaf(), UNREADABLE)
        self.assertEqual(manager.reads, [])
        self.assertEqual(self.runtime.inspections, [])
        self.assertLessEqual(max(offered), 0.35)
        self.assertLessEqual(self.clock.now, 0.351)

    def test_unavailable_or_symlink_read_exhausts_only_original_ten_second_budget(self):
        manager = self.manager({"ok": False, "stderr": "not a regular nonsymlink leaf"})
        self.assertEqual(manager._statfs_fsid_leaf(), UNREADABLE)
        self.assertGreater(len(manager.reads), 1)
        self.assertLessEqual(self.clock.now, 10.001)
        self.assertTrue(all(0 < delay <= 0.2 for delay in self.clock.sleeps))

    def test_inherited_command_deadline_is_not_extended(self):
        manager = self.manager({"ok": False})
        with util.command_timeout(0.35):
            self.assertEqual(manager._statfs_fsid_leaf(), UNREADABLE)
        self.assertLessEqual(self.clock.now, 0.351)
        self.assertTrue(all(row[2] <= 0.35 for row in manager.reads))
        self.assertLessEqual(len(manager.reads), 2)

    def test_cancellation_before_or_during_read_prevents_acceptance_and_retry(self):
        self.runtime.cancellation_event.set()
        manager = self.manager({"ok": True, "stdout": VALUE})
        self.assertEqual(manager._statfs_fsid_leaf(), UNREADABLE)
        self.assertEqual(manager.reads, [])
        self.assertEqual(self.runtime.inspections, [])
        self.runtime.cancellation_event.clear()
        manager = self.manager({"ok": True, "stdout": VALUE})
        manager.after_read = self.runtime.cancellation_event.set
        self.assertEqual(manager._statfs_fsid_leaf(), UNREADABLE)
        self.assertEqual(len(manager.reads), 1)

    def test_incomplete_or_stopped_owner_fails_without_a_leaf_read(self):
        for edit in ("missing_epoch", "stopped", "invalid_pid", "invalid_cid", "invalid_image"):
            with self.subTest(edit=edit):
                self.runtime.owner = Runtime(self.clock).owner
                if edit == "missing_epoch":
                    del self.runtime.owner["State"]["StartedAt"]
                elif edit == "stopped":
                    self.runtime.owner["State"]["Running"] = False
                elif edit == "invalid_pid":
                    self.runtime.owner["State"]["Pid"] = True
                elif edit == "invalid_cid":
                    self.runtime.owner["Id"] = "not-a-container"
                else:
                    self.runtime.owner["Image"] = "unverified"
                manager = self.manager({"ok": True, "stdout": VALUE})
                self.assertEqual(manager._statfs_fsid_leaf(), UNREADABLE)
                self.assertEqual(manager.reads, [])

    def test_control_only_change_is_not_an_image_or_compiled_artifact_input(self):
        path = "src/xenoid/protection.py"
        self.assertNotIn(path, runtime_image._CONTEXT_INPUT_PATHS)
        self.assertTrue(all(path not in target.sources for target in artifacts.TARGETS.values()))


class LegacyStatfsSemantics(unittest.TestCase):
    def test_existing_identity_and_kernel_publication_contract_with_full_docker_records(self):
        fixture = runpy.run_path(str(NATIVE/"tests/contracts/test-shared-protection.py"))
        runtime = fixture["StatfsRuntime"]
        harness = fixture["StatfsHarness"]
        old_owned = runtime._owned_container_record
        old_exact = harness._statfs_fsid_container_exec
        def owned(self, **kwargs):
            record, error = old_owned(self, **kwargs)
            record["Image"] = IMAGE
            record["State"]["StartedAt"] = "2026-12-20T22:36:25.123Z"
            return record, error
        def exact(self, cid, args, *, timeout=10.0):
            if args[:2] == ["sh", "-c"] and "cat " + protection.STATFS_FSID_LEAF in args[2]:
                self.runtime.exact_exec_calls.append((cid, list(args)))
                if cid != self.runtime.container_id:
                    return {"ok": False}
                return self.runtime.docker_exec(args, timeout=timeout)
            return old_exact(self, cid, args, timeout=timeout)
        # The old test double omits Docker Image/StartedAt and the leaf's exact
        # transport route. Supply these real record fields; retain its assertions.
        with mock.patch.object(runtime, "_owned_container_record", owned), \
             mock.patch.object(harness, "_statfs_fsid_container_exec", exact):
            fixture["check_statfs_fsid_contracts"]()


if __name__ == "__main__":
    unittest.main()
