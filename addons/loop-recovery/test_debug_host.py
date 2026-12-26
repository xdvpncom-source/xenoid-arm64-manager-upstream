"""Offline inspection with the staged official workers and private temporary host state."""
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import sqlite3
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import debug_host as host


ROOT = Path(__file__).resolve().parents[2]
PILOT = (ROOT / "addons/foxi-network/debug-pilot/foxi-debug-vpn.py").read_text()
BASE = "/data/app/~~example==/com.foxivpn.company-xyz==/base.apk"


def staged(memory):
    source = {path.name: path.read_text() for path in (ROOT / "qa").glob("*.py")}
    profile = runpy.run_path(str(ROOT / "scripts/upstream-run.py"))["official_descriptor"](memory_mb=memory)
    ssh = Mock()
    ssh.root.return_value = SimpleNamespace(stdout=json.dumps(profile).encode(), code=0)
    native = SimpleNamespace(**runpy.run_path(str(ROOT / "control/upstream_input.py")))
    with patch.dict(sys.modules, upstream_input=native, remote=SimpleNamespace(RemoteError=RuntimeError)):
        adapt = runpy.run_path(str(ROOT / "control/upstream_panel.py"))["automation_files"]
        return adapt(ssh, source)


class DebugHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = staged(2048)

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        top = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(sys.modules))
        stack.enter_context(patch.object(host, "_DEBUG_OWNER", os.geteuid()))

        def module(name):
            m = sys.modules[name] = ModuleType(name)
            m.__file__ = str(top / (name + ".py"))
            exec(compile(self.sources[name + ".py"], m.__file__, "exec"), vars(m))
            return m

        module("qa_lifecycle")
        module("shared_policy")
        self.h = h = module("script_host")
        self.id = identity = module("identity_reservations")
        self.gfx = gfx = module("qa_graphics")
        module("qa_resource_runtime").PROFILE_STATE = top / "profiles"
        identity.OWNER = os.geteuid()
        h.STATE = gfx.RUNS = top / "runs"
        gfx.STATE = top / "graphics"
        self.folder = h.STATE / "1"
        self.folder.mkdir(mode=0o700, parents=True)
        gfx.STATE.mkdir(mode=0o700)
        self.gate = gfx.STATE / "1.lock"
        self.lock = self.folder / "operation.lock"
        for path in (self.gate, self.lock):
            path.touch(mode=0o600)
        self.target = dict(device_id=1, script_id=8, version=87, run_id="a"*32, container_id="b"*64,
                           instance_id="12345678-1000-4000-9000-0123456789ab", resource_tag="abc123def456",
                           state="completed", iteration=10, repeat_count=10, detail="", interval=10,
                           timeout=400, command_timeout=60, initial_delay=0, source_sha=host.DEBUG_WORKFLOW,
                           assigned_apk={"id": 45, "sha256": host.DEBUG_APK_SHA256}, assigned_apk_size=102178562)
        self.config = h.validate(dict(self.target, expected_container_id="b"*64, source=PILOT, language="python",
                                      verify_apk=True, shared_app=True, identity_reservations=True,
                                      package=host._DEBUG_PACKAGE))
        h.prepare(self.folder)
        self.db = self.folder / "runs.db"
        self.db.chmod(0o600)
        self.prepare()
        home = identity.NATIVE_STATE_HOME = top / "native"
        home.mkdir(mode=0o700)
        uid = self.target["instance_id"]
        self.state = home / "instances" / uid
        self.state.mkdir(mode=0o700, parents=True)
        (self.state / "operation.lock").touch(mode=0o600)
        alloc = dict(instance_id=uid, resource_tag=self.target["resource_tag"], instance_name="phone-1",
                     state="committed")
        for path, data in [(self.state / "allocation.json", alloc), (self.state / "device-identity.json",
                           {"instanceId": uid}), (home / "registry.json", {"leases": {uid: alloc}})]:
            path.write_text(json.dumps(data))
            path.chmod(0o600)
        self.manager = m = Mock()
        m.context = SimpleNamespace(state_root=self.state, **alloc)
        m.cfg = SimpleNamespace(device_archetype="pixel-6-pro-a15", cpus=2, memory_mb=2048,
                                gpu_mode="guest", display_refresh_hz=60)
        m.lease.state = "committed"
        m._pending_proxy_restore = None
        m._observe_pending_operations.return_value = {"regeneration": None, "convergence": None}
        m._userspace_runtime_epoch.return_value = "c"*64
        m._owned_container_record.return_value = (dict(Id="b"*64, Image="image", State=dict(Pid=21,
            Running=True, StartedAt="today"), HostConfig=dict(NanoCpus=2_000_000_000, Memory=2**31)), None)
        identity.process_binding = Mock(return_value=dict(pid=21, start_ticks=33))
        identity._terminal_worker = Mock(return_value={"pid": 0})
        identity.observe = Mock(side_effect=AssertionError("legacy identity read"))
        self.status = dict(ok=True, running=True, containerContractMatches=True, recommendedAction="no-op",
                           runtimeIdentity={"instanceId": uid, "containerId": "b"*64})
        gfx._official_status = Mock(side_effect=self.official_status)
        h.trusted_device = Mock(return_value=m)
        self.replies = {"am": "0", "getprop": "1", "path": "package:" + BASE,
                        "list": "package:com.foxivpn.company versionCode:45 uid:10123",
                        "sha256sum": host.DEBUG_APK_SHA256 + "  " + BASE}
        h.Broker.native_display_exec = Mock(side_effect=self.read)
        self.loader = stack.enter_context(patch.object(host, "_debug_helpers", return_value=(h, identity, gfx)))
        stack.enter_context(patch.object(host, "_debug_no_reader"))

    def prepare(self, failed=(), detail="", count=10):
        self.target.update(repeat_count=count, state="failed" if detail else "completed", detail=detail)
        self.config["repeat_count"] = count
        run = self.target["run_id"]
        with self.h.db(self.folder) as db:
            db.execute("DELETE FROM events")
            db.execute("INSERT OR REPLACE INTO runs(id,state,iteration,config,current,created,updated) "
                       "VALUES(?,?,10,?,1,'now','now')", (run, self.target["state"], json.dumps(self.config)))
            self.h.record(db, run, 0, "info", "Queued python version 87")
            for n in range(1, 11):
                self.h.record(db, run, n, "info", f"Iteration {n} started")
                if n == 10 and detail:
                    self.h.record(db, run, n, "error", detail)
                elif n in failed:
                    self.h.record(db, run, n, "output", "QA attempt failed: app deadline reached after 360s")
                    self.h.record(db, run, n, "error", f"Iteration {n} failed (retry requested); next attempt in 10s")
                else:
                    self.h.record(db, run, n, "output", "QA cycle completed successfully")
                    suffix = "run complete" if n == 10 else "next in 10s"
                    self.h.record(db, run, n, "info", f"Iteration {n} finished; {suffix}")

    def official_status(self, name):
        self.assertEqual(name, "phone-1")
        with (self.state / "operation.lock").open("rb") as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return self.status

    def read(self, manager, args, **kw):
        self.assertIs(manager, self.manager)
        key = args[2] if args[0] == "cmd" else args[0]
        if key == "sha256sum":
            self.assertEqual(args[1:], [BASE])
        return SimpleNamespace(stdout=self.replies[key].encode())

    def test_pins_match_both_official_configurations(self):
        for sources in self.sources, staged(4096):
            for name, pins in host._DEBUG_PINS.items():
                with self.subTest(name=name):
                    self.assertIn(hashlib.sha256(sources[name].encode()).hexdigest(), pins)

    def test_completed_ten_round_snapshot_is_read_only(self):
        before = self.db.read_bytes()
        self.assertEqual(host.inspect_debug(self.target), "complete")
        self.assertEqual(self.db.read_bytes(), before)
        self.assertEqual(self.id._terminal_worker.call_count, 2)
        self.assertEqual(self.manager._userspace_runtime_epoch.call_count, 2)
        self.gfx._official_status.assert_called_once()
        self.id.observe.assert_not_called()

    def test_finite_recovers_only_missing_successes_and_unlimited_stays_unlimited(self):
        self.prepare(failed=(1, 5))
        self.assertEqual(host.inspect_debug(self.target), "eligible 2")
        self.prepare(failed=(1, 5), detail="identity_readback_failed")
        self.assertEqual(host.inspect_debug(self.target), "eligible 3")
        self.prepare(detail="identity_readback_failed", count=0)
        self.assertEqual(host.inspect_debug(self.target), "eligible 0")

    def test_untrusted_or_stopped_assignments_never_touch_the_guest(self):
        for fields in (dict(state="stopped"), dict(desired="stop"), dict(state="running"),
                       dict(script_id=9), dict(command_timeout=90), dict(interval=0), dict(version=86),
                       dict(assigned_apk={"id": 44, "sha256": "f"*64}), dict(source_sha="d"*64)):
            with self.subTest(fields=fields), self.assertRaises(RuntimeError):
                host.inspect_debug({**self.target, **fields})
        with self.h.db(self.folder) as db:
            db.execute("UPDATE runs SET state='stopped'")
        with self.assertRaises(RuntimeError):
            host.inspect_debug(self.target)
        self.h.trusted_device.assert_not_called()

    def test_pending_journals_receipts_and_native_ops_block(self):
        path = self.state / "convergence-v1.json"
        path.write_text("{}")
        with self.assertRaises(RuntimeError):
            host.inspect_debug(self.target)
        path.unlink()
        self.manager._pending_proxy_restore = {}
        with self.assertRaisesRegex(RuntimeError, "^debug_native_pending$"):
            host.inspect_debug(self.target)
        self.manager._pending_proxy_restore = None
        with self.h.db(self.folder) as db:
            db.execute("INSERT INTO regeneration_receipts VALUES ('other',1,'x','{}')")
        with self.assertRaisesRegex(RuntimeError, "^debug_native_pending$"):
            host.inspect_debug(self.target)
        self.h.Broker.native_display_exec.assert_not_called()

    def test_status_lease_and_epoch_changes_block(self):
        self.status["driftReasons"] = ["drift"]
        with self.assertRaisesRegex(RuntimeError, "^debug_status_changed$"):
            host.inspect_debug(self.target)
        self.status.pop("driftReasons")
        self.manager._userspace_runtime_epoch.side_effect = ("e"*64, "f"*64)
        with self.assertRaisesRegex(RuntimeError, "^debug_runtime_changed$"):
            host.inspect_debug(self.target)
        self.manager.lease.state = "pending"
        with self.assertRaisesRegex(RuntimeError, "^debug_lease_changed$"):
            host.inspect_debug(self.target)

    def test_live_package_user_uid_and_hash_are_mandatory(self):
        for key, value in (("am", "1"), ("getprop", "0"), ("sha256sum", "0"*64+"  "+BASE),
                           ("list", "package:com.foxivpn.company versionCode:44 uid:10123"),
                           ("path", "package:/data/app/../base.apk")):
            with self.subTest(key=key), patch.dict(self.replies, {key: value}), self.assertRaises(RuntimeError):
                host.inspect_debug(self.target)

    def test_unavailable_lock_and_active_worker_are_safe(self):
        for path in (self.gate, self.lock):
            with path.open("rb") as fd:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(RuntimeError, "^debug_busy$"):
                    host.inspect_debug(self.target)
        self.id._terminal_worker.side_effect = RuntimeError("private native output")
        with self.assertRaisesRegex(RuntimeError, "^debug_inspection_unproven$"):
            host.inspect_debug(self.target)
        self.h.trusted_device.assert_not_called()

    def test_stop_during_status_blocks_even_after_good_history(self):
        def stop(name):
            with self.h.db(self.folder) as db:
                db.execute("UPDATE runs SET state='stopped'")
            return self.official_status(name)
        self.gfx._official_status.side_effect = stop
        with self.assertRaisesRegex(RuntimeError, "^debug_run_changed$"):
            host.inspect_debug(self.target)


if __name__ == "__main__":
    unittest.main()
