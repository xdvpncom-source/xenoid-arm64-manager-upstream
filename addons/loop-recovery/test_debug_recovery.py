import contextlib
from datetime import datetime, timedelta, timezone
import json
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import compatibility
import controller
import debug_recovery as dr


def stamp(age=0):
    return (datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat()


class DebugRecoveryTests(unittest.TestCase):
    def setUp(self):
        db = self.db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE hosts(id INTEGER, host_key_fingerprint TEXT);
            INSERT INTO hosts VALUES (22, 'pin');
            CREATE TABLE device_script_events(run_id, level, iteration, message, id INTEGER PRIMARY KEY);
            CREATE TABLE panel_start_readiness(run_id, step);
        """)
        self.base = dict(run_id="initial", host_id=22, device_id=6, version=87, script_id=8,
            desired="run", state="failed", phase="done", is_current=1, shared_app=1, app_test=None,
            qa_canary=0, window_actions=0, iteration=6, repeat_count=10, interval=10, timeout=360,
            initial_delay=0, detail="identity_readback_failed", updated_at=stamp(), cursor=123,
            startup_container_id="a"*64, identity_container_id="a"*64, instance_id="same",
            resource_tag="tag", assigned_apk_size=102_178_562,
            assigned_apk=json.dumps(dict(id=12, sha256=dr.DEBUG_APK_SHA256)),
            execution_options=json.dumps(dict(verify_apk=True, command_timeout=60)))
        db.execute("CREATE TABLE device_script_runs(" + ",".join(self.base) + ")")
        self.insert(self.base)
        db.commit()
        self.panel = SimpleNamespace(storage=SimpleNamespace(connection=self.connection,
            get_host=lambda *a, **k: dict(host_key_fingerprint="pin"), vault=SimpleNamespace(decrypt=lambda b: b)),
            _shared=lambda db: dict(enabled=1, version=87, script_id=8, source=b"demo"),
            _queue_shared=self.submit)
        self.ds = SimpleNamespace(readiness=SimpleNamespace(remember=Mock()), event=Mock())
        self.assignment = Mock(return_value=({}, {}))
        self.ctl = dr.Recovery(self.panel, self.assignment, controller.same_assignment, self.ds, None)
        self.ctl.inspect = Mock(return_value=5)

    @contextlib.contextmanager
    def connection(self):
        with self.db:
            yield self.db

    def insert(self, row):
        self.db.execute("INSERT INTO device_script_runs VALUES (" + ",".join("?" * len(row)) + ")",
                        [row[k] for k in self.base])

    def current(self):
        return dict(self.db.execute("SELECT * FROM device_script_runs WHERE is_current=1").fetchone())

    def update(self, **values):
        with self.db:
            self.db.execute("UPDATE device_script_runs SET " + ",".join(k + "=?" for k in values) +
                            " WHERE is_current=1", list(values.values()))
        return self.current()

    def submit(self, db, host, devices, revision, *, explicit, assignments, manual_restart):
        old = self.current()
        self.assertTrue(explicit)
        self.assertEqual(manual_restart, old["iteration"] == 0 or getattr(self, "expect_start", False))
        db.execute("UPDATE device_script_runs SET is_current=0 WHERE is_current=1")
        new = dict(old, run_id=old["run_id"] + "x", phase="new", state="queued",
                   repeat_count=3, iteration=0, cursor=0, detail="", identity_container_id=None)
        self.insert(new)
        assignments.append(dict(run_id=new["run_id"]))
        return 1

    def test_deficit_only_and_idempotent(self):
        self.assertEqual(self.ctl.check(self.base, preview=True), "debug_preview")
        self.assertEqual(self.current(), self.base)
        self.assertEqual(self.ctl.check(self.base), "debug_queued")
        self.assertEqual(self.current()["repeat_count"], 5)
        self.assertIn("assignment_changed", self.ctl.check(self.base))
        self.assertEqual(self.db.execute("SELECT count(*) FROM qa_debug_recovery").fetchone()[0], 1)
        self.ds.readiness.remember.assert_not_called()

    def test_chain_bound_survives_new_service(self):
        self.assertEqual(self.ctl.check(self.base), "debug_queued")
        for count in (2, 3):
            old = self.update(state="failed", phase="done", detail="identity_readback_failed",
                              iteration=1, identity_container_id="a"*64)
            other = dr.Recovery(self.panel, self.assignment, controller.same_assignment, self.ds, None)
            other.inspect = Mock(return_value=5)
            self.assertEqual(other.check(old), "debug_queued" if count == 2 else "debug_deferred assignment_changed")
        self.assertEqual(self.db.execute("SELECT max(depth) FROM qa_debug_recovery").fetchone()[0], 2)

    def test_missed_success_in_completed_finite_run(self):
        row = self.update(state="completed", iteration=10, detail="")
        self.assertFalse(self.ctl.allowed(self.db, row))
        with self.db:
            self.db.execute("INSERT INTO device_script_events VALUES ('initial','error',3,?,NULL)",
                            ("Iteration 3 failed (retry requested); next attempt in 10s",))
        self.ctl.inspect.return_value = None
        self.assertEqual(self.ctl.check(row), "complete")
        self.ctl.inspect.return_value = 1
        self.assertEqual(self.ctl.check(row), "debug_queued")
        self.assertEqual(self.current()["repeat_count"], 1)

    def test_readiness_only_when_never_dispatched(self):
        row = self.update(detail="Preparation failed (control_unavailable)", cursor=0, iteration=0,
                          identity_container_id=None)
        self.assertFalse(self.ctl.allowed(self.db, row))
        with self.db:
            self.db.execute("INSERT INTO panel_start_readiness VALUES ('initial','failed')")
        self.assertEqual(self.ctl.check(row), "debug_queued")
        self.assertEqual(self.current()["repeat_count"], 10)
        self.ds.readiness.remember.assert_called_once()
        self.ctl.inspect.assert_not_called()

    def test_one_fresh_start_after_two_verified_foreground_failures(self):
        self.assertEqual(self.ctl.check(self.base), "debug_queued")
        for depth in (1, 2, 3):
            n = self.current()["repeat_count"]
            detail = f"Iteration {n} failed; configured attempt count exhausted"
            row = self.update(state="failed", phase="done", detail=detail,
                              iteration=n, identity_container_id="a"*64)
            self.ctl.inspect.return_value = 1
            if depth == 2:
                self.assertFalse(self.ctl.allowed(self.db, row))
                self.expect_start = True
            with self.db:
                for level, msg in (("output", "QA attempt failed: Connect unavailable in the verified foreground"),
                                   ("error", detail)):
                    self.db.execute("INSERT INTO device_script_events VALUES (?,?,?,?,NULL)",
                                    (row["run_id"], level, n, msg))
            if depth == 2:
                self.assertTrue(self.ctl.allowed(self.db, row))
                self.assertFalse(self.ctl.allowed(self.db, dict(row, desired="stop")))
                with self.db:
                    self.db.execute("INSERT INTO panel_start_readiness VALUES (?, 'ready')", (row["run_id"],))
                    self.assertFalse(self.ctl.allowed(self.db, row))
                    self.db.execute("DELETE FROM panel_start_readiness")
            self.assertEqual(self.ctl.check(row), "debug_queued" if depth < 3 else "debug_deferred assignment_changed")
        self.ds.readiness.remember.assert_called_once()
        self.assertEqual(self.current()["repeat_count"], 1)

    def test_reject_unsafe_results(self):
        for changed in (dict(desired="stop"), dict(state="stopped"), dict(phase="new"), dict(is_current=0),
                        dict(detail="permission_denied"), dict(detail="license_required"), dict(version=86),
                        dict(updated_at=stamp(960)), dict(assigned_apk="[]"), dict(assigned_apk_size=5),
                        dict(execution_options="{}"), dict(identity_container_id="c"*64)):
            with self.subTest(changed=changed):
                self.assertFalse(self.ctl.allowed(self.db, dict(self.base, **changed)))

    def test_stop_between_inspection_and_queue(self):
        self.update(desired="stop")
        self.assertIn("assignment_changed", self.ctl.check(self.base))
        self.assertEqual(self.current()["desired"], "stop")

    def test_bad_proof_and_replaced_host(self):
        for size in (False, 0, 4, 11):
            self.ctl.inspect.return_value = size
            self.assertIn("bad_remaining", self.ctl.check(self.base))
        self.ctl.inspect.return_value = 5
        with self.db:
            self.db.execute("UPDATE hosts SET host_key_fingerprint='different'")
        self.assertIn("host_changed", self.ctl.check(self.base))
        self.assertEqual(self.current(), self.base)

    def test_changed_options_roll_back(self):
        def changed(*a, **kw):
            result = self.submit(*a, **kw)
            self.db.execute("UPDATE device_script_runs SET interval=1 WHERE is_current=1")
            return result
        self.panel._queue_shared = changed
        self.assertIn("options_changed", self.ctl.check(self.base))
        self.assertEqual(self.current(), self.base)

    def test_unlimited_keeps_zero(self):
        row = self.update(repeat_count=0)
        self.ctl.inspect.return_value = 0
        self.assertEqual(self.ctl.check(row), "debug_queued")
        self.assertEqual(self.current()["repeat_count"], 0)

    def test_controller_profiles_are_indivisible(self):
        c = compatibility
        profile = dict(controller=c.STOP_INTENT_API, dependencies={"qa_ui_reader.py": c.READER,
                        **c.IN_PLACE_STOP_DEPENDENCIES})
        self.assertTrue(dr.supported(profile))
        self.assertFalse(dr.supported(dict(profile, controller=c.OFFICIAL_START_API)))
        fresh = {"qa_ui_reader.py": c.READER, **c.OFFICIAL_START_DEPENDENCIES}
        self.assertTrue(dr.supported(dict(profile, dependencies=fresh)))
        self.assertEqual({key for key, value in fresh.items() if profile["dependencies"][key] != value},
                         {"official-host.tar.gz", "upstream_panel.py"})
        profile["dependencies"]["upstream_panel.py"] = fresh["upstream_panel.py"]
        self.assertFalse(dr.supported(profile))

    def test_disabled_or_changed_revision(self):
        self.assertFalse(list(self.ctl.candidates(self.db)))
        with patch.object(dr.hashlib, "sha256", return_value=Mock(hexdigest=lambda: dr.DEBUG_WORKFLOW)):
            self.assertEqual(list(self.ctl.candidates(self.db)), [self.base])
            self.panel._shared = lambda db: dict(enabled=0)
            self.assertFalse(list(self.ctl.candidates(self.db)))
