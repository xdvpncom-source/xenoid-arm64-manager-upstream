"""Public Stop actions must cancel pending recovery even after a worker exits."""
import json
from pathlib import Path
import runpy
import sqlite3
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/controller-base-fc2dc143.py"


def controller():
    transform = runpy.run_path(str(ROOT / "control/install_upstream_panel.py"))["persist_stop_intent"]
    policy = SimpleNamespace(**runpy.run_path(str(ROOT / "qa/shared_policy.py")))
    jobs = SimpleNamespace(
        INSTANCE_ID=policy.INSTANCE_ID, RESOURCE_TAG=policy.RESOURCE_TAG, MAX_DEVICE=2**53 - 1,
        InputError=ValueError, endpoint_supported=None, identifiers=lambda ids, key: ids,
        integer=lambda value, *args: value, text_field=None,
    )
    dependencies = {
        "jobs": jobs,
        "shared_policy": policy,
        "storage": SimpleNamespace(utc_now=lambda: "now"),
        "remote": SimpleNamespace(RemoteError=RuntimeError),
        "device_profile_transport": SimpleNamespace(fetch_profiles=None),
    }
    scope = {"__file__": str(FIXTURE), "__name__": "stop_fixture"}
    with patch.dict(sys.modules, dependencies):
        exec(compile(transform(FIXTURE.read_text()), str(FIXTURE), "exec"), scope)
    return scope["DeviceScripts"]


def targets(*devices):
    return {"targets": [{"host_id": 1, "device_ids": list(devices)}]}


class StopIntent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.Controller = controller()

    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        storage = SimpleNamespace(connection=lambda: self.db, vault=SimpleNamespace(decrypt=lambda raw: raw))
        self.panel = self.Controller(storage, None, background=False)
        self.addCleanup(self.panel.executor.shutdown)
        self.addCleanup(self.panel.dispatch.shutdown)
        self.db.executescript("""
            CREATE TABLE hosts(id INTEGER PRIMARY KEY, name TEXT, devices TEXT);
            CREATE TABLE apks(id,sha256,size);
            CREATE TABLE device_apk_bindings(host_id,device_id,instance_id,resource_tag,apk_id);
            INSERT INTO device_scripts VALUES(1,'QA',87,'python','before',0);
            INSERT INTO device_script_versions VALUES(1,87,'QA','python',X'70617373','before');
            INSERT INTO device_script_shared VALUES(1,1,87,1,'{}');
        """)
        inventory = [{"id": 1, "instance_id": "00000000-0000-0000-0000-000000000001",
                      "resource_tag": "a" * 12}]
        self.db.execute("INSERT INTO hosts VALUES(1, 'host', ?)", (json.dumps(inventory),))
        self.db.executemany("""INSERT INTO device_script_runs
            (run_id,device_id,version,shared_app,is_current,state,phase,
             host_id,script_id,instance_id,resource_tag,desired,detail,repeat_count,
             iteration,initial_delay,interval,timeout,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,1,1,'instance','tag','run','diagnostic',10,4,0,10,400,'before','before')""", [
            ("failed", 1, 87, 1, 1, "failed", "done"),
            ("complete", 2, 87, 1, 1, "completed", "done"),
            ("history", 1, 87, 1, 0, "failed", "done"),
            ("standalone", 3, 87, 0, 1, "failed", "done"),
            ("older", 4, 86, 1, 1, "completed", "done"),
            ("stopped", 5, 87, 1, 1, "stopped", "done"),
            ("active", 6, 87, 1, 1, "running", "tracking"),
            ("queued", 7, 87, 1, 1, "queued", "new"),
            ("manual", 8, 87, 0, 1, "running", "tracking"),
        ])
        self.db.commit()
        self.before = self.runs()

    def runs(self):
        return {r["run_id"]: dict(r) for r in self.db.execute("SELECT * FROM device_script_runs")}

    def expect_stop(self, *names):
        expected = self.before.copy()
        for name in names:
            row = dict(expected[name], desired="stop")
            if row["phase"] != "done":
                queued = row["phase"] == "new"
                row.update(state="stopped" if queued else "stopping", phase="done" if queued else "tracking",
                           detail="", updated_at="now")
            expected[name] = row
        self.assertEqual(self.runs(), expected)

    def test_targeted_stop_records_only_selected_terminal_rows(self):
        self.panel.stop(targets(1, 3, 4))
        self.expect_stop("failed")
        self.panel.stop(targets(1, 2))
        self.expect_stop("failed", "complete")
        self.assertTrue(self.panel.get_shared({})["shared"]["enabled"])
        self.assertEqual(self.db.execute("SELECT count(*) FROM device_script_events").fetchone()[0], 0)

    def test_fleet_stop_preserves_active_and_queued_stop_semantics(self):
        self.panel.stop({"all": True})
        self.expect_stop("failed", "complete", "active", "queued", "manual")
        self.assertTrue(self.panel.get_shared({})["shared"]["enabled"])
        events = dict(self.db.execute("SELECT run_id,message FROM device_script_events"))
        self.assertEqual(events, {"active": "Stop requested", "manual": "Stop requested",
                                  "queued": "Stopped before dispatch"})

    def test_shared_stop_survives_reenable_without_stopping_manual_runs(self):
        response = self.panel.stop_shared({"base_version": 87})
        self.assertFalse(response["shared"]["enabled"])
        with self.db:
            self.db.execute("UPDATE device_script_shared SET enabled=1")
        self.expect_stop("failed", "complete", "active", "queued")

    def test_invalid_selection_or_stale_revision_rolls_back(self):
        with self.assertRaises(ValueError):
            self.panel.stop(targets(1, 99))
        with self.assertRaises(ValueError):
            self.panel.stop_shared({"base_version": 86})
        self.assertEqual(self.runs(), self.before)
        self.assertTrue(self.panel.get_shared({})["shared"]["enabled"])

    def test_manual_start_replaces_terminal_run_without_recording_operator_stop(self):
        result = self.panel.start(dict(targets(1), script_id=1))
        child = result["assignments"][0]["run_id"]
        rows = self.runs()
        self.assertEqual(rows["failed"], dict(self.before["failed"], is_current=0))
        self.assertEqual((rows[child]["desired"], rows[child]["phase"], rows[child]["is_current"]),
                         ("run", "new", 1))
        self.assertEqual(rows["complete"], self.before["complete"])


if __name__ == "__main__":
    unittest.main()
