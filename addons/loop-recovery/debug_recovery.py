"""Recovery for the verified debug workflow on the official controller."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

import compatibility
from debug_attempts import DEBUG_APK_SHA256, DEBUG_WORKFLOW, debug_terminal

ROOT = Path(__file__).resolve().parent
MAX_RECOVERIES = 2
FRESH_SECONDS = 900
# Only pre-dispatch failures recorded by the panel's manual Start state
# machine. The replacement must go through that same preparation again.
START_ERRORS = {
    "restart_unconfirmed_statfs_fsid_verify_failed",
    "restart_unconfirmed_statfs_fsid_stage_failed",
    "restart_unconfirmed_statfs_fsid_runtime_not_running",
    "restart_unconfirmed_runtime_boot_timeout",
    "restart_unconfirmed_boot_ui_defaults_timeout",
    "transport_unavailable", "transport_unavailable_shell", "transport_unavailable_wait",
    "control_unavailable_inspection_status_unavailable", "control_unavailable_daemon_activity_launch_failed",
    "boot_not_ready", "daemon_unavailable",
    "control_unavailable", "control_unavailable_proxy_ipv_six",
}


def supported(verified):
    return (verified["controller"] == compatibility.STOP_INTENT_API
            and DEBUG_WORKFLOW == compatibility.DEBUG_WORKFLOW
            and any(verified["dependencies"] == {"qa_ui_reader.py": compatibility.READER, **pins}
                    for pins in (compatibility.OFFICIAL_START_DEPENDENCIES,
                                 compatibility.IN_PLACE_STOP_DEPENDENCIES)))


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def _depth(db, run):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='qa_debug_recovery'").fetchone():
        return 0
    row = db.execute("SELECT depth FROM qa_debug_recovery WHERE child=?", (run,)).fetchone()
    return row[0] if row else 0


def _startup_failure(db, row):
    if row["iteration"] != 0 or row["identity_container_id"] is not None or row["cursor"] != 0:
        return False
    result = db.execute("SELECT step FROM panel_start_readiness WHERE run_id=?", (row["run_id"],)).fetchone()
    return (row["state"] == "failed" and result is not None and result[0] == "failed"
            and isinstance(row["detail"], str)
            and any(row["detail"].endswith(" (" + code + ")") for code in START_ERRORS))


def _needs_fresh_start(db, row, depth):
    """Two script-only replacements can return to the same blocked foreground."""
    if (depth != MAX_RECOVERIES or row["state"] != "failed" or row["repeat_count"] <= 0
            or row["iteration"] != row["repeat_count"]):
        return False
    run = row["run_id"]
    for level in range(depth, 0, -1):
        result = db.execute("""SELECT x.parent,r.iteration,r.detail FROM qa_debug_recovery x
            JOIN device_script_runs r ON r.run_id=x.child
            WHERE x.child=? AND x.depth=? AND x.remaining=r.repeat_count
            AND r.host_id=? AND r.device_id=? AND r.instance_id=? AND r.resource_tag=?
            AND r.startup_container_id=? AND r.assigned_apk=? AND r.version=87
            AND r.iteration=r.repeat_count AND r.iteration>0 AND r.desired='run'
            AND r.phase='done' AND r.state='failed'
            AND NOT EXISTS (SELECT 1 FROM panel_start_readiness p WHERE p.run_id=x.child)""",
            (run, level, row["host_id"], row["device_id"], row["instance_id"],
             row["resource_tag"], row["startup_container_id"], row["assigned_apk"])).fetchone()
        if not result:
            return False
        parent, n, detail = result
        if detail != f"Iteration {n} failed; configured attempt count exhausted":
            return False
        last = db.execute("""SELECT level,message FROM device_script_events WHERE run_id=?
            AND iteration=? ORDER BY id DESC LIMIT 2""", (run, n)).fetchall()
        if [tuple(event) for event in last] != [
                ("error", detail), ("output", "QA attempt failed: Connect unavailable in the verified foreground")]:
            return False
        run = parent
    return True


def _missing_attempt(db, row):
    # A worker may finish its last iteration after an earlier EX_TEMPFAIL.
    # This is a cheap hint only. The worker must prove every iteration.
    if not row["repeat_count"] or row["iteration"] != row["repeat_count"]:
        return False
    return db.execute("""SELECT 1 FROM device_script_events WHERE run_id=? AND level='error'
        AND iteration>0 AND iteration<? AND message =
        'Iteration ' || iteration || ' failed (retry requested); next attempt in ' || ? || 's'
        LIMIT 1""", (row["run_id"], row["iteration"], row["interval"])).fetchone() is not None


def _host_source(target):
    # Both modules come from the same signed-off companion. Never send panel
    # script text or import a module by name from an unverified host path.
    proofs = (ROOT / "debug_attempts.py").read_text()
    inspector = (ROOT / "debug_host.py").read_text()
    return f"""
import sys, types
proofs = types.ModuleType("debug_attempts")
sys.modules["debug_attempts"] = proofs
exec(compile({proofs!r}, "<debug_attempts>", "exec"), proofs.__dict__)
scope = {{"__name__": "debug_host"}}
exec(compile({inspector!r}, "<debug_host>", "exec"), scope)
try:
    print(scope["inspect_debug"]({target!r}))
except RuntimeError as exc:
    print("blocked", str(exc))
except Exception as exc:
    print("blocked", type(exc).__name__)
"""


class Recovery:
    def __init__(self, panel, assignment, same_assignment, ds, remote):
        self.panel = panel
        self.assignment = assignment
        self.same_assignment = same_assignment
        self.ds = ds
        self.remote = remote

    def allowed(self, db, row):
        if not (row["is_current"] == row["shared_app"] == 1 and row["desired"] == "run"
                and row["phase"] == "done" and row["state"] in ("failed", "completed")
                and row["repeat_count"] >= 0 and not row["app_test"] and not row["qa_canary"]
                and not row["window_actions"] and row["assigned_apk_size"] == 102_178_562
                and row["version"] == 87
                and re.fullmatch("[a-f0-9]{64}", row["startup_container_id"] or "")):
            return False
        if row["repeat_count"] and not 0 <= row["iteration"] <= row["repeat_count"]:
            return False
        age = datetime.now(timezone.utc) - datetime.fromisoformat(row["updated_at"])
        depth = _depth(db, row["run_id"])
        if (not 0 <= age.total_seconds() <= FRESH_SECONDS
                or depth >= MAX_RECOVERIES and not _needs_fresh_start(db, row, depth)):
            return False
        apk = json.loads(row["assigned_apk"])
        options = json.loads(row["execution_options"])
        if (not isinstance(apk, dict) or not isinstance(options, dict)
                or type(apk.get("id")) is not int or apk["id"] <= 0
                or apk.get("sha256") != DEBUG_APK_SHA256 or options.get("verify_apk") is not True
                or options.get("android_user") not in (None, "0")
                or options.get("package") not in (None, "com.foxivpn.company")):
            return False
        if row["iteration"] == 0:
            return _startup_failure(db, row)
        if row["identity_container_id"] != row["startup_container_id"]:
            return False
        if row["state"] == "completed":
            return _missing_attempt(db, row)
        return debug_terminal(row["detail"], row["iteration"], row["repeat_count"])

    def candidates(self, db):
        revision = self.panel._shared(db)
        if not revision or not revision["enabled"] or hashlib.sha256(
                self.panel.storage.vault.decrypt(revision["source"])).hexdigest() != DEBUG_WORKFLOW:
            return
        rows = db.execute("""SELECT * FROM device_script_runs WHERE is_current=1 AND shared_app=1
            AND desired='run' AND phase='done' AND state IN ('failed','completed')
            AND script_id=? AND version=? AND julianday(updated_at)>=julianday('now')-?/86400.0
            ORDER BY updated_at""", (revision["script_id"], revision["version"], FRESH_SECONDS))
        for row in rows:
            try:
                if self.allowed(db, row) and self.assignment(db, self.panel, row, debug=True):
                    yield dict(row)
            except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError):
                continue

    def current(self, db, prior, pin):
        pair = prior["host_id"], prior["device_id"]
        rows = db.execute("""SELECT * FROM device_script_runs WHERE host_id=? AND device_id=?
            AND is_current=1""", pair).fetchall()
        require(len(rows) == 1 and dict(rows[0]) == prior and self.allowed(db, prior), "assignment_changed")
        require(not db.execute("""SELECT 1 FROM device_script_runs WHERE host_id=? AND device_id=?
            AND phase<>'done'""", pair).fetchone(), "other_run")
        binding = self.assignment(db, self.panel, prior, debug=True)
        require(binding, "binding_changed")
        fingerprint = db.execute("SELECT host_key_fingerprint FROM hosts WHERE id=?", (pair[0],)).fetchone()
        require(pin and fingerprint and fingerprint[0] == pin, "host_changed")
        return binding

    def inspect(self, row, host):
        target = {key: row[key] for key in ("device_id", "run_id", "iteration", "version", "script_id",
            "state", "resource_tag", "instance_id", "detail", "repeat_count", "interval",
            "initial_delay", "timeout", "assigned_apk_size")}
        target.update(container_id=row["identity_container_id"], source_sha=DEBUG_WORKFLOW,
                      assigned_apk=json.loads(row["assigned_apk"]),
                      command_timeout=json.loads(row["execution_options"])["command_timeout"])
        ssh = self.remote.Connection(host, self.panel.storage)
        try:
            with self.panel.storage.connection() as db:
                self.current(db, row, host["host_key_fingerprint"])
            reply = ssh.root(["python3", "-IB", "-"], stdin=_host_source(target).encode(),
                             timeout=165, capture=512)
            require(reply.code == 0, "host_inspection_failed")
            output = reply.stdout.decode().strip()
            if output == "complete":
                return None
            match = re.fullmatch(r"eligible ([0-9]{1,10})", output)
            if not match:
                reason = re.fullmatch(r"blocked (debug_[a-z_]{1,60})", output)
                raise RuntimeError(reason[1] if reason else "no_host_proof")
            return int(match[1])
        finally:
            ssh.close()

    def queue(self, db, prior, remaining, pin):
        db.execute("BEGIN IMMEDIATE")
        revision, device = self.current(db, prior, pin)
        limit = prior["repeat_count"]
        startup = prior["iteration"] == 0
        # A terminal failure never counts as a successful iteration.
        minimum = limit - prior["iteration"] + int(not startup and prior["state"] == "failed")
        require(type(remaining) is int and ((remaining == limit == 0) or
                (0 < remaining <= limit and remaining >= minimum)), "bad_remaining")
        require(not startup or remaining == limit, "bad_start_count")
        require(prior["state"] != "completed" or remaining < limit, "no_completion_proof")
        depth = _depth(db, prior["run_id"]) + 1
        # current() has rechecked both failed runs in this transaction. One
        # final normal Start is allowed. Its child cannot recurse.
        require(depth <= MAX_RECOVERIES + 1, "retry_limit")
        prepare = startup or depth == MAX_RECOVERIES + 1
        assignments = []
        require(self.panel._queue_shared(db, prior["host_id"], [device], revision, explicit=True,
                assignments=assignments, manual_restart=prepare) == 1 and len(assignments) == 1, "not_queued")
        child = assignments[0]["run_id"]
        require(child != prior["run_id"], "duplicate_run")
        # Script defaults are applied by _queue_shared. Override only this
        # unsent replacement inside the transaction, never the saved policy.
        result = db.execute("""UPDATE device_script_runs SET repeat_count=? WHERE run_id=?
            AND phase='new' AND state='queued' AND desired='run' AND iteration=0 AND is_current=1""",
            (remaining, child))
        after = db.execute("SELECT * FROM device_script_runs WHERE run_id=?", (child,)).fetchone()
        require(result.rowcount == 1 and self.same_assignment({**prior, "repeat_count": remaining}, after),
                "options_changed")
        if prepare:
            self.ds.readiness.remember(db, assignments)
        db.execute("""CREATE TABLE IF NOT EXISTS qa_debug_recovery(
            child TEXT PRIMARY KEY, parent TEXT NOT NULL UNIQUE, depth INTEGER NOT NULL,
            remaining INTEGER NOT NULL, created_at TEXT NOT NULL)""")
        db.execute("""INSERT INTO qa_debug_recovery VALUES (?,?,?,?,datetime('now'))""",
                   (child, prior["run_id"], depth, remaining))
        self.ds.event(db, after, "info", f"Automatic QA recovery {depth}: remaining iterations {remaining}")

    def check(self, row, *, preview=False):
        try:
            store = self.panel.storage
            host = store.get_host(row["host_id"], private=True)
            require(host and host["host_key_fingerprint"], "no_host_pin")
            remaining = row["repeat_count"] if row["iteration"] == 0 else self.inspect(row, host)
            if remaining is None:
                return "complete"
            with store.connection() as db:
                self.queue(db, row, remaining, host["host_key_fingerprint"])
                if preview:
                    db.rollback()
            return "debug_preview" if preview else "debug_queued"
        except RuntimeError as exc:
            if re.fullmatch("[a-z_]{1,70}", str(exc)):
                return "debug_deferred " + str(exc)
            return "debug_deferred RuntimeError"
        except Exception as exc:
            return "debug_deferred " + type(exc).__name__
