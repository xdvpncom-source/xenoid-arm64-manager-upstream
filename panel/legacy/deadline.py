"""Supervise the wall time of repeating shared QA iterations from the controller."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import sys
import time

import controller as c

LIMIT = 360
SCOPE = c.ROOT / "deadline-targets.json"
PACKAGES = {}
PROBE = """
try:
    print(inspect_one(TARGET, inspect_deadline))
except Blocked as exc:
    print("deferred", str(exc))
except Exception as exc:
    print("deferred", type(exc).__name__)
"""


def scope_id(row):
    # A replacement device, script, package, or settings need a new enrollment.
    return hashlib.sha256(json.dumps([row[k] for k in c.SAME], separators=(",", ":")).encode()).hexdigest()


def eligible(row, scope):
    return (c.eligible(row) and row["state"] == "running" and row["phase"] == "tracking"
            and row["iteration"] > 0 and row["timeout"] == row["interval"] == 0
            and scope_id(row) in scope)


def expired(db, row, now):
    run, iteration = row["run_id"], row["iteration"]
    # The panel trims its event window. An older message for this iteration
    # is also a lower bound. The host must still prove the precise start.
    sample = db.execute("""SELECT time FROM device_script_events
        WHERE run_id=? AND iteration=? AND seq IS NOT NULL ORDER BY id LIMIT 1""",
        (run, iteration)).fetchone()
    if sample:
        return (now - datetime.fromisoformat(sample[0])).total_seconds() >= LIMIT
    return (now - datetime.fromisoformat(row["updated_at"])).total_seconds() >= LIMIT


def checked(db, panel, prior, scope):
    rows = db.execute("""SELECT * FROM device_script_runs WHERE host_id=? AND device_id=?
        AND (is_current=1 OR phase!='done')""", (prior["host_id"], prior["device_id"])).fetchall()
    c.need(len(rows) == 1 and eligible(rows[0], scope), "current_changed")
    fresh = rows[0]
    c.need(c.same_assignment(prior, fresh) and prior["run_id"] == fresh["run_id"]
           and prior["iteration"] == fresh["iteration"]
           and ("cursor" not in prior.keys() or prior["cursor"] == fresh["cursor"])
           and expired(db, fresh, datetime.now(timezone.utc)),
           "progressed")
    pair = c.assignment(db, panel, fresh)
    c.need(pair and hashlib.sha256(panel.storage.vault.decrypt(pair[0]["source"])).hexdigest()
           == c.LEGACY_WORKFLOW, "assignment_changed")
    return fresh, pair


def replace(db, panel, prior, scope, event, proof_time):
    """Stop and queue atomically. The panel serializes the stop before dispatch."""
    db.execute("BEGIN IMMEDIATE")
    old, (revision, device) = checked(db, panel, prior, scope)
    c.need(0 <= time.monotonic() - proof_time <= 3, "stale_proof")
    event(db, old, "error", f"Iteration {old['iteration']} exceeded {LIMIT}s. Requesting a fresh attempt.",
          old["iteration"])
    panel._request_stop(db, old)
    c.need(panel._queue_shared(db, old["host_id"], [device], revision, explicit=True) == 1, "not_queued")
    new = db.execute("""SELECT * FROM device_script_runs WHERE host_id=? AND device_id=? AND is_current=1""",
                     (old["host_id"], old["device_id"])).fetchall()
    c.need(len(new) == 1 and c.same_assignment(old, new[0]) and new[0]["run_id"] != old["run_id"]
           and new[0]["phase"] == "new" and new[0]["desired"] == "run", "options_changed")
    event(db, new[0], "warning", f"Resuming after a {LIMIT}s iteration deadline.", 0)


def inspect(remote, panel, row, scope):
    store = panel.storage
    host = store.get_host(row["host_id"], private=True)
    c.need(host and host["host_key_fingerprint"], "no_host_pin")
    target = {k: row[k] for k in ("device_id", "run_id", "iteration", "version", "script_id",
                                   "state", "resource_tag", "instance_id")}
    target.update(container_id=row["identity_container_id"], detail="", source_sha=c.LEGACY_WORKFLOW,
                  seconds=LIMIT, legacy_consent=c.CONSENT, apk=json.loads(row["assigned_apk"]),
                  size=row["assigned_apk_size"], options=json.loads(row["execution_options"]))
    target["runtime_package"] = PACKAGES.get(target["apk"]["sha256"])
    src = "\n".join((c.ROOT / name).read_text() for name in ("host.py", "deadline_host.py"))
    ssh = remote.Connection(host, store)
    try:
        with store.connection() as db:
            checked(db, panel, row, scope)
            pinned = db.execute("SELECT host_key_fingerprint FROM hosts WHERE id=?", (row["host_id"],)).fetchone()
            c.need(pinned and pinned[0] == host["host_key_fingerprint"], "stale_host")
        job = "TARGET=" + repr(target) + "\n" + src + PROBE
        stamp = time.monotonic()
        answer = ssh.root(["python3", "-B", "-"], stdin=job.encode(), timeout=20, capture=240)
        text = answer.stdout.decode().strip()
        c.need(answer.code == 0 and re.fullmatch(r"[a-z_]+( [a-zA-Z_]{1,64})?", text), "invalid_attestation")
        return text, stamp
    finally:
        ssh.close()


def run(panel, remote, event, scope, preview=False):
    now = datetime.now(timezone.utc)
    work, counts = [], [0, 0]
    with panel.storage.connection() as db:
        for row in db.execute("""SELECT * FROM device_script_runs WHERE is_current=1 AND shared_app=1
                AND desired='run' AND repeat_count=0 AND phase='tracking'"""):
            if scope_id(row) not in scope:
                continue
            counts[0] += 1
            if eligible(row, scope):
                counts[1] += 1
                try:
                    if expired(db, row, now):
                        work.append(dict(row))
                except (ValueError, TypeError, OverflowError):
                    print(row["host_id"], row["device_id"], "invalid event time", flush=True)

    def check(row):
        try:
            result, stamp = inspect(remote, panel, row, scope)
            if result == "expired":
                with panel.storage.connection() as db:
                    replace(db, panel, row, scope, event, stamp)
                    if preview:
                        db.rollback()
                result = "preview" if preview else "requeued"
        except Exception as exc:
            why = str(exc) if isinstance(exc, RuntimeError) and re.fullmatch("[a-z_]{1,32}", str(exc)) else type(exc).__name__
            result = "deferred " + why
        print(row["host_id"], row["device_id"], row["iteration"], result, flush=True)

    if preview or work or counts[0] != len(scope):
        print("enrolled", len(scope), "tracking", counts[0], "running", counts[1], "due", len(work), flush=True)
    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(check, work))


def main(preview):
    c.need(os.geteuid() == c.STATE.stat().st_uid != 0, "run_as_panel_user")
    c.need(hashlib.sha256((c.PANEL / "device_scripts.py").read_bytes()).hexdigest() == c.SCRIPT_API, "panel_changed")
    sys.path.insert(0, str(c.PANEL))
    import device_scripts as ds
    import storage
    import remote

    class Existing(storage.Storage):
        def __init__(self):
            self.directory = c.STATE
            self.path = c.STATE / "fleet.sqlite3"
            self.vault = storage.Fernet(self._key())

    class Queue(ds.DeviceScripts):
        def __init__(self):
            self.storage = Existing()

    c.need(not SCOPE.is_symlink() and SCOPE.stat().st_uid == 0 and not SCOPE.stat().st_mode & 0o022, "unsafe_scope")
    settings = json.loads(SCOPE.read_text())
    scope = set(settings["targets"])
    PACKAGES.update(settings["packages"])
    c.need(scope and all(re.fullmatch("[a-f0-9]{64}", s) for s in scope), "invalid_scope")
    run(Queue(), remote, ds.event, scope, preview)


if __name__ == "__main__":
    c.need(sys.argv[1:] in ([], ["--preview"]), "invalid_arguments")
    main(sys.argv[1:] == ["--preview"])

