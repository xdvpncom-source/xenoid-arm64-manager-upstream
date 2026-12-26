"""Recover eligible QA assignments while retaining panel intent and device ownership."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys

import compatibility
import debug_recovery

ROOT = Path(__file__).resolve().parent
PANEL = Path("/opt/xenoid-fleet-panel/current")
STATE = Path("/var/lib/xenoid-fleet-control")
LEGACY_WORKFLOW = "e061ca0dd00806f88f87afa86363c2469d1f871003b98eac03eb697ffd7b3a0e"
WORKFLOW = "77009c66d29d0c250b95a0804ec2c2063e3bad479cab8fd5050e18d26452d2aa"
CONSENT = "QA attempt failed: RuntimeError: VPN preflight needs an existing Android grant before launch"
NOTICE = "VPN consent required. Check Android authorization for the assigned app before starting a new run."
SCRIPT_API = compatibility.BASE_API
ERRORS = ("identity_location_epoch_unverified", "ui_reader_cleanup_unconfirmed",
          "identity_readback_failed", "Device request cleanup did not finish before shutdown")
SAME = ("script_id", "version", "assigned_apk", "assigned_apk_size", "execution_options", "shared_app",
        "instance_id", "resource_tag", "startup_container_id", "interval", "timeout", "initial_delay",
        "repeat_count", "host_id", "device_id")
IMAGE = "regeneration_preparation_image_change_required"
UNREADABLE = "Waiting for readable Android UI: Android UI inspection failed: stock_dump_no_xml"
FOREGROUND = "QA attempt failed: RuntimeError: App did not return to an unobstructed foreground window | foreground="


def need(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def eligible(row):
    return (row["is_current"] == row["shared_app"] == 1 and row["desired"] == "run"
            and bool(row["assigned_apk"]) and row["repeat_count"] == 0
            and row["startup_container_id"] == row["identity_container_id"]
            and re.fullmatch("[a-f0-9]{64}", row["identity_container_id"] or "") is not None)


def same_assignment(old, new):
    return all(old[k] == new[k] for k in SAME)


def assignment(db, panel, row, *, debug=False):
    revision = panel._shared(db)
    if not (revision and revision["enabled"] and revision["version"] == row["version"]
            and revision["script_id"] == row["script_id"]):
        return None
    digest = hashlib.sha256(panel.storage.vault.decrypt(revision["source"])).hexdigest()
    if digest not in compatibility.WORKFLOWS or debug != (digest == compatibility.DEBUG_WORKFLOW):
        return None
    h = db.execute("SELECT devices,host_key_fingerprint FROM hosts WHERE installed=1 AND id=?",
                   (row["host_id"],)).fetchone()
    if not h or not h["host_key_fingerprint"]:
        return None
    devices = [d for d in json.loads(h["devices"]) if d["id"] == row["device_id"]]
    if len(devices) != 1 or not panel._eligible_runtime(devices[0]):
        return None
    d = devices[0]
    expected = row["startup_container_id"] if debug else row["identity_container_id"]
    if (d["container_id"] != expected
            or any(d[k] != row[k] for k in ("instance_id", "resource_tag"))):
        return None
    return revision, d


def consent_hint(recent, iteration):
    missed = {i for i, message in recent if message == CONSENT}
    return iteration >= 3 and all(i in missed for i in range(iteration - 2, iteration + 1))


def needs_check(recent, iteration, age):
    if consent_hint(recent, iteration):
        return True
    if age >= 300 or sum(i == iteration and IMAGE in m for i, m in recent[:12]) >= 2:
        return True
    # This is a cheap hint only. The device independently checks all three
    # attempts, Android policy, the foreground and the native operation locks.
    return (iteration >= 3 and any(i == iteration and m == UNREADABLE for i, m in recent)
            and any(i == iteration - 1 and m.startswith(FOREGROUND) for i, m in recent))


def within_retry_limit(db, row):
    """Share one rolling limit across all admitted terminal failures."""
    placeholders = ",".join("?" for _ in ERRORS)
    count = db.execute(f"""SELECT count(*) FROM device_script_runs
        WHERE host_id=? AND device_id=? AND state='failed' AND detail IN ({placeholders})
        AND julianday(updated_at)>julianday('now','-1 hour')""",
                       (row["host_id"], row["device_id"], *ERRORS)).fetchone()[0]
    return count <= 2


def candidates(db, panel, *, terminal_only=False):
    for row in db.execute("""SELECT * FROM device_script_runs WHERE is_current=1 AND desired='run'
            AND repeat_count=0 AND shared_app=1 AND state IN ('running','failed') ORDER BY updated_at"""):
        try:
            if not eligible(row):
                continue
            if row["state"] == "failed":
                if row["phase"] != "done" or row["detail"] not in ERRORS:
                    continue
                if not within_retry_limit(db, row):
                    continue
            elif terminal_only or row["phase"] != "tracking":
                continue
            else:
                recent = db.execute("""SELECT iteration,message FROM device_script_events
                           WHERE run_id=? ORDER BY id DESC LIMIT 96""", (row["run_id"],)).fetchall()
                age = datetime.now(timezone.utc) - datetime.fromisoformat(row["updated_at"])
                if not needs_check(recent, row["iteration"], age.total_seconds()):
                    continue
            if assignment(db, panel, row):
                yield dict(row)
        except (ValueError, KeyError, TypeError, IndexError, OverflowError) as fault:
            print(row["host_id"], row["device_id"], "invalid metadata", type(fault).__name__, flush=True)


def requeue(db, panel, prior):
    """Call the panel's own enqueue path inside a checked write transaction."""
    db.execute("BEGIN IMMEDIATE")
    pair = prior["host_id"], prior["device_id"]
    query = "SELECT * FROM device_script_runs WHERE host_id=? AND device_id=? AND is_current=1"
    rows = db.execute(query, pair).fetchall()
    need(len(rows) == 1 and dict(rows[0]) == prior and eligible(prior)
         and prior["phase"] == "done" and prior["state"] == "failed" and prior["detail"] in ERRORS,
         "assignment_changed")
    need(not db.execute("SELECT 1 FROM device_script_runs WHERE host_id=? AND device_id=? AND phase<>'done'",
                        pair).fetchone(), "other_run")
    need(within_retry_limit(db, prior), "retry_limit")
    current = assignment(db, panel, prior)
    need(current, "binding_changed")
    revision, device = current
    need(panel._queue_shared(db, pair[0], [device], revision, explicit=True) == 1, "not_queued")
    after = db.execute(query, pair).fetchall()
    need(len(after) == 1 and same_assignment(prior, after[0]) and after[0]["run_id"] != prior["run_id"]
         and after[0]["desired"] == "run" and after[0]["phase"] == "new", "options_changed")


def hold_for_consent(db, panel, prior, log_event):
    """Keep the original failure, or stop only the proven retrying assignment."""
    db.execute("BEGIN IMMEDIATE")
    rows = db.execute("""SELECT * FROM device_script_runs
        WHERE host_id=? AND device_id=? AND is_current=1""", (prior["host_id"], prior["device_id"])).fetchall()
    need(len(rows) == 1 and dict(rows[0]) == prior and eligible(prior), "assignment_changed")
    revision = assignment(db, panel, prior)
    need(revision and hashlib.sha256(panel.storage.vault.decrypt(revision[0]["source"])).hexdigest()
         == LEGACY_WORKFLOW, "binding_changed")
    if prior["state"] == "running" and prior["phase"] == "tracking":
        panel._request_stop(db, rows[0])
        detail = NOTICE
    else:
        need(prior["state"] == "failed" and prior["phase"] == "done" and prior["detail"] == ERRORS[0],
             "failure_changed")
        # Leave the terminal state and its original error visible. The exact
        # error allowlist also keeps a held run out of future recovery passes.
        detail = prior["detail"] + " | " + NOTICE
    db.execute("UPDATE device_script_runs SET detail=? WHERE run_id=?", (detail, prior["run_id"]))
    log_event(db, rows[0], "warning", NOTICE, prior["iteration"])


def inspect(remote, panel, row, *, cleanup_orphan_app=False):
    store = panel.storage
    target = {k: row[k] for k in ("device_id", "run_id", "iteration", "version", "script_id",
                                  "state", "resource_tag", "instance_id")}
    target.update(container_id=row["identity_container_id"],
                  detail=row["detail"] if row["state"] == "failed" else "",
                  cleanup_orphan_app=cleanup_orphan_app is True)
    source = "\n".join((ROOT / name).read_text() for name in ("play.py", "sleep_token.py", "host.py")) + """
ORPHAN_SOURCE = __ORPHAN_SOURCE__
try:
    print(inspect_one(TARGET, guarded_recover))
except (Blocked, _Rejected) as exc:
    print('blocked', str(exc))
except Exception as exc:
    print('failed', type(exc).__name__)
"""
    source = source.replace('__ORPHAN_SOURCE__', repr((ROOT / 'orphan_app.py').read_text()), 1)
    host = store.get_host(row["host_id"], private=True)
    need(host and host["host_key_fingerprint"], "no_host_pin")
    # Rows may have waited in the pool. Recheck intent after connecting too.
    def current():
        with store.connection() as db:
            fresh = db.execute("SELECT * FROM device_script_runs WHERE run_id=?", (row["run_id"],)).fetchone()
            need(fresh and eligible(fresh) and same_assignment(row, fresh)
                 and all(fresh[k] == row[k] for k in ("iteration", "state", "phase", "detail")), "stale_assignment")
            revision = assignment(db, panel, fresh)
            need(revision, "stale_assignment")
            target["source_sha"] = hashlib.sha256(store.vault.decrypt(revision[0]["source"])).hexdigest()
            target["legacy_consent"] = CONSENT if target["source_sha"] == LEGACY_WORKFLOW else None
            if row["state"] == "running":
                recent = db.execute("""SELECT iteration,message FROM device_script_events
                        WHERE run_id=? ORDER BY id DESC LIMIT 96""", (row["run_id"],)).fetchall()
                target["consent_only"] = consent_hint(recent, row["iteration"])
            pinned = db.execute("SELECT host_key_fingerprint FROM hosts WHERE id=?", (row["host_id"],)).fetchone()
            need(pinned and pinned[0] == host["host_key_fingerprint"], "stale_host")
    current()
    ssh = remote.Connection(host, store)
    try:
        current()
        job = "TARGET=" + repr(target) + "\n" + source
        result = ssh.root(["python3", "-B", "-"], stdin=job.encode(), timeout=680, capture=512)
        need(result.code == 0, "host_check_failed")
        answer = result.stdout.decode().strip()
        need(re.fullmatch(r"[a-zA-Z_]{1,32}( [a-zA-Z_]{1,64})?", answer), "bad_reply")
        return answer
    finally:
        ssh.close()


def main(preview=False, terminal_only=False):
    need(os.geteuid() == STATE.stat().st_uid != 0, "run_as_panel_user")
    verified = compatibility.validate_panel(PANEL)
    sys.path.insert(0, str(PANEL))
    import device_scripts as ds
    import storage
    import remote

    class Existing(storage.Storage):
        # The regular constructors own startup migration and job reconciliation.
        def __init__(self):
            self.directory = STATE
            self.path = STATE / "fleet.sqlite3"
            self.vault = storage.Fernet(self._key())

    class Queue(ds.DeviceScripts):
        def __init__(self):
            self.storage = Existing()

    panel = Queue()
    debug = debug_recovery.Recovery(panel, assignment, same_assignment, ds, remote)
    with panel.storage.connection() as db:
        work = list(candidates(db, panel, terminal_only=terminal_only or preview))
        finite = list(debug.candidates(db)) if debug_recovery.supported(verified) else []

    def check(row):
        try:
            result = inspect(remote, panel, row, cleanup_orphan_app=not preview)
            if result == "consent_required":
                if preview:
                    result = "preview consent_required"
                else:
                    with panel.storage.connection() as db:
                        hold_for_consent(db, panel, row, ds.event)
                    result = "held consent_required"
            elif result == "eligible":
                with panel.storage.connection() as db:
                    requeue(db, panel, row)
                    if preview:
                        db.rollback()
                result = "preview" if preview else "queued"
        except Exception as exc:
            result = "deferred " + type(exc).__name__
        print(row["host_id"], row["device_id"], result, flush=True)

    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(check, work))
        for row, result in zip(finite, pool.map(lambda row: debug.check(row, preview=preview), finite)):
            print(row["host_id"], row["device_id"], result, flush=True)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preview", action="store_true", help="check terminal runs and roll back queue writes")
    parser.add_argument("--terminal-only", action="store_true")
    args = parser.parse_args()
    main(args.preview, args.terminal_only)
