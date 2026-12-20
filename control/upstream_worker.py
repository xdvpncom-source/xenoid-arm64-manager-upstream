"""Read-only runtime check for the existing Fleet worker on official hosts."""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess


def _official_status(name):
    result = subprocess.run(
        ["/usr/bin/python3", "-IB", "/opt/xenoid-fleet/upstream-run.py", "run", "--instance", name, "--json", "status"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=90, check=False)
    if result.returncode:
        raise ValueError("official_status_failed")
    return json.loads(result.stdout)


def _official_binding(number, config, manager, owned):
    """Bind the host-side check to the *actual* running Android process."""
    from identity_reservations import process_binding
    context = manager.context
    cid = owned.get("Id")
    if (context.instance_name != f"phone-{number}"
            or config.get("instance_id") != context.instance_id
            or config.get("resource_tag") != context.resource_tag
            or config.get("expected_container_id") != cid
            or not isinstance(cid, str) or not re.fullmatch(r"[a-f0-9]{64}", cid)
            or not re.fullmatch(r"[a-f0-9]{32}", config.get("run_id") or "")):
        raise ValueError("official_start_binding_changed")
    return (number, config["run_id"], context.instance_id, context.resource_tag, cid,
            process_binding(owned))


def verify_official_start(folder, config, manager):
    """Consume the fresh status check under the caller's instance lock.

    A runtime check is never a hardware profile observation or a reservation.
    In particular, do not send substitute fields to the native profile ledger.
    """
    from identity_reservations import run_folder
    from qa_graphics import pending, worker_owner
    checked = getattr(manager, "_fleet_start_binding", None)
    manager._fleet_start_binding = None
    if not checked or config.get("identity_reservations") is not True:
        raise ValueError("official_start_proof_missing")
    number = int(Path(folder).name)
    worker_owner(number, config, manager)
    root = run_folder(folder, config["run_id"])
    if root is not None and any(os.path.lexists(root / name) for name in
                                ("observation.json", "active.json")):
        raise ValueError("official_start_pending_legacy_profile")
    owned, _ = manager._owned_container_record(timeout=8)
    if (not owned or (owned.get("State") or {}).get("Running") is not True
            or pending(manager, owned, number)
            or _official_binding(number, config, manager, owned) != checked):
        raise ValueError("official_start_binding_changed")


def worker_boundary(number, config, manager, gate_fd):
    """Keep the original worker, assignment, transaction and container guards."""
    from qa_graphics import pending, worker_owner

    def observe():
        with manager.instance_operation_lock(timeout_seconds=0):
            owned, _ = manager._owned_container_record(timeout=8)
            if (not owned or (owned.get("State") or {}).get("Running") is not True
                    or pending(manager, owned, number)):
                return None
            cid = owned.get("Id")
            if (not isinstance(cid, str) or not re.fullmatch(r"[a-f0-9]{64}", cid)
                    or config.get("expected_container_id", cid) != cid):
                raise ValueError("official_worker_container_changed")
            binding = (_official_binding(number, config, manager, owned)
                       if config.get("identity_reservations") is True else None)
            return cid, binding

    try:
        manager._fleet_start_binding = None
        name = "phone-" + str(number)
        if manager.context.instance_name != name:
            return {"ok": False, "code": "official_worker_instance_changed"}
        worker_owner(number, config, manager)
        try:
            fcntl.flock(gate_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fcntl.flock(gate_fd, fcntl.LOCK_SH)
            return {"ok": True, "deferred": True, "reason": "graphics_boundary_busy"}
        try:
            before = observe()
            if before is None:
                return {"ok": True, "deferred": True, "reason": "recorded_transaction_or_runtime_pending"}
            # The original CLI takes its own instance lock. Never hold it here.
            status = _official_status(name)
            current = status.get("runtimeIdentity") or {}
            if (status.get("ok") is not True or status.get("running") is not True
                    or status.get("containerContractMatches") is not True
                    or status.get("pendingJournalPhase") or status.get("driftReasons")
                    or status.get("recommendedAction") != "no-op"
                    or current.get("instanceId") != manager.context.instance_id
                    or current.get("containerId") != before[0]):
                return {"ok": False, "code": "official_runtime_not_ready"}
            worker_owner(number, config, manager)
            if observe() != before:
                return {"ok": False, "code": "official_worker_runtime_changed"}
            manager._fleet_start_binding = before[1]
            return {"ok": True, "deferred": False, "instance": name}
        finally:
            fcntl.flock(gate_fd, fcntl.LOCK_SH)
    except Exception:
        return {"ok": False, "code": "official_worker_boundary_unproven"}
