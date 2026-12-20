"""Read-only runtime check for the existing Fleet worker on official hosts."""
import fcntl
import json
import re
import subprocess


def _official_status(name):
    result = subprocess.run(
        ["/usr/bin/python3", "-IB", "/opt/xenoid-fleet/upstream-run.py", "run", "--instance", name, "--json", "status"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=90, check=False)
    if result.returncode:
        raise ValueError("official_status_failed")
    return json.loads(result.stdout)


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
            return cid

    try:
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
                    or current.get("containerId") != before):
                return {"ok": False, "code": "official_runtime_not_ready"}
            worker_owner(number, config, manager)
            if observe() != before:
                return {"ok": False, "code": "official_worker_runtime_changed"}
            return {"ok": True, "deferred": False, "instance": name}
        finally:
            fcntl.flock(gate_fd, fcntl.LOCK_SH)
    except Exception:
        return {"ok": False, "code": "official_worker_boundary_unproven"}
