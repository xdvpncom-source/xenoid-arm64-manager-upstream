"""One panel-requested health check. Executed over the panel's pinned SSH transport."""
import contextlib
import fcntl
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import threading
import time

SCRIPTS = Path("/opt/xenoid-fleet/panel-scripts")
LOCATION = "identity_location_epoch_unverified"
READER = "ui_reader_cleanup_unconfirmed"
READBACK = "identity_readback_failed"
REQUEST_CLEANUP = "Device request cleanup did not finish before shutdown"
ORPHAN_WORKFLOW = "b74af34aabae15ce56a9223788972b2db7258db28d0fbdae058a52e5de731c2a"
ORPHAN_SOURCE_SHA = "6b16ad3d0ee0a44a1dc6dc25caa16cff87f5cdbc35e027765d708a324df22e66"
APP_DEADLINE = ("output", "QA attempt failed: app deadline reached after 300s")
READER_WAIT = ("warning", "Waiting for native ownership before UI reader cleanup")
ASSIGNED_PREVIOUS_WORKFLOW = "e8dc85d1017116548f3af2e5547de75e4f4921dd546486a5a62bbd5c64d048ef"
ASSIGNED_BOUNDED_PREVIOUS_WORKFLOW = "7035cd2fb32ab9989dff72f42d2ca89f5036d9b8ae4a8d50783dfaa0b75649fa"
ASSIGNED_READER_PREVIOUS_WORKFLOW = "61c154df27302c62868f12752e92dba53afd1a75dead89caa68d57bf1d3c2c21"
ASSIGNED_PRECONNECT_PREVIOUS_WORKFLOW = "8536262fbf0228025711f28ee09b41d9da1b9fe496f5acf05989b1b788f49e0f"
ASSIGNED_INITIAL_READER_PREVIOUS_WORKFLOW = "2a17ffd5218dd6f4bdd989a3beffd981266d2116baa4681c31e943eccf111056"
ASSIGNED_CONNECT_PREVIOUS_WORKFLOW = "4b23c198dbde36f9467f0546d4f8dda09f4e0f85f988d3b923aeaeaa9c864ce3"
ASSIGNED_WORKFLOW = "fd45292b7012e15063593aaf59aa887ca9876c7f1311a5012b92a8ecd7158b02"
ASSIGNED_PERMISSION_WORKFLOW = "27b08361c098a227d6abe2339aade5c9121dd2456869c35b5103c62e66a137cd"
ASSIGNED_WORKFLOWS = {ASSIGNED_PREVIOUS_WORKFLOW: "previous",
                      ASSIGNED_BOUNDED_PREVIOUS_WORKFLOW: "bounded300",
                      ASSIGNED_READER_PREVIOUS_WORKFLOW: "bounded300",
                      ASSIGNED_PRECONNECT_PREVIOUS_WORKFLOW: "bounded300",
                      ASSIGNED_INITIAL_READER_PREVIOUS_WORKFLOW: "bounded300",
                      ASSIGNED_CONNECT_PREVIOUS_WORKFLOW: "bounded300", ASSIGNED_WORKFLOW: "bounded300",
                      ASSIGNED_PERMISSION_WORKFLOW: "bounded300"}
ASSIGNED_PREVIOUS_DEADLINE = ("output", "QA attempt failed: app deadline reached after 360s")
ASSIGNED_RETRY_COOLDOWN = ("output", "Retry cooldown within the original attempt deadline")
ASSIGNED_READ_FAILURES = (
    ("output", "QA attempt failed: active window read could not be verified"),
    ("output", "QA attempt failed: assigned application identity read unavailable"),
)
ASSIGNED_RETRY_READY = ("output", "QA retry ready after bounded round cleanup")
ASSIGNED_COMPLETED = ("output", "QA round handoff: completed")
ASSIGNED_CLEANUP_STATUS = tuple(("output", "QA retry cleanup status: " + status)
                               for status in ("closed", "unconfirmed", "unverified", "budget"))
PINS = {
    "script_host.py": ("73a1446e4eebd591de9d5103ffc62428a0715248322367e104cb69a97690a356",
                       "e6e3980c8d91179b0c10fcb3caf6f9629d531e1d7100b81c7eced5f6b7ddad6f"),
    "qa_ui_reader.py": ("e88c59ad3555aaadb28c061e2eb8d486c3ba3a4d5a108a3a4842eb5dba07354e",),
    "identity_reservations.py": ("23df019e4699d8687401858bf38f4629794637bcc84fb46697f1f6c8d71e7bf3",
                                 "dbb5349342a3a886bfe4528c565f1f210195815961f13b2d1a301bd8a95d3f8e"),
}
# Reviewed official Android bundle. Recovery uses its unchanged worker/reader
# ownership and readback methods; it never starts the changed embedded reader JAR.
# This is one complete bundle, not independently mixable additional file pins.
OFFICIAL_PINS = {
    "script_host.py": "b220ebf4e754f3dcae3cf9d3349ac9a8d050434eae8a28e99a8fff06dd7c56fa",
    "qa_ui_reader.py": "1e8637dc5cfdbff9d61fa6af96ad2843012d4a82b7fabf0314e71f209d0ed8c2",
    "identity_reservations.py": "b4b0944680183267e7568730c5f4feb755d538eddaf2ab37b60d56cc00ec2011",
    "script_runtime.py": "81ff66240a912dfbaa65b295e4a2c99dfa4603764a2e8d6102f8e5127825099a",
}
FORWARD_PRIMITIVES = {
    # The old forward method is identified but is NEVER called: it can rebind.
    "forward_daemon_port": "e04ca9881a0f567636bd88c6ded7c16416f2294c41320c976847c1b10ffa967e",
    "adb": "7f35cf1969d36d56167dafbda5ba273a7338ef238983936d2a3b322a2a9a8e4d",
    "_owned_container_record": "27d8679b204a5d636ba196b0ba771c5e203fad4e3674224eeb74cf1306e0dd71",
    "docker_exec": "b2a5ad603133a0be33afc4ca4496ed311d42eb77e33ac0e5aa9171fcde843de1",
    "instance_operation_lock": "fee5d2c6cfde478db8393456a43485c9fa0d18f62b7c9aabf1f9f546130ee0dc",
    "ensure_adb_tunnel": "83f740ed8c49b7716258f1d851d76776cb19d2494617eb6a2d8cee41b6ecfd89",
    "_owned_container": "de3df7a1bd8c57e8c1befbc473be10fcbc4d650c6fa71ff2747739979923dac6",
    "ensure_instance_lease": "c8084abe6153e201b6e42f4beb5e3eaad5c7c9c5d00af83c48201a61ee1839a4",
}
FORWARD_LEASE_SOURCE = "129d81701269502f6ddafc74621b9fed3e0ccb6a37f9858c1d345c8fd9f28318"
FORWARD_TARGET_SOURCE = "a6d0fac49f8d04afb7512801b9eee578ca406c59852a1d5fa23d3c4822068972"


class Blocked(Exception):
    pass


def require(value, reason):
    if not value:
        raise Blocked(reason)


def retry_tail(events, mode, *, allow_completed=True):
    """Recognize only a reviewed source's actual non-license retry branch."""
    events = list(events)
    while events[:1] == [READER_WAIT]:
        events.pop(0)
    if mode == "previous":
        return (events[:1] == [ASSIGNED_PREVIOUS_DEADLINE] or
                len(events) >= 2 and events[0] == ASSIGNED_RETRY_COOLDOWN
                and events[1] in ASSIGNED_READ_FAILURES)
    if mode == "bounded300":
        return (allow_completed and events[:1] == [ASSIGNED_COMPLETED] or
                len(events) >= 2 and events[0] == ASSIGNED_RETRY_READY
                and events[1] in ASSIGNED_CLEANUP_STATUS)
    return events[:1] == [APP_DEADLINE]


def workflow_mode(config):
    source = config.get("source")
    return ASSIGNED_WORKFLOWS.get(hashlib.sha256(source.encode()).hexdigest()) if isinstance(source, str) else None


def check_event(db, row, detail):
    run, state, iteration, _ = row
    # A cleanup exception can replace the sandbox's original return code. Never
    # turn a retained explicit block/license exit into an automatic retry.
    blocked = db.execute("""SELECT 1 FROM events WHERE run_id=? AND
        (message LIKE 'QA blocked:%' OR message LIKE 'Iteration % exited with status 78 %') LIMIT 1""",
        (run,)).fetchone()
    require(not blocked, "nonretryable_exit")
    config = json.loads(row[3])
    mode = workflow_mode(config)
    limit = 64 if mode else 3
    events = db.execute("SELECT level,message FROM events WHERE run_id=? AND iteration=? ORDER BY seq DESC LIMIT ?",
                        (run, iteration, limit)).fetchall()
    require(state == "failed" and events and events[0] == ("error", detail), "different_failure")
    if detail in (LOCATION, READBACK):
        require(events[1:] == [("info", f"Iteration {iteration} started")], "app_work_possible")
        if detail == READBACK:
            # Only the pre-app failure immediately following a timed-out attempt.
            # The worker may log ownership waits while draining the UI reader.
            require(iteration >= 2, "not_retry_exit")
            prior = db.execute("""SELECT level,message FROM events WHERE run_id=? AND iteration=?
                               ORDER BY seq DESC LIMIT 16""", (run, iteration - 1)).fetchall()
            interval = config.get("interval") if mode else 0
            require(type(interval) is int and interval >= 0, "invalid_retry_interval")
            retry = ("error", f"Iteration {iteration - 1} failed (retry requested); next attempt in {interval}s")
            require(prior and prior[0] == retry, "not_retry_exit")
            if mode:
                require(retry_tail(prior[1:], mode, allow_completed=False), "not_retry_exit")
            else:
                first = next((event for event in prior[1:] if event != READER_WAIT), None)
                require(first == APP_DEADLINE, "not_retry_exit")
    else:
        require(detail in (READER, REQUEST_CLEANUP), "not_retry_exit")
        require(retry_tail(events[1:], mode) if mode else events[1:2] == [APP_DEADLINE], "not_retry_exit")


def consent_blocked(db, row, message, detail):
    """Require the exact preflight failure from this pinned run, before app work."""
    run, state, iteration, _ = row
    if not message or state not in ("running", "failed"):
        return False
    if state == "running":
        if iteration < 3 or detail:
            return False
        first, last = iteration - 2, iteration
    else:
        # A location failure can mask an earlier failed preflight.
        if iteration < 2 or detail != LOCATION:
            return False
        first = last = iteration - 1
    rows = db.execute("""SELECT iteration,level,message FROM events WHERE run_id=?
        AND iteration BETWEEN ? AND ? ORDER BY seq DESC LIMIT 48""", (run, first, last)).fetchall()
    for i in range(first, last + 1):
        events = [(level, text) for n, level, text in rows if n == i]
        if i != iteration:
            if not events or events.pop(0) != ("error", f"Iteration {i} failed (retry requested); next attempt in 0s"):
                return False
        if events[:2] != [("output", "Retry requested after 15s. This attempt is not successful"),
                          ("output", message)]:
            return False
    if state == "running":
        fresh = db.execute("""SELECT (julianday('now') - julianday(time)) * 86400, message
            FROM events WHERE run_id=? ORDER BY seq DESC LIMIT 1""", (run,)).fetchone()
        if not fresh or fresh[0] is None or not 0 <= fresh[0] < 12 or fresh[1] != events[0][1]:
            return False
    return True


def check_readers(manager, owned):
    # No signal or deletion is authorized here. Even an unknown or half-started
    # shell referencing a reader workspace must block a replacement.
    import qa_ui_reader as ui
    probe = ui.PersistentUiReader(manager, owned["Id"], None, None, threading.Event(), defer_start=True)
    pid = owned["State"]["Pid"]
    probe.pidns = os.readlink(f"/proc/{pid}/ns/pid")
    require(re.fullmatch(r"pid:\[[0-9]+\]", probe.pidns), "bad_namespace")
    probe._cleanup_deadline = time.monotonic() + 10
    for process in probe._guest_processes(cleanup=True):
        require(not any(ui.MAIN_CLASS.encode() in arg or b"/data/local/tmp/xenoid-ui-reader-" in arg
                        for arg in process["cmdline"]), "reader_live")


def cleanup_orphan(h, identity, db, folder, d, row, config, detail, manager, verify, enabled):
    # Pending receipts/journals are rejected by verify before loading this
    # optional helper. Original pre-owner/native GEN handoffs never enter it.
    if not enabled or detail != LOCATION or hashlib.sha256(config['source'].encode()).hexdigest() != ORPHAN_WORKFLOW:
        return None
    verify()
    require(hashlib.sha256(ORPHAN_SOURCE.encode()).hexdigest() == ORPHAN_SOURCE_SHA, 'orphan_helper_changed')
    module = {'__name__': '_terminal_orphan_app'}
    exec(compile(ORPHAN_SOURCE, '<terminal-orphan-app>', 'exec'), module)
    try:
        return module['cleanup'](h, identity, db, folder, d, row, config, manager, verify)
    except module['RetainedIdentityRefused'] as error:
        raise Blocked(str(error)) from None


def observe_assigned_reader(identity, manager):
    """Fresh official-runtime read; serial/hostname may be known absent.

    This is used only for a source-pinned assigned reader-cleanup failure on the
    exact official helper bundle. All other fields and native location proofs
    retain the original observer's requirements. Nothing is published or fixed.
    """
    first, _ = manager._owned_container_record(timeout=5)
    require(first and first.get("State", {}).get("Running") is True, "identity_runtime_not_running")
    physical = identity.process_binding(first)
    result = manager.docker_exec(["sh", "-c", "set -e\n" + identity.READ_IDENTITY], timeout=30)
    require(result.get("ok") is True, "identity_readback_failed")
    lines = result.get("stdout", "").splitlines()
    require(len(lines) == 13 and all(value for index, value in enumerate(lines) if index not in (1, 6)),
            "identity_readback_incomplete")
    keys = ("android_id", "serial", "imei", "imeisv", "boot_id", "bluetooth_address", "hostname",
            "device_name", "statfs_fsid", "drm_device_unique_id")
    values = dict(zip(keys, lines[:10]))
    values["bluetooth_address"] = values["bluetooth_address"].upper()
    location = identity.read_location(manager)
    values.update({key: location["profile"]["sim"][key] for key in ("imsi", "iccid", "msisdn")})
    last, _ = manager._owned_container_record(timeout=5)
    require(last and last.get("Id") == first.get("Id") and last.get("State", {}).get("Pid") == first.get("State", {}).get("Pid")
            and last.get("State", {}).get("Running") is True, "identity_runtime_changed")
    require(identity.process_binding(last) == physical, "identity_process_binding_changed")
    presence = {"serial": bool(lines[1]), "hostname": bool(lines[6])}
    return values, dict(zip(("model", "device", "fingerprint"), lines[10:])), presence


def verify_forward_primitives(manager):
    for name, pin in FORWARD_PRIMITIVES.items():
        require(hashlib.sha256(inspect.getsource(getattr(manager, name)).encode()).hexdigest() == pin,
                "forward_native_api_changed")
    target = inspect.getattr_static(type(manager), "adb_target")
    require(isinstance(target, property) and hashlib.sha256(inspect.getsource(target.fget).encode()).hexdigest()
            == FORWARD_TARGET_SOURCE, "forward_native_api_changed")
    require(hashlib.sha256(inspect.getsource(type(manager.lease)).encode()).hexdigest() == FORWARD_LEASE_SOURCE
            and getattr(type(manager.lease), "__dataclass_params__").frozen is True, "forward_native_api_changed")
    # The reviewed SDK's local path does not spawn or persist an SSH tunnel.
    # Remote Docker contexts would have additional side effects; exclude them.
    endpoint = manager.docker_endpoint_host()
    configured = (manager.cfg.docker_context or "").strip()
    require((not endpoint and not configured) or
            isinstance(endpoint, str) and endpoint.startswith("unix://"), "forward_remote_context")


def forward_runtime(manager, config, timeout=5):
    owned, _ = manager._owned_container_record(timeout=timeout)
    state = owned.get("State", {}) if isinstance(owned, dict) else {}
    require(owned and owned.get("Id") == config["expected_container_id"] and state.get("Running") is True
            and type(state.get("Pid")) is int and state["Pid"] > 0
            and isinstance(state.get("StartedAt"), str) and state["StartedAt"], "forward_runtime_changed")
    labels = owned.get("Config", {}).get("Labels", {})
    require(labels.get("dev.xenoid.instance_id") == config["instance_id"]
            and labels.get("dev.xenoid.resource_tag") == config["resource_tag"], "forward_runtime_changed")
    return owned["Id"], state["Pid"], state["StartedAt"]


def forward_ports(manager):
    local, remote = manager.lease.host_daemon_port, manager.lease.android_daemon_port
    require(all(type(port) is int and 0 < port < 65536 for port in (local, remote)), "forward_lease_invalid")
    require(isinstance(manager.adb_target, str) and manager.adb_target, "forward_lease_invalid")
    return local, remote


def forward_adb_binding(manager):
    port, target = manager.lease.host_adb_port, manager.adb_target
    require(type(port) is int and 0 < port < 65536 and target == "127.0.0.1:" + str(port),
            "forward_lease_invalid")
    return target, port


def host_listener(port, timeout=5):
    result = subprocess.run(["ss", "-H", "-ltn"], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    require(result.returncode == 0 and len(result.stdout) <= 1024 * 1024, "forward_listener_unavailable")
    rows = [line.split() for line in result.stdout.decode().splitlines() if line.strip()]
    require(all(len(row) >= 5 and row[3].rpartition(":")[2].isdigit() for row in rows), "forward_listener_unavailable")
    return any(row[3].rpartition(":")[2] == str(port) for row in rows)


def forward_mapping(manager, ports, timeout=5, *, expected_target=None):
    result = manager.adb(["forward", "--list"], timeout=timeout)
    require(isinstance(result, dict) and result.get("ok") is True, "forward_list_unavailable")
    text = result.get("stdout")
    require(isinstance(text, str) and len(text) <= 1024 * 1024, "forward_list_unavailable")
    rows = [line.split() for line in text.splitlines() if line.strip()]
    require(all(len(row) == 3 for row in rows), "forward_table_invalid")
    selected = [row for row in rows if row[1] == "tcp:" + str(ports[0])]
    if not selected:
        return "absent"
    target = manager.adb_target if expected_target is None else expected_target
    require(selected == [[target, "tcp:" + str(ports[0]), "tcp:" + str(ports[1])]],
            "forward_conflict")
    return "matching"


def guest_daemon_listener(manager, port):
    result = manager.docker_exec(["sh", "-c", "pidof dev.xenoid.daemon; cat /proc/net/tcp /proc/net/tcp6"], timeout=8)
    require(isinstance(result, dict) and result.get("ok") is True, "forward_guest_unavailable")
    text = result.get("stdout")
    require(isinstance(text, str) and len(text) <= 1024 * 1024, "forward_guest_unavailable")
    lines = text.splitlines()
    pids = lines[0].split() if lines else []
    require(len(pids) == 1 and pids[0].isdigit() and int(pids[0]) > 0, "forward_guest_daemon_missing")
    rows = [line.split() for line in lines[1:] if line.strip() and "local_address" not in line]
    require(rows and all(len(row) >= 4 and ":" in row[1] for row in rows), "forward_guest_unavailable")
    require(any(row[1].rpartition(":")[2].upper() == format(port, "04X") and row[3] == "0A" for row in rows),
            "forward_guest_listener_missing")


def claim_forward(folder, row, config, runtime, ports, *, adb_binding=None):
    """Consume one write attempt durably, including lost/ambiguous replies."""
    descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        require(info.st_uid == 0 and not info.st_mode & 0o022, "forward_claim_directory_untrusted")
        name = ".assigned-reader-forward-" + hashlib.sha256(row[0].encode()).hexdigest() + ".json"
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=descriptor)
        except FileExistsError:
            raise Blocked("forward_already_attempted") from None
        try:
            document = {"schema": "dev.xenoid.assigned-reader-forward/v1", "run_id": row[0],
                "source_sha256": hashlib.sha256(config["source"].encode()).hexdigest(),
                "runtime": list(runtime), "ports": list(ports), "adb_binding": adb_binding,
                "decision": "attempt_consumed"}
            with os.fdopen(fd, "w") as stream:
                info = os.fstat(stream.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                        and stat.S_IMODE(info.st_mode) == 0o600, "forward_claim_untrusted")
                json.dump(document, stream, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.fsync(descriptor)
    finally:
        os.close(descriptor)


def restore_missing_forward(manager, identity, db, folder, row, config, verify):
    """Narrow compatibility adapter for the identified old native primitives.

    The old forward_daemon_port rebinds, so this adapter never calls it. It uses
    the same native ADB transport with --no-rebind and checks the exact owner on
    both sides of every command, matching the newer native method's fences.
    """
    verify_forward_primitives(manager)
    original, ports = forward_runtime(manager, config), forward_ports(manager)
    lease, adb_binding = manager.lease, forward_adb_binding(manager)

    def owner():
        require(forward_runtime(manager, config) == original and forward_ports(manager) == ports
                and manager.lease is lease and forward_adb_binding(manager) == adb_binding,
                "forward_runtime_changed")
        verify()

    owner()
    mapping = forward_mapping(manager, ports, expected_target=adb_binding[0])
    listening = host_listener(ports[0])
    owner()
    if mapping == "matching":
        require(listening, "forward_listener_unavailable")
        return
    require(not listening, "forward_listener_conflict")
    guest_daemon_listener(manager, ports[1])
    owner()
    identity._terminal_worker(folder)
    check_event(db, row, READER)
    require(forward_mapping(manager, ports, expected_target=adb_binding[0]) == "absent"
            and not host_listener(ports[0]), "forward_state_changed")
    guest_daemon_listener(manager, ports[1])
    owner()
    claim_forward(folder, row, config, original, ports, adb_binding=adb_binding)
    deadline = time.monotonic() + 15
    def remaining():
        value = min(5, deadline - time.monotonic())
        require(value > 0, "forward_timeout")
        return value
    def bounded_owner():
        require(forward_runtime(manager, config, timeout=remaining()) == original
                and forward_ports(manager) == ports and manager.lease is lease
                and forward_adb_binding(manager) == adb_binding, "forward_runtime_changed")
        remaining()
    bounded_owner()
    # No retry: a failure or unknown response leaves the consumed claim intact.
    result = manager.adb(["forward", "--no-rebind", "tcp:" + str(ports[0]), "tcp:" + str(ports[1])], timeout=remaining())
    require(isinstance(result, dict), "forward_result_unconfirmed")
    bounded_owner()
    require(forward_mapping(manager, ports, timeout=remaining(), expected_target=adb_binding[0]) == "matching"
            and host_listener(ports[0], timeout=remaining()), "forward_result_unconfirmed")
    bounded_owner()


def prove_idle(h, identity, db, folder, d, row, config, detail, *, cleanup_enabled=False,
               official_helpers=False, repair_forward=False):
    from qa_resource_runtime import pending_profile
    check_event(db, row, detail)
    identity._terminal_worker(folder)
    manager = h.trusted_device(d, config)
    with manager.instance_operation_lock(timeout_seconds=8):
        def ownership():
            require(db.execute("SELECT id,state,iteration,config FROM runs WHERE current=1").fetchall() == [row],
                    "run_changed")
            require(not db.execute("SELECT 1 FROM regeneration_receipts WHERE json_extract(document, '$.status') IS NOT 'committed'").fetchone(),
                    "receipt_pending")
            require(manager._observe_pending_operations() == {"regeneration": None, "convergence": None}
                    and manager._pending_proxy_restore is None, "native_pending")
            owned, _ = manager._owned_container_record(timeout=5)
            require(owned and owned["Id"] == config["expected_container_id"] and owned["State"]["Running"] is True
                    and not pending_profile(manager, owned), "owner_changed")
            bound = identity.process_binding(owned)
            root = identity.run_folder(folder, row[0])
            if root and os.path.lexists(root / "active.json"):
                active, req = identity.active_request(root, row[0])
                ack = identity._recovery_ack((root / active["path"]).with_suffix(".ack.json"), req)
                require(ack and ack["decision"] == "finalized", "reservation_pending")
            if detail in (READER, REQUEST_CLEANUP, READBACK):
                check_readers(manager, owned)
            return bound

        expected = cleanup_orphan(h, identity, db, folder, d, row, config, detail,
                                  manager, ownership, cleanup_enabled)
        if repair_forward and official_helpers and detail == READER and workflow_mode(config):
            restore_missing_forward(manager, identity, db, folder, row, config, ownership)

        def witness():
            bound = ownership()
            # Authenticated live read with exact stored digest, epoch, radio
            # payload and process proofs. Do not copy or synthesize an observation.
            if official_helpers and detail == READER and workflow_mode(config):
                observed = observe_assigned_reader(identity, manager)
            else:
                observed = identity.observe(manager)
            require(expected is None or observed == expected, 'orphan_live_identity_changed')
            return bound, observed

        first = witness()
        time.sleep(1)
        require(first == witness(), "unstable_readback")
        identity._terminal_worker(folder)
        # A worker may have finished emitting its terminal messages while the
        # first ownership proof was being obtained. Re-read the exact history
        # after proving it gone so a late license/block cannot be hidden.
        check_event(db, row, detail)
    return "eligible"


def guarded_recover(h, db, folder, d, row, config, admission):
    handler = recover if _pending(db) else recover_sleep
    return handler(h, db, folder, d, row, config, admission)


def _validate_helpers_without_worker_input():
    actual = {}
    for name in PINS:
        path = SCRIPTS / name
        require(not path.is_symlink() and path.stat().st_uid == 0 and not path.stat().st_mode & 0o022,
                "helper_changed")
        actual[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    if all(actual[name] in expected for name, expected in PINS.items()):
        return "legacy"
    require(all(actual[name] == OFFICIAL_PINS[name] for name in PINS), "helper_changed")
    for name in OFFICIAL_PINS.keys() - PINS.keys():
        path = SCRIPTS / name
        require(not path.is_symlink() and path.stat().st_uid == 0 and not path.stat().st_mode & 0o022
                and hashlib.sha256(path.read_bytes()).hexdigest() == OFFICIAL_PINS[name], "helper_changed")
    return "official"


WORKER_INPUT_BUNDLES = [({'script_host.py': '6fa00885541754aa40808ba65b9901f90f3c2e9c2482921a2cb2edc8018ea43c', 'identity_reservations.py': 'dbb5349342a3a886bfe4528c565f1f210195815961f13b2d1a301bd8a95d3f8e', 'qa_ui_reader.py': 'e88c59ad3555aaadb28c061e2eb8d486c3ba3a4d5a108a3a4842eb5dba07354e', 'qa_resource_runtime.py': 'b00078798f85f54c9935bf0f9acc4be2a371e1e0f1285ed0a7e60c19d849f7b7', 'script_runtime.py': '81ff66240a912dfbaa65b295e4a2c99dfa4603764a2e8d6102f8e5127825099a', 'worker_input.py': 'f5c1c5d26c42f300ac49653e1a6befae93a043604fb8c15a9350fecca50804bd', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}, 'legacy'), ({'script_host.py': '7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a', 'identity_reservations.py': 'b4b0944680183267e7568730c5f4feb755d538eddaf2ab37b60d56cc00ec2011', 'qa_ui_reader.py': '1e8637dc5cfdbff9d61fa6af96ad2843012d4a82b7fabf0314e71f209d0ed8c2', 'qa_resource_runtime.py': '46b04f40c06dbedaf138cb3593c7f1403fe506e5b291bb86aeb9e968f67bd5dd', 'script_runtime.py': '81ff66240a912dfbaa65b295e4a2c99dfa4603764a2e8d6102f8e5127825099a', 'worker_input.py': 'f5c1c5d26c42f300ac49653e1a6befae93a043604fb8c15a9350fecca50804bd', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}, 'official')]

# Full SDK81ff/F5/be bundle plus the reviewed generic worker and helpers.
STALE_SYSTEM_CLOSE_BUNDLE = {'script_host.py': 'ad1d350db6d6c1309dc1695d18b5ca5507bd332270407817d9bf393ded415d6e', 'identity_reservations.py': 'b4b0944680183267e7568730c5f4feb755d538eddaf2ab37b60d56cc00ec2011', 'qa_ui_reader.py': '1e8637dc5cfdbff9d61fa6af96ad2843012d4a82b7fabf0314e71f209d0ed8c2', 'qa_resource_runtime.py': '46b04f40c06dbedaf138cb3593c7f1403fe506e5b291bb86aeb9e968f67bd5dd', 'script_runtime.py': '81ff66240a912dfbaa65b295e4a2c99dfa4603764a2e8d6102f8e5127825099a', 'worker_input.py': 'f5c1c5d26c42f300ac49653e1a6befae93a043604fb8c15a9350fecca50804bd', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733', 'system_contract.py': '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4', 'system_anr_close.py': '0b95a3c7d4efa36a84853a5263c274edd25d6489818600191173388ce488dbc9'}
WORKER_INPUT_BUNDLES.append((STALE_SYSTEM_CLOSE_BUNDLE, 'official'))

# Composed boot-input helper plus generic recovery; previous bundles retained.
STALE_SYSTEM_CLOSE_COMPOSED_BUNDLE = {'script_host.py': '78a727ee99ed6f4545709d0b51f341cbf1fe6e283be272556cd2c8552838c550', 'identity_reservations.py': 'b4b0944680183267e7568730c5f4feb755d538eddaf2ab37b60d56cc00ec2011', 'qa_ui_reader.py': '1e8637dc5cfdbff9d61fa6af96ad2843012d4a82b7fabf0314e71f209d0ed8c2', 'qa_resource_runtime.py': '46b04f40c06dbedaf138cb3593c7f1403fe506e5b291bb86aeb9e968f67bd5dd', 'script_runtime.py': '81ff66240a912dfbaa65b295e4a2c99dfa4603764a2e8d6102f8e5127825099a', 'worker_input.py': '4b88ca605e5d4e996ba08af343d915043873e2b1a9bdba8909e59dc63e65545f', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733', 'system_contract.py': '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4', 'system_anr_close.py': '0b95a3c7d4efa36a84853a5263c274edd25d6489818600191173388ce488dbc9'}
WORKER_INPUT_BUNDLES.append((STALE_SYSTEM_CLOSE_COMPOSED_BUNDLE, 'official'))

# Next complete bundle; every earlier host bundle is retained.
ORPHAN_PERMISSION_BUNDLE = {'script_host.py': '2c144dc081e4e2c07caf3d175fd5274211d7e6bc6a6a42e6d930d43202b6dcca', 'identity_reservations.py': 'b4b0944680183267e7568730c5f4feb755d538eddaf2ab37b60d56cc00ec2011', 'qa_ui_reader.py': '1e8637dc5cfdbff9d61fa6af96ad2843012d4a82b7fabf0314e71f209d0ed8c2', 'qa_resource_runtime.py': '46b04f40c06dbedaf138cb3593c7f1403fe506e5b291bb86aeb9e968f67bd5dd', 'script_runtime.py': '81ff66240a912dfbaa65b295e4a2c99dfa4603764a2e8d6102f8e5127825099a', 'worker_input.py': 'f2c3c6a1385ee75a7f6246c19b3389eea87b8343ce1d9d362861d8d8de690e00', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733', 'system_contract.py': '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4', 'system_anr_close.py': '1e61efda707791343536655b9242d934bc962cee4266a9058a5fda05eb836a9d'}
WORKER_INPUT_BUNDLES.append((ORPHAN_PERMISSION_BUNDLE, 'official'))

FAILED_ROUND_INTERIM_BUNDLE = {**ORPHAN_PERMISSION_BUNDLE, **{'script_host.py': '453df52695aacdc8a44ce6125c63e4efa3c63ac5f14a045c95fde04f41097f15', 'system_anr_close.py': 'a93d9afd54fe357aa14eddb405e07d525f2e15f3a9c28b5f55b2ea56fe3f204d', 'system_contract.py': '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4', 'worker_input.py': 'd77f2b61346cf09b68b6ad66337943fede955bedc1a8ea9e4b405fc47f637580', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}}
WORKER_INPUT_BUNDLES.append((FAILED_ROUND_INTERIM_BUNDLE, 'official'))
FAILED_ROUND_BUNDLE = {**ORPHAN_PERMISSION_BUNDLE, **{'script_host.py': '7cb698076154974379c5114d4799cfe22721a6761120cb448a9b1724b5e4d30e', 'system_anr_close.py': 'df93ef2fb07b5e6c49f695d1f4262f35ed06c45374b889c44dbb245adbbe623e', 'system_contract.py': '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4', 'worker_input.py': '19c0093b44db085e282c281f541ac53f687d447c36182ebda86a9645ae2f53f0', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}}
WORKER_INPUT_BUNDLES.append((FAILED_ROUND_BUNDLE, 'official'))

def _worker_input_source(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb')as stream:
        a=os.fstat(stream.fileno());raw=stream.read(5*1024*1024+1);b=os.fstat(stream.fileno())
    key=lambda value:(value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_nlink,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
    require(stat.S_ISREG(a.st_mode)and a.st_uid==0 and a.st_nlink==1 and not a.st_mode&0o022
            and len(raw)==a.st_size<=5*1024*1024 and key(a)==key(b)==key(path.lstat()),'helper_changed')
    return hashlib.sha256(raw).hexdigest()


def validate_helpers():
    current=_worker_input_source(SCRIPTS/'script_host.py')
    for pins,kind in WORKER_INPUT_BUNDLES:
        if current!=pins['script_host.py']:continue
        for name,expected in pins.items():
            require(_worker_input_source(SCRIPTS/name)==expected,'helper_changed')
        return kind
    return _validate_helpers_without_worker_input()



def inspect_one(target, repair):
    helpers = validate_helpers()
    sys.path.insert(0, str(SCRIPTS))
    import script_host as h
    import identity_reservations as identity
    os.chdir(h.UPSTREAM)
    os.environ["XENOID_PROJECT"] = str(h.UPSTREAM)
    h.adopt_native_environment()
    d = target["device_id"]
    require(type(d) is int and d > 0, "invalid_device")
    folder = h.STATE / str(d)
    identity.directory(folder)
    with (folder / "operation.lock").open("rb") as lock, contextlib.closing(
            sqlite3.connect("file:" + str(folder / "runs.db") + "?mode=ro", uri=True, timeout=5)) as db:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rows = db.execute("SELECT id,state,iteration,config FROM runs WHERE current=1").fetchall()
        require(len(rows) == 1, "no_unique_run")
        row = rows[0]
        config = json.loads(row[3])
        require(row[:3] == (target["run_id"], target["state"], target["iteration"])
                and all(config[k] == target[k] for k in ("instance_id", "resource_tag", "run_id", "script_id", "version"))
                and config["expected_container_id"] == target["container_id"] and config["repeat_count"] == 0
                and all(config[k] is True for k in ("verify_apk", "identity_reservations", "shared_app"))
                and hashlib.sha256(config["source"].encode()).hexdigest() == target["source_sha"], "assignment_changed")
        if row[1] == "failed":
            check_event(db, row, target["detail"])
        if consent_blocked(db, row, target.get("legacy_consent"), target["detail"]):
            require(db.execute("SELECT id,state,iteration,config FROM runs WHERE current=1").fetchall() == [row],
                    "run_changed")
            return "consent_required"
        if target.get("consent_only"):
            return "deferred consent_changed"
        if row[1] == "running":
            worker = identity._recovery_worker(folder)
            # Let the normal stop path take operation.lock during the slow
            # read-only probes. Reacquire nonblocking for the restart only.
            fcntl.flock(lock, fcntl.LOCK_UN)

            @contextlib.contextmanager
            def admission():
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                require(worker == identity._recovery_worker(folder), "worker_changed")
                yield

            return repair(h, db, folder, d, row, config, admission)
        return prove_idle(h, identity, db, folder, d, row, config, target["detail"],
                          cleanup_enabled=target.get('cleanup_orphan_app') is True,
                          official_helpers=helpers == "official",
                          repair_forward=target.get('repair_daemon_forward', target.get('cleanup_orphan_app')) is True)
