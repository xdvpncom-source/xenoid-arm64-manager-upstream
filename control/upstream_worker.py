"""Native runtime and resource compatibility for the existing Fleet worker."""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import time


_OFFICIAL_MEMORY_MB = 2048
_FOXI_TEST_APK = "624c98ba4ce6b80697c1e1c2e16008647e2b5340e005f2771043c9771c7f3972"


def _foxi_debug_assignment(config):
    if not isinstance(config, dict):
        return False
    apk = config.get("assigned_apk") or {}
    return (config.get("script_id") == 8 and config.get("shared_app") is True
            and config.get("verify_apk") is True and config.get("identity_reservations") is True
            and isinstance(apk, dict) and apk.get("sha256") == _FOXI_TEST_APK
            and config.get("assigned_apk_size") == 100197720)


def _foxi_debug_snapshot(broker, active, owned, before, read):
    """Consume only this iteration's native status. Any uncertainty costs a normal check."""
    origin = getattr(broker, "manager", None)
    ticket = getattr(origin, "_foxi_start_status", None)
    if not isinstance(ticket, tuple) or len(ticket) != 4:
        return None
    origin._foxi_start_status = None
    stamp, binding, resources, status = ticket
    scope = getattr(broker, "regeneration_receipts", None)
    config = broker.config
    if (not _foxi_debug_assignment(config) or scope is None or scope.iteration < 2
            or getattr(getattr(scope, 'folder', None), 'name', None) != str(binding[0])
            or scope.run != config.get("run_id") or broker.android_user() not in ("current", "0", 0)
            or broker.resolved_app != "com.foxivpn.company" or before != resources
            or getattr(origin, "_fleet_start_binding", None) is not None
            or not 0 <= time.monotonic() - stamp <= 8):
        return None
    from qa_graphics import pending
    number = binding[0]
    if pending(active, owned, number) or _official_binding(number, config, active, owned) != binding:
        return None
    # Match the actual installed test binary, not a package name or a prior
    # iteration's assignment cache. No launch, input or settings changes here.
    try:
        path = read(active, ["pm", "path", "--user", "0", "com.foxivpn.company"], 4096)
        if not re.fullmatch(r"package:/data/app/[^\s]+/base\.apk", path):
            return None
        path = path[8:]
        if (read(active, ["sha256sum", path], 4096).split() != [_FOXI_TEST_APK, path]
                or read(active, ["getprop", "sys.boot_completed"], 64) != "1"
                or time.monotonic() - stamp > 8):
            return None
    except (OSError, ValueError):
        return None
    except RuntimeError as error:
        # A plain command error can fall back. Do not mask a stop, ownership
        # change, or a deadline reported by the transport.
        if type(error) is not RuntimeError or broker.stopping.is_set():
            raise
        return None
    return status


def _official_resource_binding(manager, owned):
    """Capture the native resource contract and its immutable live owner."""
    context, cfg = manager.context, manager.cfg
    native = {key: getattr(cfg, key, None) for key in
              ("device_archetype", "cpus", "memory_mb", "gpu_mode", "display_refresh_hz")}
    if native != {"device_archetype": "pixel-6-pro-a15", "cpus": 2,
                  "memory_mb": _OFFICIAL_MEMORY_MB, "gpu_mode": "guest", "display_refresh_hz": 60}:
        raise ValueError("official_resource_configuration_changed")
    state, caps = owned.get("State") or {}, owned.get("HostConfig") or {}
    cid = owned.get("Id")
    if (not isinstance(cid, str) or re.fullmatch(r"[a-f0-9]{64}", cid) is None
            or state.get("Running") is not True
            or type(state.get("Pid")) is not int or state["Pid"] <= 0
            or not state.get("StartedAt") or not owned.get("Image")
            or caps.get("NanoCpus") != 2_000_000_000
            or caps.get("Memory") != _OFFICIAL_MEMORY_MB * 1024 * 1024):
        raise ValueError("official_resource_runtime_changed")
    return {"instance_id": context.instance_id, "resource_tag": context.resource_tag,
            "instance_name": context.instance_name, "state_root": str(context.state_root),
            "container_id": cid, "image_id": owned["Image"], "pid": state["Pid"],
            "started_at": state["StartedAt"], "configuration": native,
            "host_config": json.dumps(caps, sort_keys=True, separators=(",", ":"), allow_nan=False)}


def _official_resource_pending(manager, owned, *, include_profile=True):
    from qa_resource_runtime import pending_profile
    return (any(os.path.lexists(manager.context.state_root / name) for name in
                ("device-regenerate-v3.json", "convergence-v1.json",
                 "device-regenerate-v2.json", "device-regenerate.json"))
            or (include_profile and pending_profile(manager, owned)))


def official_resources(name, config, manager, *, force=False, broker=None):
    """Verify official resources without replaying the old image's tuning.

    The caller holds the native instance operation lock. The old panel's
    Bluejay render/WM fields describe a different image and are reported as
    unsupported. Native configuration and readback remain authoritative.
    """
    return _official_resources_verified(name, config, manager, force=force, broker=broker,
                                        resource_policy=True)


def _official_resources_verified(name, config, manager, *, force=False, broker=None, resource_policy):
    """Share native readback between policy application and FPS assertions.

    Only policy application defers a controller profile marker and isolates the
    guest VM producer. A profile transaction can assert its completed native
    display while its own controller marker still exists. Both callers defer
    native regeneration/convergence journals and verify the same live owner.
    """
    from contextlib import nullcontext
    import hashlib
    import time
    from qa_input_ready import validate_display_geometry
    from script_host import Broker

    seconds = config["timeout"]
    if type(seconds) is not int or seconds < 0 or type(force) is not bool:
        raise ValueError("official_resource_options_invalid")
    deadline = time.monotonic() + seconds if seconds else None
    owned, _ = manager._owned_container_record(timeout=8)
    if owned is None:
        return {"instance": name, "skipped": "no_owned_runtime"}
    if (owned.get("State") or {}).get("Running") is not True:
        return {"instance": name, "skipped": "stopped"}
    before = _official_resource_binding(manager, owned)
    if _official_resource_pending(manager, owned, include_profile=resource_policy):
        return {"instance": name, "ok": True, "native_runtime": True,
                "skipped": "native_transaction_pending", "deferred": True}
    if broker is None:
        broker = Broker(manager, lambda *_args: None,
                        config={"expected_container_id": owned["Id"], "command_timeout": seconds})

    def unchanged(active):
        current, _ = active._owned_container_record(timeout=8)
        if current is None or _official_resource_binding(active, current) != before:
            raise ValueError("official_resource_binding_changed")
        if broker.container_id != before["container_id"]:
            raise ValueError("official_resource_binding_changed")
        return current

    def read(active, args, maximum=1024 * 1024):
        result = broker.native_display_exec(active, args, deadline=deadline, check=True)
        if len(result.stdout) > maximum:
            raise ValueError("official_resource_readback_oversized")
        return result.stdout.decode("utf-8", errors="strict").strip()

    def metrics(text, kind):
        pattern = r"(\d+)x(\d+)" if kind == "size" else r"(\d+)"
        values = {}
        for line in text.splitlines():
            match = re.fullmatch(r"(Physical|Override) " + kind + r":\s*" + pattern + r"\s*", line)
            if match is None or match[1] in values:
                raise ValueError("official_resource_display_ambiguous")
            values[match[1]] = tuple(map(int, match.groups()[1:]))
        if "Physical" not in values:
            raise ValueError("official_resource_display_unavailable")
        selected = values.get("Override", values["Physical"])
        if any(value <= 0 for value in selected):
            raise ValueError("official_resource_display_invalid")
        return selected

    with broker.owned_manager(deadline=deadline) as active:
        current = unchanged(active)
        if _official_resource_pending(active, current, include_profile=resource_policy):
            return {"instance": name, "ok": True, "native_runtime": True,
                    "skipped": "native_transaction_pending", "deferred": True}
        host_vm = {"ok": True, "changed": False, "skipped": "read_only_frame_rate_verification"}
        if resource_policy:
            from qa_host_memory import ensure_guest_guard
            host_vm = ensure_guest_guard(active, before["container_id"])
            if not isinstance(host_vm, dict) or host_vm.get("ok") is not True:
                raise ValueError("official_resource_host_vm_unproven")
        unchanged(active)
        if seconds:
            from xenoid.util import command_timeout
            budget = command_timeout(max(0.001, deadline - time.monotonic()))
        else:
            budget = nullcontext()
        # status() is observational and in-process. The CLI acquires a second
        # process lock and cannot be invoked while this transaction owns EX.
        with budget:
            status = None
            if (resource_policy and force and host_vm.get("changed") is not True
                    and _foxi_debug_assignment(getattr(broker, "config", None))):
                status = _foxi_debug_snapshot(broker, active, current, before, read)
            reused = status is not None
            if status is None:
                status = active.status()
        if not isinstance(status, dict):
            raise ValueError("official_resource_status_unproven")
        runtime = status.get("runtimeIdentity") or {}
        if not isinstance(runtime, dict):
            raise ValueError("official_resource_status_unproven")
        if (status.get("ok") is not True or status.get("running") is not True
                or status.get("containerContractMatches") is not True
                or status.get("recommendedAction") != "no-op" or status.get("driftReasons")
                or status.get("pendingJournalPhase") or status.get("migrationPending")
                or runtime.get("instanceId") != before["instance_id"]
                or runtime.get("containerId") != before["container_id"]
                or runtime.get("imageId") != before["image_id"]):
            raise ValueError("official_resource_status_unproven")
        unchanged(active)
        profile_path = "/data/local/tmp/xenoid-profile/effective.json"
        profile_text = read(active, ["cat", profile_path])
        profile = json.loads(profile_text)
        geometry = validate_display_geometry(profile)
        size = metrics(read(active, ["wm", "size"], 8192), "size")
        density = metrics(read(active, ["wm", "density"], 8192), "density")[0]
        if size != (geometry["width"], geometry["height"]) or density != geometry["density_dpi"]:
            raise ValueError("official_resource_display_profile_mismatch")
        latency = read(active, ["dumpsys", "SurfaceFlinger", "--latency"], 256 * 1024).splitlines()
        if not latency or not latency[0].isdigit() or abs(int(latency[0]) - 1_000_000_000 // 60) > 1:
            raise ValueError("official_resource_refresh_mismatch")
        if read(active, ["cat", profile_path]) != profile_text:
            raise ValueError("official_resource_profile_changed")
        unchanged(active)

    unsupported = {}
    for key in ("render_fps", "scale", "explicit_size"):
        if config.get(key) is not None:
            unsupported[key] = config[key]
    for key, actual in (("fps", 60), ("dpi", density), ("min_side", min(size)), ("memory_reserve_mib", 0)):
        if config.get(key) is not None and config[key] != actual:
            unsupported[key] = config[key]
    return {"instance": name, "ok": True, "native_runtime": True,
            **({"foxi_debug_start_verified": True} if reused else {}),
            "changed": host_vm.get("changed") is True, "restarted": False,
            "resource_policy_changed": False, "legacy_policy_applied": False,
            "unsupported_legacy_fields": unsupported, "host_vm": host_vm,
            "identity": {key: before[key] for key in ("instance_id", "resource_tag")},
            "effective": {**before["configuration"], "size": list(size), "dpi": density,
                          "render_fps": None, "period_ns": int(latency[0]),
                          "presentation_cadence_measured": False,
                          "profile_sha256": hashlib.sha256(json.dumps(profile, sort_keys=True,
                              separators=(",", ":"), allow_nan=False).encode()).hexdigest()},
            "display": {"fps": 60, "render_fps": None, "changed": False, "restarted": False,
                        "container_id": before["container_id"], "native": True},
            "metrics": {"size": list(size), "density": density, "changed": False, "preserved": True},
            "memory_headroom": {"ok": True, "skipped": "official_native_limits_preserved"}}


def official_frame_rate(broker, fps, timeout=None):
    """Preserve verified native modes instead of binding a legacy composer."""
    import time
    if fps is not None and (type(fps) is not int or fps not in (0, 60)):
        raise ValueError("official_dynamic_frame_rate_unsupported")
    seconds = broker.config.get("command_timeout", 0) if timeout is None else timeout
    if type(seconds) is not int or seconds < 0:
        raise ValueError("official_resource_options_invalid")
    deadline = time.monotonic() + seconds if seconds else None
    with broker.owned_manager(deadline=deadline) as manager:
        result = _official_resources_verified(manager.context.instance_name, {"timeout": seconds}, manager,
                                             force=True, broker=broker, resource_policy=False)
    if result.get("deferred") is True or result.get("ok") is not True:
        raise ValueError("official_frame_rate_native_runtime_pending")
    return {**result["display"], "requested_fps": fps, "native_runtime": True,
            "period_ns": result["effective"]["period_ns"]}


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
    ticket = getattr(manager, "_foxi_boundary_status", None)
    if isinstance(ticket, tuple) and len(ticket) == 4 and ticket[1] == checked:
        manager._foxi_start_status = ticket
        manager._foxi_boundary_status = None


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
            resources = _official_resource_binding(manager, owned) if _foxi_debug_assignment(config) else None
            return cid, binding, resources

    try:
        manager._fleet_start_binding = None
        manager._foxi_boundary_status = None
        manager._foxi_start_status = None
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
            observed_at = time.monotonic()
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
            if before[2] is not None:
                manager._foxi_boundary_status = (observed_at, before[1], before[2], status)
            return {"ok": True, "deferred": False, "instance": name}
        finally:
            fcntl.flock(gate_fd, fcntl.LOCK_SH)
    except Exception:
        return {"ok": False, "code": "official_worker_boundary_unproven"}
