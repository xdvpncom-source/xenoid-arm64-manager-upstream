"""Read-only admission of terminal Debug 87 runs on the official runtime."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import threading
import time

from debug_attempts import DEBUG_WORKFLOW, DEBUG_APK_SHA256, debug_remaining


_DEBUG_OWNER = 0
_DEBUG_SCRIPTS = Path("/opt/xenoid-fleet/panel-scripts")
_DEBUG_PACKAGE = "com.foxivpn.company"
_DEBUG_PINS = {
    "script_host.py": ("b220ebf4e754f3dcae3cf9d3349ac9a8d050434eae8a28e99a8fff06dd7c56fa",),
    "qa_ui_reader.py": ("1e8637dc5cfdbff9d61fa6af96ad2843012d4a82b7fabf0314e71f209d0ed8c2",),
    "identity_reservations.py": ("b4b0944680183267e7568730c5f4feb755d538eddaf2ab37b60d56cc00ec2011",),
    "qa_resource_runtime.py": ("46b04f40c06dbedaf138cb3593c7f1403fe506e5b291bb86aeb9e968f67bd5dd",),
    "qa_lifecycle.py": ("2650db280aec65a2fe4bf2dfb7cc80d70563fa09ca6703a41981c6b33a41491a",),
    "shared_policy.py": ("c012817f0d7967696a673b841789538db5970480f163844d7057638378b2e8ed",),
    # automation_files embeds the reviewed memory limit in the official worker.
    "qa_graphics.py": ("79c3323514487e692f124abb5eb7ec028e0b37358f3b0fc152a7d83b9122b30e",
                       "6aa2d60127f297b380c820dfab1aaec9e9de712ef2a94bb07f6504e662b410c7"),
}


class _DebugRefused(Exception):
    pass


def _debug_check(ok, code):
    if not ok:
        raise _DebugRefused(code)


def _debug_helpers():
    root = _DEBUG_SCRIPTS.lstat()
    _debug_check(os.geteuid() == root.st_uid == _DEBUG_OWNER and stat.S_ISDIR(root.st_mode)
                 and not root.st_mode & 0o022, "debug_helper_owner")
    for name, pins in _DEBUG_PINS.items():
        path = _DEBUG_SCRIPTS / name
        info = path.lstat()
        _debug_check(stat.S_ISREG(info.st_mode) and info.st_uid == _DEBUG_OWNER and info.st_nlink == 1
                     and not info.st_mode & 0o022 and hashlib.sha256(path.read_bytes()).hexdigest() in pins,
                     "debug_helper_changed")
    sys.path.insert(0, str(_DEBUG_SCRIPTS))
    import script_host as h
    os.chdir(h.UPSTREAM)
    os.environ["XENOID_PROJECT"] = str(h.UPSTREAM)
    _debug_check(h.adopt_native_environment(), "debug_native_environment")
    import identity_reservations as identity
    import qa_graphics as gfx
    return h, identity, gfx


@contextlib.contextmanager
def _debug_lock(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        fd = stream.fileno()
        info = os.fstat(fd)
        _debug_check(stat.S_ISREG(info.st_mode) and info.st_uid == _DEBUG_OWNER and info.st_nlink == 1
                     and stat.S_IMODE(info.st_mode) == 0o600, "debug_lock_invalid")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _debug_check(os.path.samestat(info, path.lstat()), "debug_lock_changed")
        yield
        _debug_check(os.path.samestat(info, path.lstat()), "debug_lock_changed")


def _debug_assignment(db, h, target):
    rows = db.execute("SELECT id,state,iteration,config FROM runs WHERE current=1").fetchall()
    _debug_check(len(rows) == 1, "debug_current_run")
    run, state, iteration, raw = rows[0]
    _debug_check(state in ("failed", "completed") and (run, state, iteration) ==
                 (target["run_id"], target["state"], target["iteration"]), "debug_run_changed")
    config = json.loads(raw)
    h.validate(config)
    fields = ("run_id", "instance_id", "resource_tag", "version", "script_id", "repeat_count",
              "initial_delay", "interval", "timeout", "command_timeout", "assigned_apk", "assigned_apk_size")
    _debug_check(all(config[k] == target[k] and type(config[k]) is type(target[k]) for k in fields)
                 and config["version"] == 87 and config["language"] == "python"
                 and config["expected_container_id"] == target["container_id"]
                 and all(config[k] is True for k in ("shared_app", "identity_reservations", "verify_apk"))
                 and config["assigned_apk"]["sha256"] == DEBUG_APK_SHA256
                 and config["assigned_apk_size"] == 102_178_562
                 and config.get("package") in (None, _DEBUG_PACKAGE)
                 and config.get("android_user") in (None, "0", "current", 0)
                 and not any(config.get(k) for k in ("app_test", "qa_canary", "window_actions", "read_only_window"))
                 and hashlib.sha256(config["source"].encode()).hexdigest() == target["source_sha"] == DEBUG_WORKFLOW,
                 "debug_assignment_changed")
    try:
        remaining = debug_remaining(db, run, state, iteration, config["repeat_count"], config["interval"],
                                    target["detail"])
    except (ValueError, RuntimeError):
        raise _DebugRefused("debug_attempts_unproven") from None
    _debug_check(type(remaining) is int and 0 <= remaining <= config["repeat_count"], "debug_attempts_invalid")
    return raw, config, remaining


def _debug_app(h, manager, config):
    """Match the pilot's live app identity checks without launching or sending input."""
    broker = h.Broker(manager, None, config=config)
    deadline = time.monotonic() + 20

    def read(*args):
        data = broker.native_display_exec(manager, list(args), deadline=deadline, check=True).stdout
        _debug_check(len(data) <= 4096, "debug_readback_too_large")
        return data.decode().strip()

    def package():
        _debug_check(read("getprop", "sys.boot_completed") == "1"
                     and read("am", "get-current-user") == "0", "debug_guest_not_ready")
        path = read("cmd", "package", "path", "--user", "0", _DEBUG_PACKAGE)
        listing = read("cmd", "package", "list", "packages", "-U", "--show-versioncode",
                       "--user", "0", _DEBUG_PACKAGE)
        _debug_check(re.fullmatch(r"package:/data/app/[-a-zA-Z0-9._+=~/]+/base\.apk", path)
                     and ".." not in path and re.fullmatch(r"package:" + re.escape(_DEBUG_PACKAGE)
                     + r" versionCode:45 uid:[1-9][0-9]{4}", listing), "debug_package_changed")
        return path[8:], listing

    before = package()
    _debug_check(read("sha256sum", before[0]).split() == [DEBUG_APK_SHA256, before[0]]
                 and package() == before, "debug_apk_changed")
    return before


def _debug_no_reader(manager, owned):
    import qa_ui_reader as ui
    probe = ui.PersistentUiReader(manager, owned["Id"], None, None, threading.Event(), defer_start=True)
    probe.pidns = os.readlink("/proc/%d/ns/pid" % owned["State"]["Pid"])
    _debug_check(re.fullmatch(r"pid:\[[0-9]+\]", probe.pidns), "debug_reader_namespace")
    probe._cleanup_deadline = time.monotonic() + 10
    for process in probe._guest_processes(cleanup=True):
        _debug_check(not any(ui.MAIN_CLASS.encode() in arg or b"/data/local/tmp/xenoid-ui-reader-" in arg
                             for arg in process["cmdline"]), "debug_reader_live")


def _debug_observe(h, identity, gfx, folder, config, number):
    binding = identity._configuration_binding(config, number)
    home = identity.NATIVE_STATE_HOME
    state = home / "instances" / binding["instance_id"]
    # Do not let a normal instance lookup initialize missing state or repair
    # a pending registry transaction. Use the existing native lock read-only.
    with identity._terminal_native_lock(binding, None):
        registry = identity.read(home / "registry.json")
        allocation = identity.read(state / "allocation.json")
        profile = identity.read(state / "device-identity.json")
        _debug_check(profile.get("instanceId") == binding["instance_id"] and profile.get("pending") is None
                     and profile.get("pendingStable") is None, "debug_profile_pending")
        _debug_check(not registry.get("pending") and registry["leases"][binding["instance_id"]] == allocation
                     and allocation["state"] == "committed",
                     "debug_lease_pending")
        manager = h.trusted_device(number, config)
        _debug_check(manager.context.state_root == state and manager.lease.state == "committed",
                     "debug_lease_changed")
        owned, _ = manager._owned_container_record(timeout=8)
        _debug_check(owned and owned["Id"] == binding["container_id"]
                     and owned["State"]["Running"] is True and not owned["State"].get("Restarting")
                     and not owned["State"].get("Paused"), "debug_owner_changed")
        _debug_check(not gfx.pending(manager, owned, number)
                     and manager._observe_pending_operations() == {"regeneration": None, "convergence": None}
                     and manager._pending_proxy_restore is None, "debug_native_pending")
        root = identity.run_folder(folder, config["run_id"])
        _debug_check(not root or not any(os.path.lexists(root / name) for name in
                     ("observation.json", "active.json")), "debug_reservation_pending")
        before = gfx._official_binding(number, config, manager, owned)
        resources = gfx._official_resource_binding(manager, owned)
        epoch = manager._userspace_runtime_epoch(deadline=time.monotonic() + 10)
        _debug_check(epoch and re.fullmatch(r"[a-f0-9]{64}", epoch), "debug_boot_unproven")
        _debug_no_reader(manager, owned)
        app = _debug_app(h, manager, config)
        return allocation, before, resources, epoch, app


def _inspect_debug(target):
    number = target["device_id"]
    _debug_check(type(number) is int and number > 0 and target["state"] in ("failed", "completed")
                 and target.get("desired", "run") == "run", "debug_target_invalid")
    h, identity, gfx = _debug_helpers()
    folder = identity.directory(h.STATE / str(number))
    with _debug_lock(folder / "operation.lock"), _debug_lock(gfx.STATE / f"{number}.lock"):
        path, inode = identity._recovery_database(folder)
        with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
            worker = identity._terminal_worker(folder)
            assignment = _debug_assignment(db, h, target)
            _, config, remaining = assignment
            before = _debug_observe(h, identity, gfx, folder, config, number)
            # The official status CLI takes its own instance lock.
            status = gfx._official_status(f"phone-{number}")
            runtime = status.get("runtimeIdentity") or {}
            _debug_check(status.get("ok") is True and status.get("running") is True
                         and status.get("containerContractMatches") is True and not status.get("driftReasons")
                         and not status.get("pendingJournalPhase") and status.get("recommendedAction") == "no-op"
                         and runtime.get("instanceId") == config["instance_id"]
                         and runtime.get("containerId") == config["expected_container_id"], "debug_status_changed")
            _debug_check(_debug_observe(h, identity, gfx, folder, config, number) == before,
                         "debug_runtime_changed")
            _debug_check(identity._terminal_worker(folder) == worker and
                         identity._recovery_database(folder) == (path, inode)
                         and _debug_assignment(db, h, target) == assignment, "debug_assignment_changed")
            return "complete" if config["repeat_count"] and not remaining else f"eligible {remaining}"


def inspect_debug(target):
    try:
        return _inspect_debug(target)
    except _DebugRefused as exc:
        raise RuntimeError(str(exc)) from None
    except BlockingIOError:
        raise RuntimeError("debug_busy") from None
    except Exception:
        # Never pass shell output, native exceptions or guest data to panel logs.
        raise RuntimeError("debug_inspection_unproven") from None
