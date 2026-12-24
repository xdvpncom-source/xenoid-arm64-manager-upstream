"""Enroll newly created official Android instances and resume interrupted installs."""
import ast
import hashlib
import json
import os
import re
import stat
import tempfile

from apks import ApkLibrary
from remote import RemoteError


DEBUG_PACKAGE = "com.foxivpn.company"
DEBUG_APK_SHA256 = "99c151f5f6ed87661cef7b564c7fe03a1b5c1d6e46e2aad6c9df7d132246816a"
DEBUG_APK_SIZE = 102_178_562
MAX_PENDING = 512  # Per host. Each panel job can request at most 100 IDs.


def _pending(path):
    """Only numeric slots and fixed-size identity fingerprints are persisted."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {}
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or info.st_size > 64 * 1024):
        raise RemoteError("Unsafe Debug enrollment state")
    try:
        data = json.loads(path.read_bytes())
    except ValueError as error:
        raise RemoteError("Invalid Debug enrollment state") from error
    if (not isinstance(data, dict) or len(data) > MAX_PENDING
            or any(not re.fullmatch(r"[1-9][0-9]{0,25}", k) or not isinstance(v, str)
                   or not re.fullmatch(r"[a-f0-9]{64}", v) for k, v in data.items())):
        raise RemoteError("Invalid Debug enrollment state")
    return data


def _save_pending(path, pending):
    # The caller holds the panel host lock. A failed write must leave the last
    # complete snapshot available to the next explicit create/install job.
    if len(pending) > MAX_PENDING:
        raise RemoteError("Too many pending Debug enrollments on this host")
    if pending:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            try:
                output.write(json.dumps(pending, sort_keys=True).encode())
                output.flush()
                os.fsync(output.fileno())
                os.replace(output.name, path)
            finally:
                if os.path.exists(output.name):
                    os.unlink(output.name)
    else:
        path.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _debug_shared(scripts):
    """Match the active script's declared app without executing its source."""
    shared = scripts.get_shared({}).get("shared")
    if not shared or shared.get("enabled") is not True:
        return False
    settings = shared.get("effective_settings") or {}
    if (settings.get("verify_apk") is not True
            or settings.get("package") not in (None, DEBUG_PACKAGE)
            or settings.get("android_user") not in (None, "0", "current")):
        return False
    source = shared.get("source")
    if not isinstance(source, str):
        return False
    try:
        body = ast.parse(source).body
    except (SyntaxError, ValueError, RecursionError):
        return False
    pins = {"DEBUG_PACKAGE": DEBUG_PACKAGE, "DEBUG_APK_SHA256": DEBUG_APK_SHA256}
    seen = set()
    for node in body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id in pins:
                if (target.id in seen or not isinstance(node.value, ast.Constant)
                        or node.value.value != pins[target.id]):
                    return False
                seen.add(target.id)
    return seen == pins.keys()


def _debug_apk(storage, log):
    """Use the newest matching panel upload. Never fall back to another APK."""
    def matches(row):
        return (row and row.get("sha256") == DEBUG_APK_SHA256
                and row.get("size") == DEBUG_APK_SIZE)

    record = next((row for row in storage.apks() if matches(row)), None)
    if not record:
        raise RemoteError("Upload the pinned Foxi Debug 45 APK to enable enrollment")
    apk = storage.get_apk(record["id"], private=True)
    if not matches(apk) or apk["id"] != record["id"]:
        raise RemoteError("The selected Debug 45 upload changed")
    try:
        path = ApkLibrary(storage).path(apk["blob"])
        if path.is_symlink() or not path.is_file() or path.stat().st_size != DEBUG_APK_SIZE:
            raise OSError("Invalid APK file")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                log.check()
                digest.update(chunk)
    except (OSError, RuntimeError) as error:
        raise RemoteError("Cannot read the pinned Debug 45 APK from the panel library") from error
    if digest.hexdigest() != DEBUG_APK_SHA256:
        raise RemoteError("Debug 45 APK checksum mismatch")
    return apk["id"], path


def _retired(binding, host_id, number, device):
    """A deleted Android instance can leave its install history on a numeric slot."""
    if (not device or binding.get("host_id") != host_id or binding.get("device_id") != number
            or type(binding.get("install_job_id")) is not int):
        return False
    for row in (binding, device):
        uid = row.get("instance_id")
        if not isinstance(uid, str) or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid):
            return False
        tag = hashlib.sha256(b"xenoid-instance/v1\0" + uid.encode("ascii")).hexdigest()[:12]
        if row.get("resource_tag") != tag:
            return False
    return (device["instance_id"] != binding["instance_id"]
            and device["resource_tag"] != binding["resource_tag"])


def enroll_created(jobs, host, ssh, ids, existing, devices, log, *, enabled=False):
    """Run once under the create/install host lock, never from an inventory hook.

    `ids` includes explicitly requested numbers present in the pre-create
    inventory (`existing`). Only the exact previously recorded instance of such
    a number can resume. `devices` must be a fresh ownership-checked inventory.
    """
    if enabled is not True or not ids:
        return []
    scripts = getattr(jobs.on_inventory, "__self__", None)
    if scripts is None or not _debug_shared(scripts):
        return []
    host_id = host["id"]
    if (not isinstance(existing, (set, frozenset)) or type(host_id) is not int or host_id < 1
            or any(type(i) is not int or not 1 <= i < 10**26 for i in ids)):
        raise RemoteError("Missing or invalid creation scope for Debug 45 enrollment")
    current = {row["id"]: row for row in devices}
    if len(current) != len(devices):
        raise RemoteError("Ambiguous post-create inventory")
    state = jobs.storage.directory / f"debug-enrollment-{host_id}.json"
    previous = _pending(state)
    pending = previous.copy()
    identities, retired = {}, {}
    for number in sorted(set(ids)):
        slot = str(number)
        if number in existing and slot not in pending:
            continue
        device = current.get(number)
        prior = jobs.storage.installed_apk_binding(host_id, number)
        if prior is not None:
            if not _retired(prior, host_id, number, device):
                pending.pop(slot, None)
                continue
            retired[number] = prior
        if not device or not scripts._eligible_runtime(device):
            if number in existing:
                continue  # Never start a stopped device to complete a prior job.
            raise RemoteError(f"phone-{number}: newly created Android runtime is not ready")
        # Container IDs can change on reboot. Pin the Android instance here,
        # then pass the current container to the installer's live ownership check.
        key = json.dumps([host_id, number, device["instance_id"], device["resource_tag"], DEBUG_APK_SHA256])
        fingerprint = hashlib.sha256(key.encode()).hexdigest()
        if slot in pending and pending[slot] != fingerprint:
            del pending[slot]
            if number in existing:
                continue
        pending[slot] = fingerprint
        identities[number] = {key: device[key] for key in ("instance_id", "resource_tag", "container_id")}
    if previous != pending:
        _save_pending(state, pending)
    if not identities:
        return []
    log.check()
    apk_id, path = _debug_apk(jobs.storage, log)
    log.check()
    if not _debug_shared(scripts):
        return []
    selected = list(identities)
    parameters = {"apk_id": apk_id, "source": path, "sha256": DEBUG_APK_SHA256,
                  "identities": {host_id: identities}, "allow_recovery": False, "enrollment_only": True}
    if retired:
        # The transfer and the transactional binding write both compare this
        # snapshot. Do not remove historical rows or touch the former APK.
        parameters["retired_bindings"] = {n: retired[n] for n in selected if n in retired}
    # The panel installer confirms the receipt and installed bytes, persists the
    # binding, then refreshes inventory for the normal deduplicated startup path.
    log.write(f"Enrolling {len(selected)} new Android device(s) with Foxi Debug 45.\n", force=True)
    complete = False
    try:
        jobs._install_apk(host, ssh, selected, parameters, log, official_runtime=True)
        complete = True
    finally:
        # The panel may report a failed job after binding some of its devices.
        results = getattr(log, "device_results", {})
        confirmed = selected if complete else [
            i for i in selected if results.get(i, {}).get("status") == "succeeded"]
        if confirmed:
            for number in confirmed:
                del pending[str(number)]
            _save_pending(state, pending)
    return selected


def warm_network(jobs, host_id, ssh, parameters, log, *, cache=None, timeout=130):
    """Allow a new Debug install to generate its network selector before startup.

    Only the installed app can create it. The normal signed network sync publishes
    it. A missing companion service or an initial Android prompt must never hold
    up the job indefinitely.
    """
    from pathlib import Path
    import time

    if (parameters.get("enrollment_only") is not True
            or parameters.get("sha256") != DEBUG_APK_SHA256):
        return
    cache = cache or Path("/var/lib/xenoid-foxi-network/cache.json")
    if not cache.is_file() or cache.is_symlink():
        return
    scripts = getattr(jobs.on_inventory, "__self__", None)
    if scripts is None or not _debug_shared(scripts):
        return
    pending = set()
    started = int(time.time())
    for number, identity in parameters["identities"][host_id].items():
        if log.device_results.get(number, {}).get("status") != "succeeded":
            continue
        log.check()
        binding = jobs.storage.installed_apk_binding(host_id, number)
        cid = identity["container_id"]
        if (not binding or binding.get("sha256") != DEBUG_APK_SHA256
                or any(binding[k] != identity[k] for k in ("instance_id", "resource_tag"))
                or not re.fullmatch("[a-f0-9]{64}", cid)):
            raise RemoteError("Installed Debug binding changed before first launch")
        # The Android 15 intent resolver can reject an implicit MAIN with
        # START_INTENT_NOT_RESOLVED immediately after a cold package install.
        component = DEBUG_PACKAGE + "/com.xdvpn.app.MainActivity"
        for attempt in range(3):
            log.check()
            result = ssh.root(["docker", "exec", cid, "am", "start", "--user", "0",
                               "-n", component], timeout=20, capture=2048)
            if result.code == 0 and b"Error:" not in result.stdout and b"Error type" not in result.stdout:
                break
            if attempt < 2:
                time.sleep(2)
        else:
            log.write(f"phone-{number}: waiting for the normal Debug launcher.\n", force=True)
            continue
        pending.add(f"{host_id}:{number}")
    if not pending:
        return
    log.write("Waiting for the signed network profile of the new Debug installation.\n", force=True)
    deadline = time.monotonic() + timeout
    while pending and time.monotonic() < deadline:
        log.check()
        try:
            snapshot = json.loads(cache.read_bytes())
            for slot in tuple(pending):
                row = snapshot.get("devices", {}).get(slot, {})
                if (snapshot.get("active") is True and row.get("seen", 0) >= started and row.get("digest")
                        and snapshot.get("published", {}).get(slot) == row["digest"]):
                    pending.remove(slot)
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        if pending:
            time.sleep(2)
    if pending:
        log.write(f"Network profile pending for {len(pending)} device(s). "
                  "Automatic synchronization continues during startup.\n", force=True)
    else:
        log.write("New Debug network profiles acknowledged by the API.\n", force=True)
