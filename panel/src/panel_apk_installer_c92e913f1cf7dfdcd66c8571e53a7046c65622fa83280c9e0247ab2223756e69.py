"""Use the native APK installer and verify its original installer attribution."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

from remote import Cancelled, RemoteError
from panel_apk_install_sessions_8122e5cc5d4f95bb845a1e18581b8d05573c384e43ba394f243fc8c2bf7ddd33 import (
    recover_stale_session, verify_stalled_session, SessionStillInUse, SessionRecent,
)


LAUNCHER = "/usr/local/bin/xenoid-fleet"
INSTALLER = "com.android.vending"
RECOVERY_DELAYS = (0, 1, 2, 4, 8)
INSTALL_DEADLINE_SECONDS = 900
PACKAGE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
APK_PATH = re.compile(r"/data/app/[A-Za-z0-9~_=./+-]+/base\.apk")


class DeviceChanged(RemoteError):
    """A read cannot be associated with the original Android runtime."""


class ReceiptMismatch(RemoteError):
    """A positive native receipt contradicts the selected APK."""


def manifest_package(source, expected):
    """Resolve the package from the exact selected archive before submission."""
    digest = hashlib.sha256()
    size = 0
    with Path(source).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    if digest.hexdigest() != expected["sha256"] or size != expected["size"]:
        raise RemoteError("APK content changed before installation")
    try:
        result = subprocess.run(
            ["/usr/bin/aapt", "dump", "badging", str(source)],
            capture_output=True, timeout=15, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise RemoteError("Cannot read the selected APK manifest") from error
    match = re.match(rb"package: name='([^']+)' ", result.stdout)
    package = match[1].decode("ascii") if match else ""
    if not PACKAGE.fullmatch(package):
        raise RemoteError("Invalid selected APK package")
    return package


def install(ssh, device_id, identity, target, expected, inventory):
    """Use the native method, recover a proved stale session, and verify completion.

    An uncertain response never switches to a second installation method.
    A second attempt requires confirmed release of the original stale session.
    Recovery requires a new installation identity, exact bytes and the same
    installer. A pre-existing identical APK cannot prove a timed-out reinstall.
    """
    package = expected.get("package")
    if not isinstance(package, str) or not PACKAGE.fullmatch(package):
        raise RemoteError("The selected APK package must be verified before installation")
    if (type(expected.get("size")) is not int or expected["size"] < 1
            or not isinstance(expected.get("sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", expected["sha256"])):
        raise RemoteError("Invalid selected APK identity")
    cid = identity.get("container_id")
    logical_identity = {key: identity.get(key) for key in ("instance_id", "resource_tag")}
    deadline = time.monotonic() + INSTALL_DEADLINE_SECONDS
    restarted = False

    def remaining():
        value = deadline - time.monotonic()
        if value <= 0:
            raise RemoteError("Native APK installation recovery deadline reached")
        return value

    def note(message):
        logger = expected.get("_log")
        if callable(logger):
            logger(message)

    def bound():
        remaining()
        rows = [row for row in inventory() if row["id"] == device_id]
        current = rows[0] if len(rows) == 1 else None
        if (not current or current.get("status") != "running"
                or any(not identity.get(key) or current.get(key) != identity[key]
                       for key in ("instance_id", "resource_tag", "container_id"))):
            raise DeviceChanged("Runtime changed during APK deployment")

    def android(*args, timeout=30):
        result = ssh.root(["docker", "exec", cid, *args],
                          timeout=min(timeout, remaining()), capture=65536)
        if result.code:
            raise RemoteError("Cannot verify native APK installation")
        try:
            return result.stdout.decode("utf-8").strip()
        except UnicodeError as error:
            raise RemoteError("Invalid Android package readback") from error

    def busy():
        text = android("dumpsys", "package", "installs")
        _, start, rest = text.partition("Active install sessions:")
        active, finish, _ = rest.partition("Finalized install sessions:")
        if not start or not finish:
            raise RemoteError("Cannot verify Android install sessions")
        if not active.strip():
            return False
        sessions = re.split(r"(?m)^[ \t]*Active Session [0-9]+:[ \t]*$", active)
        if len(sessions) < 2 or sessions[0].strip():
            return True
        return any(re.findall(r"\bmDestroyed=(\w+)", item) != ["true"]
                   or re.findall(r"\bmStageDirInUse=(\w+)", item) != ["false"]
                   or set(re.findall(r"\bisStaged=(\w+)", item)) != {"false"}
                   for item in sessions[1:])

    def observe():
        bound()
        if android("am", "get-current-user") != "0":
            raise DeviceChanged("Android user changed during APK deployment")
        occupied = busy()
        listing = android("pm", "list", "packages", "-f", "--user", "0", package)
        paths = []
        for line in listing.splitlines():
            prefix, sep, name = line.rpartition("=")
            if name == package:
                if not sep or not prefix.startswith("package:"):
                    raise RemoteError("Invalid APK package listing")
                paths.append(prefix[len("package:"):])
        if not paths:
            bound()
            return None, occupied
        if len(paths) != 1 or not APK_PATH.fullmatch(paths[0]) or ".." in paths[0]:
            raise RemoteError("Cannot verify installed package path")
        path = paths[0]
        if android("pm", "path", "--user", "0", package) != "package:" + path:
            raise RemoteError("Installed package changed during readback")
        digest = android("sha256sum", path, timeout=40).split()
        if len(digest) != 2 or digest[1] != path or not re.fullmatch(r"[a-f0-9]{64}", digest[0]):
            raise RemoteError("Cannot verify installed APK digest")
        size = android("stat", "-c", "%s", path)
        if not re.fullmatch(r"[1-9][0-9]*", size):
            raise RemoteError("Cannot verify installed APK size")
        details = android("dumpsys", "package", package)
        updated = re.findall(r"(?m)^\s*lastUpdateTime=([^\r\n]{1,100})$", details)
        if len(updated) != 1:
            raise RemoteError("Cannot verify APK installation time")
        installers = android("pm", "list", "packages", "-i", "--user", "0", package)
        records = [line.split() for line in installers.splitlines()
                   if line.split()[:1] == ["package:" + package]]
        if (len(records) != 1 or len(records[0]) != 2
                or not records[0][1].startswith("installer=")):
            raise RemoteError("Cannot verify APK installer package")
        if android("pm", "path", "--user", "0", package) != "package:" + path:
            raise RemoteError("Installed package changed during readback")
        occupied = busy() or occupied
        bound()
        return (path, updated[0], digest[0], int(size), records[0][1][len("installer="):]), occupied

    def init_starttime():
        # comm (field 2) can contain spaces and parentheses. The last closing
        # parenthesis separates it from the ordinary stat fields.
        raw = android("cat", "/proc/1/stat", timeout=8)
        name, separator, tail = raw.rpartition(") ")
        fields = tail.split()
        if (not separator or not name.startswith("1 (") or "\n" in raw
                or len(fields) < 20 or not re.fullmatch(r"[A-Za-z]", fields[0])
                or not re.fullmatch(r"[1-9][0-9]*", fields[19])):
            raise RemoteError("Cannot verify the Android init process before recovery")
        return int(fields[19])

    def release_session():
        nonlocal cid, identity, restarted
        while True:
            try:
                note("Checking the active installation for the selected APK")
                return recover_stale_session(android, bound, expected)
            except SessionRecent as pending:
                delay = min(15, max(1, pending.wait_seconds), remaining())
                note("Waiting for the current Android installation to finish")
                time.sleep(delay)
                _, occupied = observe()
                if not occupied:
                    return True
            except SessionStillInUse as proof:
                permitted = expected.get("_can_restart")
                if restarted or not callable(permitted) or not permitted():
                    raise RemoteError("The verified abandoned session requires a device restart") from proof
                verify_stalled_session(android, bound, expected, proof)
                bound()
                if not permitted():
                    raise RemoteError("A device script started before installation recovery")
                if remaining() < 450:
                    raise RemoteError("Insufficient recovery time for a complete device restart")
                prior_cid = cid
                prior_init = init_starttime()
                bound()
                if not permitted():
                    raise RemoteError("A device script started before installation recovery")
                restarted = True
                note("Restarting this device once to release its verified abandoned installation")
                stop_error, up_error = None, None
                try:
                    ssh.root([LAUNCHER, "run", str(device_id), "--", "stop"],
                             timeout=min(120, remaining()), capture=65536)
                except (RemoteError, OSError) as error:
                    stop_error = error
                # Once stop was sent, always attempt to return the device to its
                # previous running state, including after an uncertain reply.
                try:
                    ssh.root([LAUNCHER, "run", str(device_id), "--", "up"],
                             timeout=min(300, max(30, deadline - time.monotonic())),
                             capture=65536)
                except (RemoteError, OSError) as error:
                    up_error = error
                if isinstance(stop_error, Cancelled):
                    raise stop_error
                if isinstance(up_error, Cancelled):
                    raise up_error
                until = time.monotonic() + min(90, remaining())
                while time.monotonic() < until:
                    try:
                        rows = [row for row in inventory() if row["id"] == device_id]
                        if len(rows) > 1 or rows and any(
                                rows[0].get(key) != value for key, value in logical_identity.items()):
                            raise DeviceChanged("Device identity changed during installation recovery")
                        if rows and rows[0].get("status") == "running":
                            new_cid = rows[0].get("container_id")
                            if not isinstance(new_cid, str) or not re.fullmatch(r"[a-f0-9]{64}", new_cid):
                                raise DeviceChanged("Device container is unverified after recovery")
                            identity, cid = rows[0], new_cid
                            bound()
                            if (android("getprop", "sys.boot_completed") == "1"
                                    and (cid != prior_cid or init_starttime() != prior_init)):
                                _, occupied = observe()
                                if not occupied:
                                    note("Device recovered with a new Android process and no active installation session")
                                    return True
                    except (Cancelled, DeviceChanged):
                        raise
                    except (RemoteError, OSError):
                        pass  # The same device can be temporarily unavailable while booting.
                    time.sleep(min(2, max(0, until - time.monotonic()), remaining()))
                raise RemoteError("Android restart or installation release was not confirmed by live state") from (
                    up_error or stop_error)

    before, occupied = observe()
    if occupied:
        release_session()
        before, occupied = observe()
        if occupied:
            raise RemoteError("Android has an active or unrecognized install session")
    def correct_state(state, occupied):
        return (state is not None and not occupied
                and state[2:] == (expected["sha256"], expected["size"], INSTALLER))

    def recovered_receipt():
        return {
            "schema": "dev.xenoid.research-app/v1", "action": "install", "ok": True,
            "packageName": package, "sha256": expected["sha256"],
            "sizeBytes": expected["size"], "apkCount": 1, "recovered": True,
            "installerPackage": INSTALLER, "recoveryRestart": restarted,
        }, True

    for attempt in range(2):
        bound()
        receipt, original_error = None, None
        try:
            result = ssh.root([LAUNCHER, "run", str(device_id), "--", "app", "install", target],
                              timeout=min(300, remaining()), capture=65536)
            try:
                value = json.loads(result.stdout)
            except (ValueError, TypeError, UnicodeError):
                value = None
            if (not result.code and isinstance(value, dict) and value.get("ok") is True
                    and value.get("schema") == "dev.xenoid.research-app/v1"
                    and value.get("action") == "install" and value.get("packageName") == package
                    and value.get("sha256") == expected["sha256"]
                    and value.get("sizeBytes") == expected["size"] and value.get("apkCount") == 1):
                receipt = value
            elif isinstance(value, dict) and value.get("ok") is True:
                raise ReceiptMismatch("Official APK receipt differs from the selected APK")
            else:
                original_error = RemoteError("Official installer did not confirm the selected APK")
        except (Cancelled, ReceiptMismatch):
            raise
        except RemoteError as error:
            original_error = error

        previous = None
        for delay in RECOVERY_DELAYS:
            if delay:
                time.sleep(min(delay, remaining()))
            try:
                after, occupied = observe()
            except (Cancelled, DeviceChanged):
                raise
            except (RemoteError, OSError):
                previous = None
                continue
            correct = correct_state(after, occupied)
            if correct:
                if receipt is not None:
                    return {**receipt, "recoveryRestart": restarted}, True
                changed = before is None or after[:2] != before[:2]
                if changed and previous == after:
                    return recovered_receipt()
            previous = after if correct else None
        if attempt == 0 and occupied:
            note("Recovering a pending native installation before one bounded retry")
            if release_session():
                fresh, occupied = observe()
                if occupied:
                    raise RemoteError("Android install session did not release before retry")
                if correct_state(fresh, False) and (before is None or fresh[:2] != before[:2]):
                    time.sleep(min(1, remaining()))
                    confirmed, occupied = observe()
                    if confirmed == fresh and not occupied:
                        return recovered_receipt()
                before = fresh
                note("Retrying once through the same native APK installer")
                continue
        break
    if original_error is not None:
        raise RemoteError("Native APK installation remains unconfirmed; original method was preserved") from original_error
    raise RemoteError("Installed APK or installer package verification failed")
