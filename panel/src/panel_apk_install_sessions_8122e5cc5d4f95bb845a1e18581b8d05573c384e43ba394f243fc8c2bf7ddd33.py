"""Release one stale session for the exact APK before a native install retry."""
import re
import time

from remote import Cancelled, RemoteError


MIN_AGE_SECONDS = 300
STABILITY_SECONDS = 5
RELEASE_SECONDS = 30
POLL_SECONDS = 1
INSTALLER = "com.android.vending"


class SessionStillInUse(RemoteError):
    """A proved, abandoned session still holds its own verified staging path."""
    def __init__(self, session_id, created, path, expected):
        super().__init__("The verified abandoned Android install session still holds its staging directory")
        self.session_id = session_id
        self.created = created
        self.path = path
        self.sha256 = expected["sha256"]
        self.size = expected["size"]


class SessionRecent(RemoteError):
    """The session may still be making normal installation progress."""
    def __init__(self, wait_seconds):
        super().__init__("The active install session is recent or has changed recently")
        self.wait_seconds = wait_seconds


def _field(body, key):
    values = re.findall(r"(?<![\w.])" + re.escape(key) + r"=([^\s]+)", body)
    if len(values) != 1:
        raise RemoteError("Android install session fields are incomplete or ambiguous")
    return values[0]


def _boolean(body, key):
    value = _field(body, key)
    if value not in ("true", "false"):
        raise RemoteError("Android install session state is unrecognized")
    return value == "true"


def _records(text):
    """Keep live records separate from historical and finalized sessions."""
    starts = list(re.finditer(r"(?m)^Active install sessions:[ \t]*$", text))
    ends = list(re.finditer(r"(?m)^Finalized install sessions:[ \t]*$", text))
    if len(starts) != 1 or len(ends) != 1 or ends[0].start() < starts[0].end():
        raise RemoteError("Cannot read the active Android install sessions")
    active = text[starts[0].end():ends[0].start()]
    parts = re.split(r"(?m)^[ \t]*Active Session ([1-9][0-9]{0,9}):[ \t]*$", active)
    if parts[0].strip() or len(parts) % 2 != 1:
        raise RemoteError("Android install session list is unrecognized")
    records = []
    seen = set()
    for session_id, body in zip(parts[1::2], parts[2::2]):
        if session_id in seen or not body.strip():
            raise RemoteError("Android install sessions are ambiguous")
        seen.add(session_id)
        destroyed = _boolean(body, "mDestroyed")
        in_use = _boolean(body, "mStageDirInUse")
        records.append({
            "id": session_id, "body": body, "destroyed": destroyed, "in_use": in_use,
            "stable": " ".join(body.split()),
        })
    return records


def _live(records):
    return [record for record in records if not record["destroyed"] or record["in_use"]]


def _snapshot(android, guard, *, timeout=10):
    guard()
    text = android("dumpsys", "package", "installs", timeout=timeout)
    guard()
    return _records(text)


def _owner(record, expected):
    body = record["body"]
    if (_field(body, "userId") != "0"
            or _field(body, "mOriginalInstallerUid") != "0"
            or _field(body, "mInstallerUid") != "0"
            or _field(body, "mOriginalInstallerPackageName") != INSTALLER
            or _boolean(body, "isMultiPackage")
            or _boolean(body, "isStaged")
            or not _boolean(body, "mCommitted")
            or _field(body, "mParentSessionId") != "-1"
            or _field(body, "mChildSessionIds") != "[]"):
        raise RemoteError("The active install session is not an eligible native APK session")
    stage = "/data/app/vmdl" + record["id"] + ".tmp"
    if _field(body, "stageDir") != stage:
        raise RemoteError("The active install session has an unexpected staging directory")
    package = expected.get("package")
    reported = _field(body, "appPackageName")
    if reported != "null" and reported != package:
        raise RemoteError("The active install session belongs to another package")
    return stage + "/base.apk"


def _candidate(record, android, expected):
    body = record["body"]
    path = _owner(record, expected)
    created, updated = (_field(body, name) for name in ("createdMillis", "updatedMillis"))
    now = android("date", "+%s%3N", timeout=5).strip()
    if not all(re.fullmatch(r"[0-9]{1,20}", value) for value in (created, updated, now)):
        raise RemoteError("Cannot determine the age of the Android install session")
    created, updated, now = map(int, (created, updated, now))
    if not 0 < created <= updated <= now:
        raise RemoteError("The Android install session clock is inconsistent")
    if updated > now - MIN_AGE_SECONDS * 1000:
        raise SessionRecent((updated + MIN_AGE_SECONDS * 1000 - now) / 1000)
    return path, created


def _verify_stage(android, path, expected):
    if android("readlink", "-f", path, timeout=5).strip() != path:
        raise RemoteError("The active install session APK path is not a regular staging path")
    info = android("stat", "-c", "%F|%s", path, timeout=5).strip()
    if info != "regular file|" + str(expected["size"]):
        raise RemoteError("The active install session APK size does not match the selected file")
    if android("sha256sum", path, timeout=15).split() != [expected["sha256"], path]:
        raise RemoteError("The active install session APK does not match the selected file")


def recover_stale_session(android, guard, expected):
    """Cancel one unchanged, old session for these exact APK bytes and await release.

    The operation never deletes staging files and never sends an installation.
    A false return means there was no live session to cancel. A true return
    means one verified matching session has released its staging directory.
    """
    if (not isinstance(expected, dict) or type(expected.get("size")) is not int
            or expected["size"] < 1 or not isinstance(expected.get("sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", expected["sha256"])):
        raise RemoteError("Cannot recover an install session without the exact selected APK")
    records = _snapshot(android, guard)
    live = _live(records)
    if not live:
        return False
    if len(live) != 1:
        raise RemoteError("Multiple Android install sessions are active")
    first = live[0]
    path, created = _candidate(first, android, expected)
    _verify_stage(android, path, expected)
    guard()
    time.sleep(STABILITY_SECONDS)
    current = _live(_snapshot(android, guard))
    if not current:
        return True
    if len(current) != 1 or current[0]["id"] != first["id"] or current[0]["stable"] != first["stable"]:
        raise RemoteError("The Android install session changed before recovery")
    second_path, second_created = _candidate(current[0], android, expected)
    if (second_path, second_created) != (path, created):
        raise RemoteError("The Android install session identity changed")
    _verify_stage(android, path, expected)
    guard()
    if not first["destroyed"]:
        try:
            android("pm", "install-abandon", first["id"], timeout=15)
        except Cancelled:
            raise
        except RemoteError:
            # A lost reply must not cause another abandon request. Read Android's
            # state and accept only observed release of the original session.
            pass
    guard()
    deadline = time.monotonic() + RELEASE_SECONDS
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        records = _snapshot(android, guard, timeout=min(5, remaining))
        live = _live(records)
        if not live:
            return True
        if len(live) != 1 or live[0]["id"] != first["id"]:
            raise RemoteError("Another Android install session appeared during recovery")
        body = live[0]["body"]
        if (_field(body, "createdMillis") != str(created)
                or _owner(live[0], expected) != path):
            raise RemoteError("The Android install session identity changed during recovery")
        if time.monotonic() >= deadline:
            break
        time.sleep(min(POLL_SECONDS, max(0, deadline - time.monotonic())))
    if live[0]["destroyed"] and live[0]["in_use"]:
        raise SessionStillInUse(first["id"], created, path, expected)
    raise RemoteError("The abandoned Android install session is still active or its staging directory is in use")


def verify_stalled_session(android, guard, expected, proof):
    """Recheck the proved abandoned session immediately before a lifecycle restart."""
    live = _live(_snapshot(android, guard))
    if (len(live) != 1 or live[0]["id"] != proof.session_id
            or not live[0]["destroyed"] or not live[0]["in_use"]):
        raise RemoteError("The abandoned session changed before device recovery")
    path, created = _candidate(live[0], android, expected)
    if (path, created) != (proof.path, proof.created):
        raise RemoteError("The abandoned session identity changed before device recovery")
    _verify_stage(android, path, expected)
    guard()
