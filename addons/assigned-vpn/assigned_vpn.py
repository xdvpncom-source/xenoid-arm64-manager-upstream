"""Test the VPN APK assigned to this device by Xenoid Fleet.

The controller owns APK selection, including percentage rollout. The SDK
matches the installed file to the assigned archive. Each round resolves its
launcher independently and verifies Android's VPN owner and the app's UI.
"""
import hashlib
import math
import os
import re
import signal
import shlex
import time
from xenoid_device import Device

RUN_SETTINGS = {"repeat_count": 0, "interval": 10, "initial_delay": 0, "timeout": 400,
                "command_timeout": 60, "verify_apk": True, "package": None}
APP_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
BUDGET = 300
RECOVERY_BUDGET = 30
WORK_BUDGET = BUDGET - RECOVERY_BUDGET
MAX_CONNECTS = 3
RETRY_QUIET = 6
RETRY_RESERVE = 55

CONNECTED_QUIET_SECONDS = 5            # Catch late same-window popups after verified connection.

CONNECTED_ROUTE_POLL_SECONDS = 5       # Poll the assigned route independently from the UI.

POLL_SECONDS = 2

ACTION_COOLDOWN_SECONDS = 2

EXISTING_CONNECTION_IDLE_SECONDS = 20
FAILED_ATTEMPT_IDLE_SECONDS = 20
FOREGROUND_REPEAT_ROUNDS = False
BACKGROUND_VERIFIED_CONNECTIONS = False
BACKGROUND_ROUTE_QUIET_SECONDS = 15
ROUND_DISCONNECT_SECONDS = 90
STAGE_STALL_SECONDS = 120
AD_STALL_SECONDS = 45
RECOVERY_SETTLE_SECONDS = 12
STORE_GRACE_SECONDS = 3
MAX_NOTIFICATION_BACKS = 3

MISSING_AD_HIERARCHY_GRACE_SECONDS = 30

PLAY_LICENSE_ACTIVITY = "com.pairip.licensecheck.LicenseActivity"

CONNECT_WORDS = {"connect", "اتصال", "وصل شدن"}
DISCONNECT_WORDS = {"disconnect", "قطع اتصال"}

NOTIFICATION_PACKAGES = {"com.android.permissioncontroller", "com.google.android.permissioncontroller",
                         "com.android.packageinstaller", "com.google.android.packageinstaller"}

VPN_PACKAGE = "com.android.vpndialogs"

VPN_CONFIRM = VPN_PACKAGE + "/com.android.vpndialogs.ConfirmDialog"

VPN_SNAPSHOT_MAX_SECONDS = 5

CRASH_FOCUS_COMMAND = ["shell", "dumpsys window displays | grep -E 'mCurrentFocus=|mFocusedApp='"]

CRASH_FOCUS_HINTS = {"application error", "application not responding", "apperrordialog",
                     "appnotrespondingdialog", "keeps stopping", "has stopped"}

def normalized(value):
    return " ".join(str(value).replace("\u200c", " ").split()).casefold()

def labels(control):
    return {normalized(control.get(key, "")) for key in ("text", "content_desc")} - {""}

def vpn_request_matches(activities, package, uid, user, display):
    """Match the resumed system activity to its own history entry and launching app."""
    sections = re.split(r"(?m)^[ \t]*Display #(\d+) \(activities from top to bottom\):[ \t]*$", activities)
    matches = [body for number, body in zip(sections[1::2], sections[2::2]) if number == str(display)]
    if len(matches) != 1:
        return False
    body = matches[0]
    resumed = re.findall(r"(?m)^[ \t]*(?:topResumedActivity|mResumedActivity)[ \t]*[:=][ \t]*(.*)$", body)
    component = r"com\.android\.vpndialogs/(?:com\.android\.vpndialogs)?\.ConfirmDialog"
    marker = re.compile(r"ActivityRecord\{([a-fA-F0-9]+) u" + str(user) + " " + component + r"\}? t(\d+)\b")
    active = [marker.match(line) for line in resumed]
    if not active or not all(active) or len({entry.groups() for entry in active}) != 1:
        return False
    # The activity token is not the WindowManager token in the UI snapshot.
    history = re.split(r"(?m)^[ \t]*\*?[ \t]*Hist[ \t]+#\d+:[ \t]*", body)[1:]
    records = [part for part in history if (match := marker.match(part)) and match.groups() == active[0].groups()]
    if len(records) != 1:
        return False
    record = records[0]
    launch = re.findall(r"(?m)^[ \t]*launchedFromUid=(\d+) launchedFromPackage=(\S+)([^\n]*)$", record)
    if len(launch) != 1 or launch[0][:2] != (str(uid), package):
        return False
    users = re.findall(r"\buserId=(\d+)\b", launch[0][2])
    # resultTo is the old result receiver, not the current dialog. Android can
    # retain its ActivityRecord with "t-1 f" after the original task closed.
    # Only use it to detect a conflicting user or package. Its task is immaterial.
    receivers = re.findall(r"(?m)^[ \t]*resultTo=(.*)$", record)
    if receivers and (len(receivers) != 1 or not re.match(
            r"ActivityRecord\{[a-fA-F0-9]+ u" + str(user) + " " + re.escape(package)
            + r"/[.\w$]+(?=\}|\s|$)", receivers[0])):
        return False
    return users == [str(user)] or (not users and bool(receivers))

def bounds(control):
    box = control.get("bounds")
    if (isinstance(box, (tuple, list)) and len(box) == 4
            and all(isinstance(value, (int, float)) for value in box)
            and box[2] > box[0] and box[3] > box[1]):
        return tuple(box)
    return None

def center(box):
    return int((box[0] + box[2]) / 2), int((box[1] + box[3]) / 2)

def controls(window):
    return [control for control in window.get("controls", ())
            if control.get("enabled", False) and bounds(control)]

def text_contains(window, needles):
    return any(needle in value for control in window.get("controls", ())
               for value in labels(control) for needle in needles)

class PlayLicenseRequired(Exception):
    """Block this attempt without closing the licensing UI or clearing app data."""

def is_play_license(window):
    # The license activity runs inside the assigned package. Its Close button
    # finishes the entire app task. Never treat it as a dismissible popup.
    if not isinstance(window, dict):
        return False
    for source in (window, window.get("focus_observation")):
        if isinstance(source, dict) and str(source.get("component", "")).partition("/")[2] == PLAY_LICENSE_ACTIVITY:
            return True
    return False

def license_in_focus(focus):
    return bool(re.search(r"(?m)^[ \t]*m(?:CurrentFocus|FocusedApp)=[^\n]*/"
                          + re.escape(PLAY_LICENSE_ACTIVITY) + r"(?=[\s}]|$)", str(focus)))

def is_notification(window):
    return (window.get("package") in NOTIFICATION_PACKAGES
            and text_contains(window, {"notification", "notifications", "اعلان", "نوتیفیکیشن"}))

class AttemptExpired(BaseException):
    """Leave nested SDK and UI retry handlers without replaying an action."""

def expire_attempt(signum, frame):
    raise AttemptExpired()


class HardRoundExpired(BaseException):
    """Leave all cleanup/RPC handlers at the original 300-second round limit."""


def terminal_marker(message):
    """Never wait on an SDK request or a full output pipe at a terminal fence."""
    try:
        blocking = os.get_blocking(1)
        os.set_blocking(1, False)
        try:
            os.write(1, (message + "\n").encode())
        finally:
            os.set_blocking(1, blocking)
    except OSError:
        pass


class RoundBudget:
    def __init__(self):
        self.started = time.monotonic()
        self.work_deadline = self.started + WORK_BUDGET
        self.deadline = self.started + BUDGET
        self.recovery_deadline = self.deadline
        self.recovering = False

    def arm(self):
        until = self.recovery_deadline if self.recovering else self.work_deadline
        remaining = until - time.monotonic()
        if remaining <= 0:
            self.expire(None, None)
        signal.setitimer(signal.ITIMER_REAL, remaining)

    def recovery(self):
        if not self.recovering:
            self.recovery_deadline = min(self.deadline, time.monotonic() + RECOVERY_BUDGET)
        self.recovering = True
        self.arm()

    def expire(self, signum, frame):
        if self.recovering or time.monotonic() >= self.deadline:
            terminal_marker("QA attempt failed: hard round deadline reached after 300s"
                            if time.monotonic() >= self.deadline else
                            "QA attempt failed: bounded recovery deadline reached within 300s round limit")
            raise HardRoundExpired()
        self.recovery()
        raise AttemptExpired()

"""Passive observations from Android dumpsys connectivity, without network probes."""

import ipaddress
import re


def _vpn_default_kind(action, family, iface):
    action = re.sub(r"\s+mtu\s+[0-9]+$", "", action, flags=re.I)
    if action.lower() in ("unreachable", "prohibit", "blackhole"):
        return "blocked"
    via = re.fullmatch(r"->\s+(\S+)\s+(\S+)", action)
    if not via or via[2] != iface:
        return "unknown"
    try:
        gateway = ipaddress.ip_address(via[1])
    except ValueError:
        return "unknown"
    if gateway.version != family or gateway.is_multicast or gateway.is_loopback:
        return "unknown"
    return "routed"


def _vpn_route_families(link, iface):
    # Stacked links have their own route lists. Only the primary link counts.
    primary = re.split(r"\b(?:Stacked|InterfaceName):|\}\}", link, maxsplit=1)[0]
    routes = re.findall(r"\bRoutes:\s*\[([^\[\]]*)\]", primary)
    if len(routes) != 1:
        return "unknown", "unknown"
    kinds = {4: set(), 6: set()}
    if routes[0].strip():
        for route in routes[0].split(","):
            fields = route.split(maxsplit=1)
            if not fields:
                return "unknown", "unknown"
            prefix = fields[0]
            try:
                subnet = ipaddress.ip_network(prefix)
            except ValueError:
                if ":" in prefix:
                    kinds[6].add("unknown")
                elif "." in prefix:
                    kinds[4].add("unknown")
                else:
                    return "unknown", "unknown"
                continue
            if subnet.prefixlen == 0:
                action = fields[1].strip() if len(fields) == 2 else ""
                kinds[subnet.version].add(_vpn_default_kind(action, subnet.version, iface))

    def status(values):
        if not values:
            return "missing"
        return next(iter(values)) if len(values) == 1 else "unknown"

    return status(kinds[4]), status(kinds[6])


def _network_signals(line):
    """Keep the live network state and capability tokens in their own fields."""
    record = re.fullmatch(r"NetworkAgentInfo\{network\{[0-9]+\}\s+(.+)\}", line)
    if not record or line.count("{") != line.count("}"):
        return None
    body = record[1]
    for marker in (r"\bni\{", r"\bnc\{", r"\bTransports:", r"\bCapabilities:"):
        if len(re.findall(marker, body)) != 1:
            return None
    state = re.search(r"\bni\{([^}]*)\}", body)
    network = re.search(r"\bnc\{\[(.*?)\]\}", body)
    if not state or not network:
        return None
    # Match the entire value. Historical policy flags elsewhere in the record
    # and incomplete capability names must not count as current validation.
    tokens = r"([A-Z0-9_]+(?:[&|][A-Z0-9_]+)*)"
    fields = re.search(r"\bTransports:\s*" + tokens + r"\s+Capabilities:\s*" + tokens
                       + r"(?=\s|$)", network[1])
    if not fields:
        return None
    transports, capabilities = (re.split(r"[&|]", field) for field in fields.groups())
    if (len(transports) != len(set(transports)) or len(capabilities) != len(set(capabilities))
            or {"VALIDATED", "NOT_VALIDATED"}.issubset(capabilities)):
        return None
    return state[1], transports, capabilities, network[1]


def no_vpn(dump):
    """Retry only after a complete Android snapshot positively excludes an active VPN."""
    sections = re.split(r"(?m)^Current Networks:[ \t]*\r?$", dump)
    if len(sections) != 2:
        return False
    boundary = re.search(r"(?m)^\S[^\r\n]*", sections[1])
    if not boundary or not re.fullmatch(r"[^:{}]+:(?:[ \t].*)?", boundary[0]):
        return False
    seen = False
    for line in sections[1][:boundary.start()].splitlines():
        if line.strip().startswith("NetworkAgentInfo"):
            info = _network_signals(line.strip())
            if not info or "VPN" in info[1] or re.match(r"VPN\b", info[0]):
                return False
            seen = True
    return seen


def no_vpn_evidence(dump):
    """Bind a later native read to these complete, already validated records."""
    if not no_vpn(dump):
        return None
    current = re.split(r"(?m)^Current Networks:[ \t]*\r?$", dump)[1]
    boundary = re.search(r"(?m)^\S[^\r\n]*", current)
    lines = [line.strip() for line in current[:boundary.start()].splitlines()
             if line.strip().startswith("NetworkAgentInfo")]
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()


def vpn_snapshot(dump, uid):
    """Return (handle, tun, IPv4, IPv6, validated) for a unique connected VPN."""
    if not isinstance(dump, str) or not re.fullmatch(r"[0-9]+", str(uid)):
        return None
    sections = re.split(r"(?m)^Current Networks:[ \t]*\r?$", dump)
    if len(sections) != 2:
        return None
    # Reaching EOF after one complete record does not rule out a second VPN.
    boundary = re.search(r"(?m)^\S[^\r\n]*", sections[1])
    if not boundary or not re.fullmatch(r"[^:{}]+:(?:[ \t].*)?", boundary[0]):
        return None
    current = sections[1][:boundary.start()]
    active = []
    for line in current.splitlines():
        line = line.strip()
        if not line.startswith("NetworkAgentInfo"):
            continue
        signals = _network_signals(line)
        if signals is None:
            return None
        info, transports, capabilities, network = signals
        is_vpn = re.match(r"VPN\b", info)
        vpn = "VPN" in transports
        if not is_vpn and not vpn:
            continue
        # A description in "extra:" may contain status-like words.
        state = re.match(r"VPN(?:\[[^\]]*\])?\s+(CONNECTED|DISCONNECTED)(?=\s|$)", info)
        if not state or not vpn or len(re.findall(r"\b(?:CONNECTED|DISCONNECTED)\b", info)) != 1:
            return None
        if state[1] == "DISCONNECTED":
            continue
        active.append((line, network, capabilities))
    if len(active) != 1:
        return None
    line, network, capabilities = active[0]
    for marker in (r"\bOwnerUid:", r"\bhandle\{", r"\blp\{"):
        if len(re.findall(marker, line)) != 1:
            return None
    owner = re.search(r"\bOwnerUid:\s*([0-9]+)(?=\s|$)", network)
    handle = re.search(r"\bhandle\{([1-9][0-9]{0,19})\}", line)
    link = re.search(r"\blp\{\{InterfaceName:\s*(tun[0-9]{1,12})\s+", line)
    if not owner or owner[1] != str(uid) or not handle or not link:
        return None
    ipv4, ipv6 = _vpn_route_families(line[link.end():], link[1])
    return int(handle[1]), link[1], ipv4, ipv6, "VALIDATED" in capabilities


MAX_FOCUS_RETRIES = 2
TRANSIENT_FOCUS_ERRORS = {
    "Native ownership wait exceeded its configured timeout": "ownership_wait",
    "Native ownership verification exceeded its configured timeout": "ownership_check",
    "ADB command deadline expired before sending": "adb_before_send",
    "Device command queue is full": "queue_full",
    "error: device offline": "adb_offline",
}


class FocusReadFailed(Exception):
    """Stop without passing device output into the panel."""


class IdentityReadFailed(Exception):
    """A read-only check before input could not establish the assigned app."""


def focus_failure_reason(error):
    # The host broker serializes these exceptions as a RuntimeError string.
    # No raw runtime errors, device IDs or window contents enter QA events.
    if isinstance(error, TimeoutError):
        return "request_timeout"
    message = str(error)
    if message in ("The assigned Android runtime changed during this iteration",
                   "The registered instance changed while waiting for ownership",
                   "The assigned runtime changed during input readiness"):
        return "runtime_changed"
    if message in ("Device script is stopping", "The registered Android container is stopped"):
        return "stopped"
    if re.fullmatch(r"ADB shell timed out after \d+(?:\.\d+)?(?:e[+-]?\d+)?s", message):
        return "adb_timeout"
    return TRANSIENT_FOCUS_ERRORS.get(message, "unclassified")


def overlay_input_reason(error):
    """Keep broker diagnostics out of panel events, including device identifiers."""
    message = str(error)
    if message.startswith("Xenoid input tap was not confirmed: "):
        return "tap_unconfirmed"
    if message == "Native touch mapping timed out before injection":
        return "mapping_timeout_before_input"
    if message == "Native touch deadline expired before injection":
        return "deadline_before_input"
    return focus_failure_reason(error)


class AssignedAppRequired(RuntimeError):
    """Stop if the exact APK, Android user or application identity is uncertain."""


class AssignedVpnCheck:
    def __init__(self, cycle):
        self.cycle = cycle
        self.previous = None
        self.next_read = float("-inf")
        self.probes = 0
        self.permission_logged = False
        self.last_reason = None
        self.identity = self._identity()
        if self.identity is None:
            raise AssignedAppRequired("Cannot identify the assigned APK on Android user 0")
        # Pin the assigned app to Android user 0 for following operations.
        # The broker owns assignment verification and may cache that proof.
        cycle.device.configure_run(android_user=0, package=cycle.package, verify_apk=True)
        if cycle.device.app_package() != cycle.package or self._identity() != self.identity:
            raise AssignedAppRequired("The installed application changed during verification")
        self.cleanup_identity = None
        try:
            checksum = self._shell("sha256sum", self.identity[0]).split()
        except (RuntimeError, TimeoutError):
            checksum = []
        if (len(checksum) == 2 and re.fullmatch(r"[a-f0-9]{64}", checksum[0])
                and checksum[1] == self.identity[0]):
            # Capture byte identity for this round's bounded cleanup. This is
            # continuity of the SDK-verified assignment, not a new archive proof.
            if self._identity() != self.identity:
                raise AssignedAppRequired("Application identity changed during checksum verification")
            self.cleanup_identity = (*self.identity, checksum[0])

    def _shell(self, *args):
        return self.cycle.device.adb(["shell", *args], timeout=10).strip()

    def launcher(self):
        package = self.cycle.package
        output = self._shell("cmd", "package", "resolve-activity", "--brief", "--user", "0",
                             "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
                             "-p", package)
        components = [line.strip() for line in output.splitlines() if "/" in line]
        if (len(components) != 1 or not re.fullmatch(
                re.escape(package) + r"/\.?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", components[0], re.ASCII)):
            raise AssignedAppRequired("Cannot resolve a unique launcher for the assigned APK")
        return self.cycle.canonical_component(components[0])

    def _identity(self):
        if self._shell("am", "get-current-user") != "0":
            return None
        package = self.cycle.package
        path = self._shell("cmd", "package", "path", "--user", "0", package)
        if not re.fullmatch(r"package:/data/app/[-a-zA-Z0-9._+=~/]+/base\.apk", path) or ".." in path:
            return None
        listing = self._shell("cmd", "package", "list", "packages", "-U", "--show-versioncode",
                              "--user", "0", package)
        # Android filters this list by substring. Only an exact package is eligible.
        rows = [line for line in listing.splitlines() if line.split()[:1] == ["package:" + package]]
        if len(rows) != 1:
            return None
        match = re.fullmatch(r"package:" + re.escape(package)
                             + r"\s+versionCode:([0-9]+)\s+uid:(1[0-9]{4})", rows[0].strip())
        if match:
            return path[8:], int(match[2]), match[1]
        return None

    def _wait(self, reason):
        self.previous = None
        if self.last_reason != reason:
            self.cycle.log("Android VPN check pending: " + reason)
            self.last_reason = reason
        return False

    def _read(self):
        cycle = self.cycle
        if self._identity() != self.identity:
            raise AssignedAppRequired("Android user or APK changed during the VPN check")
        grant = self._shell("cmd", "appops", "get", "--user", "0", cycle.package, "ACTIVATE_VPN")
        if not re.fullmatch(r"ACTIVATE_VPN\s*:\s*allow(?:\s*;[^\n]*)?", grant, re.I):
            return self._wait("grant not confirmed")
        if not self.permission_logged:
            cycle.log("Android VPN permission confirmed by AppOps for the assigned app")
            self.permission_logged = True
        focus = cycle.read_focus("route")
        if license_in_focus(focus):
            raise PlayLicenseRequired()
        # A null foreground during an activity transition is not evidence that
        # the tunnel dropped. The actual user is checked on both sides.
        if (not focus.strip() or VPN_PACKAGE in focus or any(s in normalized(focus) for s in CRASH_FOCUS_HINTS)
                or re.search(r"\bu[1-9][0-9]*\s", focus)):
            return self._wait("system dialog or uncertain device state")
        record = vpn_snapshot(self._shell("dumpsys", "connectivity"), self.identity[1])
        if not record or not record[4] or "routed" not in record[2:4]:
            return self._wait("no validated default route for the assigned UID")
        if self._identity() != self.identity:
            raise AssignedAppRequired("Android user or APK changed during the VPN check")
        return record

    def poll(self, deadline, *, existing=False):
        cycle = self.cycle
        cycle.check_target_crash()
        now = time.monotonic()
        if now >= deadline:
            expire_attempt(None, None)
        if now < self.next_read:
            return False
        self.probes += 1
        self.next_read = now + CONNECTED_ROUTE_POLL_SECONDS
        try:
            record = self._read()
        except (AssignedAppRequired, PlayLicenseRequired):
            raise
        except (RuntimeError, OSError):
            return self._wait("device read unavailable")
        end = time.monotonic()
        if end >= deadline:
            expire_attempt(None, None)
        if not record:
            return False
        if end - now > 10:
            return self._wait("sample too old")
        if self.previous is None or self.previous[0] != record or now - self.previous[1] > 15:
            self.previous = record, end
            self.next_read = end + CONNECTED_QUIET_SECONDS
            self.last_reason = None
            return False
        if now - self.previous[1] < CONNECTED_QUIET_SECONDS:
            return False
        cycle.check_target_crash()
        cycle.vpn_pending = False
        cycle.vpn_route_observed = True
        cycle.log(("Existing assigned VPN route verified " if existing else
                   "Assigned VPN route verified before cleanup ")
                  + f"(Android VALIDATED, probes={self.probes}, IPv4={record[2]}, IPv6={record[3]})")
        return True


LAUNCHER = "com.android.launcher3/com.android.launcher3.uioverrides.QuickstepLauncher"
NOTICE_PACKAGE = "com.android.permissioncontroller"
NOTICE_ACTIVITY = NOTICE_PACKAGE + "/.permission.ui.GrantPermissionsActivity"
NOTICE_WINDOW = NOTICE_PACKAGE + "/" + NOTICE_PACKAGE + ".permission.ui.GrantPermissionsActivity"



def detached_notice(focus, inputs, activities, uid, package, main):
    """Match an unroutable permission request and its same-task assigned caller."""
    def fields(key):
        return re.findall(r"(?m)^[ \t]*" + key + r"=(.+)$", focus)

    windows, apps = fields("mCurrentFocus"), fields("mFocusedApp")
    if len(windows) != 1 or len(apps) != 1:
        return None
    win = re.fullmatch(r"Window\{([a-f0-9]+) u0 " + re.escape(NOTICE_WINDOW) + r"\}", windows[0])
    app = re.fullmatch(r"ActivityRecord\{[a-f0-9]+ u0 " + re.escape(NOTICE_ACTIVITY)
                       + r" t(\d+)\}", apps[0])
    if not win or not app:
        return None
    # The focused app exists but InputDispatcher cannot find a window to
    # receive input. Never send Back or a tap to this phantom dialog.
    # Android can append an entire historical dispatcher dump for its last
    # ANR. Only the single current dispatcher section establishes live focus.
    dispatch = re.split(r"(?m)^Input Dispatcher State:[ \t]*$", inputs)
    if len(dispatch) != 2:
        return None
    live = dispatch[1]
    boundary = re.search(r"(?m)^\S", live)
    if boundary:
        live = live[:boundary.start()]
    for field, expected in (("DispatchEnabled", "true"), ("DispatchFrozen", "false"), ("FocusedDisplayId", "0")):
        if re.findall(r"(?m)^[ \t]*" + field + r":[ \t]*(\S+)[ \t]*$", live) != [expected]:
            return None
    sections = live.split("FocusedApplications:")
    if len(sections) != 2 or not re.match(
            r"\s*displayId=0, name='" + re.escape(apps[0]) + r"', dispatchingTimeout=\d+ms"
            r"\s+FocusedWindows: <none>\s+FocusRequests:\s+displayId=0, name='"
            + win[1] + " " + re.escape(NOTICE_WINDOW) + r"' result='NO_WINDOW'"
            r"\s+Pointer Capture Requested: false\b", sections[1]):
        return None
    displays = re.split(r"(?m)^Display #\d+ \(activities from top to bottom\):", activities)
    if len(displays) != 2 or "Display #0 (activities from top to bottom):" not in activities:
        return None
    body = displays[1]
    if re.findall(r"(?m)^[ \t]*topResumedActivity=(.+)$", body) != apps:
        return None
    entries = re.split(r"(?m)^[ \t]*\* Hist +#\d+: +", body)[1:]
    if len(entries) < 2 or not entries[0] or not entries[1] or entries[0].splitlines()[0] != apps[0]:
        return None
    values = [s.strip() for s in entries[0].splitlines()]
    owners = [s for s in values if s.startswith("launchedFromUid=")]
    returns = [s for s in values if s.startswith("resultTo=")]
    if (len(owners) != 1 or not owners[0].startswith(f"launchedFromUid={uid} launchedFromPackage={package} ")
            or not owners[0].endswith(" userId=0")
            or len(returns) != 1
            or not any(s.startswith("Intent { act=android.content.pm.action.REQUEST_PERMISSIONS ")
                       and "pkg=" + NOTICE_PACKAGE + " " in s for s in values)):
        return None
    result = re.fullmatch(r"resultTo=(ActivityRecord\{[a-f0-9]+ u0 ([\w.$]+/[\w.$]+) t"
                          + app[1] + r"\}) resultWho=@android:requestPermissions: resultCode=\d+", returns[0])
    if not result or Cycle.canonical_component(result[2]) != main:
        return None
    caller = result[1]
    preceding = entries[1].splitlines()[0]
    overlay = None
    if preceding != caller:
        # A first-open ad may sit between the permission request and the
        # MainActivity that requested it. It must be the same assigned UID,
        # package, user and task; never treat an arbitrary visible app as caller.
        ad = re.fullmatch(r"ActivityRecord\{[a-f0-9]+ u0 " + re.escape(package)
                          + r"/com\.google\.android\.gms\.ads\.AdActivity t" + app[1] + r"\}", preceding)
        ad_owners = re.findall(r"(?m)^[ \t]*launchedFromUid=(\d+) launchedFromPackage=(\S+)([^\n]*)$", entries[1])
        if (not ad or len(entries) < 3 or not entries[2] or entries[2].splitlines()[0] != caller
                or len(ad_owners) != 1 or ad_owners[0][:2] != (str(uid), package)
                or re.findall(r"\buserId=(\d+)\b", ad_owners[0][2]) != ["0"]):
            return None
        overlay = preceding
    return win[1], apps[0], caller, overlay


def notice_request_matches(activities, component, package, uid):
    """Use the Android permission request's caller instead of a brand in the UI."""
    sections = re.split(r"(?m)^Display #(\d+) \(activities from top to bottom\):[ \t]*$", activities)
    matches = [body for number, body in zip(sections[1::2], sections[2::2]) if number == "0"]
    if len(matches) != 1:
        return False
    body = matches[0]
    active = re.findall(r"(?m)^[ \t]*topResumedActivity=(.+)$", body)
    if len(active) != 1:
        return False
    hit = re.fullmatch(r"ActivityRecord\{[a-fA-F0-9]+ u0 ([\w.$]+/[\w.$]+) t\d+\}", active[0])
    if not hit or Cycle.canonical_component(hit[1]) != Cycle.canonical_component(component):
        return False
    records = re.split(r"(?m)^[ \t]*\* Hist +#\d+: +", body)[1:]
    if not records or not records[0] or records[0].splitlines()[0] != active[0]:
        return False
    launch = re.findall(r"(?m)^[ \t]*launchedFromUid=(\d+) launchedFromPackage=(\S+)([^\n]*)$", records[0])
    return (len(launch) == 1 and launch[0][:2] == (str(uid), package)
            and re.findall(r"\buserId=(\d+)\b", launch[0][2]) == ["0"])


def owned_unreadable_permission(focus, activities, package, main, uid, pid):
    """Bind an unreadable permission window to its live, same-task requester.

    This proves ownership only.  It never infers the requested permissions or
    authorizes granting them.  The returned digest covers stable activity
    fields that the final guest command must observe again before app close.
    """
    if (not isinstance(focus, str) or not isinstance(activities, str)
            or not isinstance(package, str) or not APP_ID.fullmatch(package)
            or not isinstance(main, str) or type(uid) is not int or not 10000 <= uid <= 19999
            or not isinstance(pid, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", pid)):
        return None
    windows = re.findall(r"(?m)^[ \t]*mCurrentFocus=(.+?)\s*$", focus)
    apps = re.findall(r"(?m)^[ \t]*mFocusedApp=(.+?)\s*$", focus)
    if len(windows) != 1 or len(apps) != 1:
        return None
    win = re.fullmatch(r"Window\{([a-fA-F0-9]{1,32}) u0 " + re.escape(NOTICE_WINDOW) + r"\}", windows[0])
    app = re.fullmatch(r"ActivityRecord\{[a-fA-F0-9]+ u0 " + re.escape(NOTICE_ACTIVITY)
                       + r" t([0-9]+)\}", apps[0])
    if not win or not app:
        return None
    displays = re.split(r"(?m)^Display #([0-9]+) \(activities from top to bottom\):[ \t]*$", activities)
    if len(displays) != 3 or displays[1] != "0":
        return None
    body = displays[2]
    if re.findall(r"(?m)^[ \t]*topResumedActivity=(.+)$", body) != apps:
        return None
    entries = re.split(r"(?m)^[ \t]*\* Hist +#[0-9]+: +", body)[1:]
    if len(entries) < 2 or not entries[0] or entries[0].splitlines()[0] != apps[0]:
        return None
    values = [line.strip() for line in entries[0].splitlines()]
    launch = [line for line in values if line.startswith("launchedFromUid=")]
    result = [line for line in values if line.startswith("resultTo=")]
    intents = [line for line in values if line.startswith("Intent {")]

    def requester(line):
        return (line.startswith(f"launchedFromUid={uid} launchedFromPackage={package} ")
                and re.findall(r"(?:^|\s)launchedFromUid=(\S+)", line) == [str(uid)]
                and re.findall(r"(?:^|\s)launchedFromPackage=(\S+)", line) == [package]
                and re.findall(r"(?:^|\s)userId=(\S+)", line) == ["0"])

    if (len(launch) != 1 or not requester(launch[0]) or len(result) != 1
            or len(intents) != 1
            or not intents[0].startswith("Intent { act=android.content.pm.action.REQUEST_PERMISSIONS ")
            or re.findall(r"\bact=([^\s}]+)", intents[0]) != ["android.content.pm.action.REQUEST_PERMISSIONS"]
            or re.findall(r"\bpkg=([^\s}]+)", intents[0]) != [NOTICE_PACKAGE]
            or [Cycle.canonical_component(x) for x in re.findall(r"\bcmp=([^\s}]+)", intents[0])] != [NOTICE_WINDOW]):
        return None
    receiver = re.fullmatch(r"resultTo=(ActivityRecord\{[a-fA-F0-9]+ u0 ([\w.$]+/[\w.$]+) t"
                            + app[1] + r"\}) resultWho=@android:requestPermissions: resultCode=[0-9]+", result[0])
    if not receiver or Cycle.canonical_component(receiver[2]) != main:
        return None
    caller = receiver[1]
    count = 2
    if entries[1].splitlines()[0] != caller:
        if (len(entries) < 3 or not re.fullmatch(r"ActivityRecord\{[a-fA-F0-9]+ u0 " + re.escape(package)
                + r"/com\.google\.android\.gms\.ads\.AdActivity t" + app[1] + r"\}", entries[1].splitlines()[0])
                or entries[2].splitlines()[0] != caller):
            return None
        owners = [line.strip() for line in entries[1].splitlines() if line.strip().startswith("launchedFromUid=")]
        if len(owners) != 1 or not requester(owners[0]):
            return None
        count = 3
    process = re.compile(r"app=ProcessRecord\{[a-fA-F0-9]+ " + re.escape(pid) + ":"
                         + re.escape(package) + r"/u0a" + str(uid - 10000) + r"\}")
    for entry in entries[1:count]:
        processes = [line.strip() for line in entry.splitlines() if line.strip().startswith("app=")]
        if len(processes) != 1 or not process.fullmatch(processes[0]):
            return None
    stable = ["topResumedActivity=" + apps[0]]
    for entry in entries[:count]:
        lines = [line.strip() for line in entry.splitlines()]
        stable.append(lines[0])
        stable.extend(line for line in lines[1:] if line.startswith(("launchedFromUid=", "Intent {", "resultTo=", "app=")))
    digest = hashlib.sha256(("\n".join(stable) + "\n").encode()).hexdigest()
    return win[1], apps[0], digest, count


def service_exit(lines, pid, after_ms, package):
    """Match both system events. Android logs PID and user in opposite orders."""
    header = r"\s*(\d{10})\.(\d{3})\s+(\d+)\s+\d+\s+I\s+"
    app = re.escape(package)
    crash = re.compile(header + r"am_crash\s*:\s*\[" + re.escape(pid) + r",0," + app
                       + r",-?\d+,android\.app\.RemoteServiceException\$ForegroundServiceDidNotStartInTimeException,"
                       + r"[^,\n]*\b[\w.$]*VpnService\b.*\]\s*")
    died = re.compile(header + r"am_proc_died\s*:\s*\[0," + re.escape(pid) + "," + app + r",.*\]\s*")
    failed = None
    for line in lines.splitlines():
        error = crash.fullmatch(line)
        if error and int(error[1] + error[2]) > after_ms:
            failed = error
        if failed:
            death = died.fullmatch(line)
            if death and death[3] == failed[3] and int(death[1] + death[2]) >= int(failed[1] + failed[2]):
                return True
    return False


ANR_PREFIX = "Application Not Responding: "
ANR_STORE = "com.android.vending"


def fresh_task_scope_matches(info, recents, activities, package, main, identity):
    """Only a dormant, empty task belonging to the exact assigned main is clearable."""
    sections = re.split(r"(?m)^\s*ActivityInfo:\s*$", info)
    if len(sections) != 2:
        return False
    parts = re.split(r"(?m)^\s*ApplicationInfo:\s*$", sections[1])
    if len(parts) != 2:
        return False
    activity, app = parts
    def field(body, name):
        found = re.findall(r"(?:^|\s)" + name + r"=([^\s]+)", body)
        return found[0] if len(found) == 1 else None
    if (field(activity, "packageName") != package or field(app, "packageName") != package
            or Cycle.canonical_component(package + "/" + (field(activity, "name") or "")) != main
            or field(activity, "taskAffinity") not in {"null", package}
            or field(activity, "targetActivity") != "null"
            or field(app, "taskAffinity") not in {"null", package}
            or field(app, "uid") != str(identity[1]) or field(app, "sourceDir") != identity[0]
            or field(app, "versionCode") != identity[2]):
        return False
    if (not recents.startswith("ACTIVITY MANAGER RECENT TASKS")
            or not activities.startswith("ACTIVITY MANAGER ACTIVITIES")
            or not re.search(r"(?m)^Display #0 \(activities from top to bottom\):$", activities)
            or not re.search(r"(?m)^\s*mCurTaskIdForUser=\{[^\n]*\}\s*$", activities)
            or not re.search(r"(?m)^\s*VisibleActivityProcess:\[[^\n]*\]\s*$", activities)):
        return False
    recent_sections = re.split(r"(?m)^\s*Visible recent tasks \(most recent first\):\s*$", recents)
    if len(recent_sections) != 2:
        return False
    primary = recent_sections[0]
    rows = re.split(r"(?m)^\s*\* Recent #\d+: (Task\{[^\n]+\})\s*$", primary)
    if len(rows) < 3:
        return False
    candidates = []
    for header, body in zip(rows[1::2], rows[2::2]):
        intent = re.findall(r"\bI=([\w.$]+/[\w.$]+)", header)
        component = field(body, "mActivityComponent")
        affinities = re.findall(r"\bA=\d+:([^\s}]+)", header) + re.findall(r"(?m)^\s*affinity=\d+:([^\s]+)", body)
        if not (any(value.partition("/")[0] == package for value in intent + [component or ""])
                or package in affinities):
            continue
        task_ids = re.findall(r"#(\d+)\b", header)
        launch_intents = re.findall(r"(?m)^\s*intent=\{[^\n}]*\bcmp=([\w.$]+/[\w.$]+)", body)
        uid = field(body, "effectiveUid")
        expected_uids = {str(identity[1]), "u0a" + str(identity[1] - 10000)}
        if (len(task_ids) != 1 or field(body, "taskId") != task_ids[0]
                or field(body, "userId") != "0" or uid not in expected_uids
                or len(intent) != 1 or Cycle.canonical_component(intent[0]) != main
                or len(launch_intents) != 1 or Cycle.canonical_component(launch_intents[0]) != main
                or not component or Cycle.canonical_component(component) != main
                or any(value != package for value in affinities)
                or re.findall(r"(?m)^\s*Activities=(.*)$", body) != ["[]"]):
            return False
        candidates.append(task_ids[0])
    if len(candidates) != 1:
        return False
    # This root-cause repair is only for a stale empty recent task. Any active
    # assigned/shared task remains outside its scope, even with no live PID.
    active_headers = re.findall(r"(?m)^\s*\* Task\{[^\n]+\}", activities)
    if not any(Cycle.canonical_component(component) == LAUNCHER
               for header in active_headers for component in re.findall(r"\bI=([\w.$]+/[\w.$]+)", header)):
        return False
    for header in active_headers:
        if (re.search(r"#" + candidates[0] + r"\b", header)
                or re.search(r"\bI=" + re.escape(package) + r"/", header)
                or re.search(r"\bA=\d+:" + re.escape(package) + r"(?:\s|})", header)):
            return False
    if re.search(r"ActivityRecord\{[^\n}]*\bu\d+ " + re.escape(package) + r"/", activities):
        return False
    return True


def _anr_focus(focus, package, *, allow_permission_underlay=False, allow_store_underlay=False):
    """Only live, single-display WM focus, never history or a process suffix."""
    lines = [line.strip() for line in focus.splitlines() if line.strip()]
    current = [line for line in lines if line.startswith("mCurrentFocus=")]
    apps = [line for line in lines if line.startswith("mFocusedApp=")]
    if (len(current) != 1 or len(apps) > 1 or len(lines) != 1 + len(apps)
            or license_in_focus(focus)):
        return None
    if apps:
        app = re.fullmatch(r"mFocusedApp=ActivityRecord\{[a-fA-F0-9]+ u0 ([\w.$]+/[\w.$]+)(?:\s[^{}]*)?\}", apps[0])
        if not app:
            return None
        component = Cycle.canonical_component(app[1])
        own = app[1].partition("/")[0] == package
        # A system ANR is the current focused window. Android can leave its
        # underlying ActivityRecord at a detached permission request, even
        # though the ANR explicitly names the assigned process. This grants no
        # authority to interact with that permission activity.
        permission = allow_permission_underlay and any(
            component == owner + "/" + owner + ".permission.ui.GrantPermissionsActivity"
            for owner in NOTIFICATION_PACKAGES)
        store = allow_store_underlay and component in {
            "com.android.vending/com.google.android.finsky.unauthenticated.activity.UnauthenticatedMainActivity",
            "com.android.vending/com.google.android.finsky.activities.MainActivity",
        }
        if not own and not permission and not store:
            return None
    hit = re.fullmatch(r"mCurrentFocus=Window\{([a-fA-F0-9]{1,32}) u0 " + re.escape(ANR_PREFIX + package) + r"\}", current[0])
    return hit[1] if hit else None


def recover_anr(cycle, deadline):
    """Recover only the assigned app's live ANR, preserving data and budgets."""
    check, device = cycle.check, cycle.device

    def focus():
        return _anr_focus(cycle.read_focus("anr"), cycle.package,
                          allow_permission_underlay=True, allow_store_underlay=True)

    token = focus()
    if (not token or time.monotonic() + RETRY_RESERVE + 3 >= deadline
            or getattr(cycle, "reopened", False)
            or getattr(cycle, "anr_restart_requested", False)):
        return False
    pid = check._shell("pidof", cycle.package)
    if (not re.fullmatch(r"[1-9][0-9]{0,8}", pid) or (cycle.attempt and cycle.attempt[0] != pid)
            or AssignedVpnCheck(cycle).identity != check.identity):
        return False
    # Check the live process twice before one official app-close/open.
    # Avoid an unbound system Wait selector: a fresh hierarchy can belong to
    # a different dialog by the time the generic resource tap is dispatched.
    # Restarting may replace the assigned app's tunnel; validate it afresh.
    if (check._identity() != check.identity or check._shell("pidof", cycle.package) != pid
            or focus() != token or time.monotonic() + RETRY_RESERVE + 3 >= deadline):
        return False
    time.sleep(3)
    started = time.monotonic()
    if (device.app_package() != cycle.package or check._identity() != check.identity
            or check._shell("pidof", cycle.package) != pid or focus() != token
            or time.monotonic() - started > 5 or time.monotonic() + RETRY_RESERVE >= deadline):
        cycle.log("ANR recovery deferred: identity, process, focus or budget changed")
        return False
    cycle.anr_restart_requested = True
    check.previous = cycle.retry_observation = None
    check.next_read = float("-inf")
    cycle.log("Android ANR: persistent assigned app ANR, restarting once without clearing data")
    Cycle.close_assigned_app(cycle)
    cycle.reopen(deadline)
    cycle.log("Android ANR: relaunched assigned app; connection requires fresh verification")
    return True


def guarded_store_anr_stop(cycle, token, pid):
    """Stop only user-0 Play Store while its exact ANR and PID still match."""
    if (not isinstance(token, str) or not re.fullmatch(r"[a-fA-F0-9]{1,32}", token)
            or not isinstance(pid, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", pid)):
        raise RuntimeError("Invalid Play Store ANR identity")
    expected = "Window{" + token + " u0 " + ANR_PREFIX + ANR_STORE + "}"
    body = r'''user=$(am get-current-user) || exit 71
if [ "$user" != 0 ]; then printf 'ANR_SKIPPED\n'; exit 0; fi
focus=$(dumpsys window displays | sed -n 's/^[[:space:]]*mCurrentFocus=//p' | sed 's/[[:space:]]*$//') || exit 72
if [ "$focus" != "$1" ]; then printf 'ANR_SKIPPED\n'; exit 0; fi
pid=$(pidof com.android.vending) || { printf 'ANR_SKIPPED\n'; exit 0; }
if [ "$pid" != "$2" ]; then printf 'ANR_SKIPPED\n'; exit 0; fi
am force-stop --user 0 com.android.vending || exit 73
printf 'ANR_STOPPED\n'
'''
    command = shlex.join(["timeout", "-s", "KILL", "5", "sh", "-c", body,
                          "xenoid-store-anr", expected, pid])
    reply = cycle.device.adb(["shell", command], timeout=8)
    if not isinstance(reply, str) or reply.strip() not in {"ANR_STOPPED", "ANR_SKIPPED"}:
        raise RuntimeError("Play Store ANR stop result was not confirmed")
    return reply.strip()


def recover_store_anr(cycle, deadline):
    """Stop only a proven Play Store ANR, preserving the assigned app's data."""
    check, device = cycle.check, cycle.device
    token = _anr_focus(cycle.read_focus("store-anr"), ANR_STORE)
    if (not token or time.monotonic() + RETRY_RESERVE + RECOVERY_SETTLE_SECONDS >= deadline
            or getattr(cycle, "reopened", False)
            or getattr(cycle, "store_anr_stop_requested", False)):
        return False
    pid = check._shell("pidof", cycle.package)
    store_pid = check._shell("pidof", ANR_STORE)
    if (not all(re.fullmatch(r"[1-9][0-9]{0,8}", value) for value in (pid, store_pid))
            or (cycle.attempt and cycle.attempt[0] != pid)
            or AssignedVpnCheck(cycle).identity != check.identity):
        return False

    def unchanged():
        return (device.app_package() == cycle.package and check._identity() == check.identity
                and check._shell("pidof", cycle.package) == pid
                and check._shell("pidof", ANR_STORE) == store_pid
                and _anr_focus(cycle.read_focus("store-anr"), ANR_STORE) == token)

    if not unchanged():
        return False
    time.sleep(1)
    started = time.monotonic()
    if (not unchanged() or time.monotonic() - started > 5
            or time.monotonic() + RETRY_RESERVE + RECOVERY_SETTLE_SECONDS >= deadline):
        return False
    # Reserve the one recovery before input. An unknown reply cannot authorize
    # another stop or an assigned-app close masquerading as a Store stop.
    cycle.store_anr_stop_requested = True
    cycle.reopened = True
    check.previous = cycle.retry_observation = None
    check.next_read = float("-inf")
    try:
        sent = guarded_store_anr_stop(cycle, token, store_pid)
    except (RuntimeError, TimeoutError):
        sent = None
    if sent == "ANR_SKIPPED":
        cycle.log("Play Store ANR changed before guarded stop; no action sent")
        return False
    cycle.log("Play Store ANR: requested guarded Android force-stop for Play Store" if sent == "ANR_STOPPED"
              else "Play Store ANR stop result unconfirmed; observing without replay")
    settle = min(deadline - RETRY_RESERVE, time.monotonic() + RECOVERY_SETTLE_SECONDS)
    while time.monotonic() < settle:
        time.sleep(1)
        live = cycle.read_focus("store-anr-settle")
        if license_in_focus(live):
            raise PlayLicenseRequired()
        if any(hint in normalized(live) for hint in CRASH_FOCUS_HINTS):
            continue
        lines = [line.strip() for line in live.splitlines() if line.strip()]
        current = [line for line in lines if line.startswith("mCurrentFocus=")]
        apps = [line for line in lines if line.startswith("mFocusedApp=")]
        if (len(current) != 1 or len(apps) > 1 or len(lines) != 1 + len(apps)
                or not re.fullmatch(r"mCurrentFocus=Window\{[a-fA-F0-9]{1,32} u0 [\w.$]+/[\w.$]+\}", current[0])):
            continue
        if (check._identity() != check.identity or check._shell("pidof", cycle.package) != pid
                or time.monotonic() + RETRY_RESERVE >= deadline):
            return False
        cycle.reopen(deadline)
        cycle.log("Play Store ANR dismissed; assigned app reopened for fresh connection verification")
        return True
    cycle.log("Play Store ANR remained after bounded stop recovery")
    return False


class ResumeObservation(Exception):
    """Restart observation with fresh window, PID and route samples."""


class Cycle:
    def paired_focus(self, window):
        proof = window.get("focus_observation")
        if (window.get("stable") is not True or not isinstance(proof, dict)
                or proof.get("schema") != "xenoid.wm-focus-observation/v1"
                or proof.get("exact_match") is not True or proof.get("geometry_match") is not True
                or type(proof.get("display_id")) is not int or proof["display_id"] != window.get("display_id")
                or proof.get("package") != window.get("package")
                or not isinstance(proof.get("component"), str) or not isinstance(window.get("component"), str)
                or self.canonical_component(proof.get("component", "")) != self.canonical_component(window.get("component", ""))
                or not isinstance(proof.get("token"), str) or not re.fullmatch(r"[0-9a-fA-F]{1,32}", proof["token"])
                or type(proof.get("user")) is not int or proof["user"] < 0):
            return None
        elapsed = proof.get("elapsed_seconds")
        if type(elapsed) not in (int, float) or not math.isfinite(elapsed) or elapsed < 0:
            return None
        return proof

    @staticmethod
    def canonical_component(value):
        owner, separator, activity = value.partition("/")
        if not separator:
            return value
        return owner + "/" + (owner + activity if activity.startswith(".") else activity)

    def vpn_prompt(self, window, *, phase="initial"):
        """Validate one self-contained Android snapshot and return its stable target."""
        def reject(reason):
            self.log_vpn_wait("no fresh, unobstructed system confirmation button on " + phase + " read: " + reason)
            return None

        if not window or window.get("package") != VPN_PACKAGE:
            return reject("no stable system VPN window")
        focus = self.vpn_return_focus(window)
        if not focus:
            return reject("focus, user or hierarchy not verified")
        if self.canonical_component(window["component"]) != VPN_CONFIRM:
            return reject("unexpected VPN activity")
        proof = window["focus_observation"]
        if proof["elapsed_seconds"] > VPN_SNAPSHOT_MAX_SECONDS:
            return reject("system UI snapshot too old")
        if proof.get("active_application_windows") != 1:
            return reject("active window count not verified")
        buttons = [c for c in window.get("controls", ()) if c.get("resource_id") == "android:id/button1"]
        if len(buttons) != 1:
            return reject("missing or ambiguous positive button")
        button = buttons[0]
        box = bounds(button)
        if (not box or button.get("package") != VPN_PACKAGE or button.get("class_name") != "android.widget.Button"
                or button.get("clickable") is not True or button.get("enabled") is not True
                or button.get("display_id") != focus[1] or button.get("window_type") != "TYPE_APPLICATION"
                or button.get("window_focused") is not True or button.get("window_active") is not True
                or type(button.get("window_id")) is not int or button["window_id"] < 0
                or type(button.get("window_layer")) is not int):
            return reject("positive button not actionable in the focused system window")
        # Accessibility IDs bind nodes to their owner within this one XML dump.
        # A later reader session may assign a different ID to the same WM window.
        owners = [w for w in window.get("windows", ()) if w.get("window_id") == button["window_id"]]
        if (len(owners) != 1 or owners[0].get("root_package") != VPN_PACKAGE
                or owners[0].get("root_node_present_in_XML") is not True
                or owners[0].get("window_active") is not True or owners[0].get("window_focused") is not True
                or owners[0].get("display_id") != focus[1] or owners[0].get("window_type") != "TYPE_APPLICATION"
                or owners[0].get("window_layer") != button["window_layer"]
                or owners[0].get("window_bounds") != button.get("window_bounds")):
            return reject("positive button has no unique matching Android window")
        x, y = center(box)
        area = bounds({"bounds": button.get("window_bounds")})
        if not area or not (area[0] <= x < area[2] and area[1] <= y < area[3]):
            return reject("positive button outside VPN window")
        warnings = [c for c in controls(window) if c.get("package") == VPN_PACKAGE
                    and c.get("resource_id") == VPN_PACKAGE + ":id/warning"]
        if (len(warnings) != 1 or warnings[0].get("window_id") != button["window_id"]
                or warnings[0].get("display_id") != focus[1]
                or warnings[0].get("window_layer") != button["window_layer"]):
            return reject("VPN warning and positive button do not share one window")
        for item in window.get("controls", ()):
            rect = bounds(item)
            if (item is not button and item.get("clickable") and rect
                    and rect[0] <= x < rect[2] and rect[1] <= y < rect[3]):
                return reject("another control covers the positive button")
        for other in window.get("windows", ()):
            rect = bounds({"bounds": other.get("window_bounds")})
            if type(other.get("window_layer")) is not int:
                return reject("unknown window layer")
            if (other["window_layer"] > button["window_layer"]
                    and (not rect or rect[0] <= x < rect[2] and rect[1] <= y < rect[3])):
                return reject("another window covers the positive button")
        # Both reads independently require ConfirmDialog, its warning and button1.
        # Only the OS focus, display geometry, dialog and button bounds cross reads.
        geometry = tuple(proof["geometry"]) if isinstance(proof.get("geometry"), (list, tuple)) else None
        return (focus, proof["token"], geometry, area, box), button

    def log_vpn_wait(self, reason):
        if reason not in self.vpn_wait_reasons:
            self.vpn_wait_reasons.add(reason)
            self.log("Waiting for Android VPN dialog: " + reason)

    def respond_to_vpn(self, window, deadline):
        """One native input at most, for the verified assignment during this launch only."""
        if not self.vpn_setup:
            raise RuntimeError("Android VPN consent required outside connection setup")
        self.vpn_pending = True
        if self.vpn_consent_focus is not None:
            return  # Wait for the first answer to settle. Never replay a tap.
        prompt = self.vpn_prompt(window)
        if not prompt:
            return
        if time.monotonic() - self.last_action < ACTION_COOLDOWN_SECONDS:
            return
        identity, first_button = prompt
        user, display = identity[0]
        if (user != 0 or self.check._identity() != self.check.identity or self.device.app_package() != self.package or not self.current_vpn_user(user)):
            raise RuntimeError("VPN request does not match the assigned APK or Android user")
        listing = self.device.adb(["shell", "pm", "list", "packages", "-U", "--user", str(user), self.package])
        uids = re.findall(r"(?m)^package:" + re.escape(self.package) + r" uid:(\d+)[ \t]*$", listing)
        if len(uids) != 1 or int(uids[0]) != self.check.identity[1] or int(uids[0]) // 100000 != user or not 10000 <= int(uids[0]) % 100000 <= 19999:
            raise RuntimeError("Could not verify the assigned VPN app UID")
        started = time.monotonic()
        activities = self.device.adb(["shell", "dumpsys", "activity", "-a", "activities"])
        if not vpn_request_matches(activities, self.package, uids[0], user, display):
            raise RuntimeError("Android VPN consent required; requester could not be verified")
        # A fresh UI read must still show the same focused window and single enabled button.
        fresh = self.vpn_prompt(self.observe(), phase="verification")
        now = time.monotonic()
        if not fresh:
            return
        if fresh[0] != identity:
            fields = ("user/display", "WindowManager token", "display geometry", "window bounds", "button bounds")
            changes = ", ".join(name for name, a, b in zip(fields, identity, fresh[0]) if a != b)
            self.log_vpn_wait("confirmation window or button changed during verification: " + changes)
            return
        if now - started > VPN_SNAPSHOT_MAX_SECONDS:
            self.log_vpn_wait("confirmation check exceeded the snapshot age limit")
            return
        if deadline is not None and now + POLL_SECONDS >= deadline:
            return
        self.vpn_consent_focus = (user, display)
        self.tap(fresh[1], "Android VPN confirmation for the assigned app")
        if first_button["window_id"] != fresh[1]["window_id"]:
            self.log("VPN confirmation used the fresh button after an accessibility window ID change")
        self.log("Waiting for Android to confirm the VPN grant")

    def vpn_return_focus(self, window):
        """Bind HOME and the resumed app to a complete, matching display and Android user."""
        proof = self.paired_focus(window)
        if (not proof or proof.get("hierarchy_state") != "available" or window.get("truncated")
                or type(proof.get("active_application_windows", 1)) is not int
                or proof.get("active_application_windows", 1) != 1
                or window["component"].partition("/")[0] != window.get("package")
                or self.user not in ("current", str(proof["user"]))):
            return None
        return proof["user"], proof["display_id"]

    def current_vpn_user(self, expected):
        if self.user != "current":
            return self.user == str(expected)
        return self.device.adb(["shell", "am", "get-current-user"]).strip() == str(expected)


    def __init__(self, device):
        self.device = device
        self.deadline = 0
        self.focus_retries = 0
        self.focus_retry_pending = False
        # Always start at the controller binding. Never select by foreground,
        # file name, build type, or a previous iteration's package.
        device.configure_run(package=None, verify_apk=True, android_user=None)
        self.package = device.app_package()
        if not isinstance(self.package, str) or not APP_ID.fullmatch(self.package):
            raise AssignedAppRequired("No valid package for the assigned APK")
        self.user = "current"
        self.last_action = float("-inf")
        self.vpn_setup = False
        self.launch_requested = False
        self.vpn_pending = False
        self.vpn_consent_focus = None
        self.vpn_wait_reasons = set()
        self.last_screen = None
        self.sent = False
        self.notice_back_sent = set()
        self.notice_missing = None
        self.notice_refreshed = False
        self.notice_home_at = float("-inf")
        self.privacy_sent = False
        self.privacy_rechecks = 0
        self.privacy_notice = None
        self.reopened = False
        self.dismissed_sheets = set()
        self.back_sent = {}
        self.native_close_sent = {}
        self.exit_priority_attempts = {}
        self.continue_sent = set()
        self.missing_ad_observation = None
        self.missing_ad_back_sent = set()
        self.overlay_rechecks = 0
        self.overlay_notes = set()
        self.hint = None
        self.pending_return = None
        self.connect_count = 0
        self.attempt = None
        self.existing_connection = None
        self.existing_connection_cleanup_requested = False
        self.close_unconfirmed = False
        self.failure_cleanup_requested = False
        self.reader_recovery_blocked = False
        self.round_ready = not FOREGROUND_REPEAT_ROUNDS
        self.round_disconnect_sent = False
        self.round_disconnect_pid = None
        self.round_disconnect_until = None
        self.round_disconnect_confirm_sent = False
        self.round_disconnect_confirm_key = None
        self.round_off_observation = None
        self.stage_watch = None
        self.retry_observation = None
        self.check = AssignedVpnCheck(self)
        self.main = self.check.launcher()
        self.stalled_ad_observation = None
        self.stalled_ad_back_sent = {}
        self.store_observation = None
        self.store_back_sent = {}
        self.store_return_pending = None
        self.store_reopened = False
        self.log(f"Assigned APK verified: {self.package} versionCode={self.check.identity[2]}")

    def log(self, message):
        self.device.log(message)

    def close_assigned_app(self):
        self.close_unconfirmed = True
        result = self.device.app_close()
        if result is not True:
            raise RuntimeError("Assigned app close result was not confirmed")
        self.close_unconfirmed = False
        return result

    def cleanup_failed_attempt(self, deadline):
        """One fixed-package close inside the original round's recovery reserve."""
        if self.failure_cleanup_requested or self.close_unconfirmed:
            return "unconfirmed"
        if getattr(self, "reader_recovery_blocked", False):
            return "unverified"
        identity = getattr(self.check, "cleanup_identity", None)
        if identity is None or self.check.identity != identity[:3]:
            return "unverified"
        path, uid, version, checksum = identity
        if (not APP_ID.fullmatch(self.package) or not re.fullmatch(r"/data/app/[-a-zA-Z0-9._+=~/]+/base\.apk", path)
                or ".." in path or not re.fullmatch(r"1[0-9]{4}", str(uid))
                or not re.fullmatch(r"[0-9]+", str(version)) or not re.fullmatch(r"[a-f0-9]{64}", checksum)):
            return "unverified"
        seconds = min(20, int(deadline - time.monotonic()) - 2)
        if seconds < 3:
            return "budget"
        try:
            observed = self.device.adb(["shell", "cat", "/proc/uptime"], timeout=min(3, seconds - 2)).split()
            if len(observed) != 2 or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", observed[0]):
                return "unverified"
            guest_deadline = int(float(observed[0])) + int(deadline - time.monotonic()) - 2
        except Exception:
            return "unverified"
        seconds = min(seconds, int(deadline - time.monotonic()) - 2)
        if seconds < 3:
            return "budget"
        expected_pid = self.attempt[0] if self.attempt else ""
        body = r'''set -f
until=$7
changed() { printf 'CLEANUP_CHANGED\n'; exit 0; }
skipped() { printf 'CLEANUP_SKIPPED\n'; exit 0; }
alive() { read uptime rest < /proc/uptime || return 1; [ "${uptime%%.*}" -lt "$until" ]; }
pid_read() {
 p=$(pidof "$1" 2>&1); status=$?
 if [ "$status" -eq 1 ] && [ -z "$p" ]; then printf ABSENT
 elif [ "$status" -eq 0 ] && [ -n "$p" ]; then case "$p" in 0*|*[!0-9]*) return 1;; *) printf '%s' "$p";; esac
 else return 1; fi
}
identity() {
 u=$(am get-current-user) || return 2
 case "$u" in ''|*[!0-9]*) return 2;; esac
 [ "$u" = 0 ] || return 1
 p=$(cmd package path --user 0 "$1") || return 2
 case "$p" in package:/*) ;; *) return 2;; esac
 case "$p" in *'
'*) return 2;; esac
 [ "$p" = "package:$2" ] || return 1
 listing=$(cmd package list packages -U --show-versioncode --user 0 "$1") || return 2
 row=$(printf '%s\n' "$listing" | awk -v p="package:$1" '$1==p {print}') || return 2
 valid=$(printf '%s\n' "$row" | awk -v p="package:$1" '$1==p && NF==3 && $2~/^versionCode:[0-9]+$/ && $3~/^uid:[0-9]+$/ {print "VALID"}') || return 2
 [ "$valid" = VALID ] || return 2
 [ "$row" = "package:$1 versionCode:$4 uid:$3" ] || return 1
 return 0
}
check_identity() {
 identity "$@"; state=$?
 case "$state" in 0) ;; 1) changed;; *) skipped;; esac
}
alive || skipped
check_identity "$@"
pid=$(pid_read "$1") || skipped
[ -z "$6" ] || [ "$pid" = ABSENT ] || [ "$pid" = "$6" ] || skipped
dump=$(dumpsys window displays) || skipped
case "$dump" in *com.pairip.licensecheck.LicenseActivity*) printf 'CLEANUP_LICENSE\n'; exit 0;; esac
focus=$(printf '%s\n' "$dump" | sed -n 's/^[[:space:]]*mCurrentFocus=//p' | sed 's/[[:space:]]*$//') || skipped
case "$focus" in "Window{"*" u0 $1/"*"}"|"Window{"*" u0 Application Not Responding: $1}") ;; *) skipped;; esac
token=${focus#Window\{}; token=${token%% *}
case "$token" in ''|*[!0-9a-fA-F]*) skipped;; esac
[ "${#token}" -le 32 ] || skipped
case "$focus" in *'
'*) skipped;; esac
actual=$(sha256sum "$2") || skipped
actual_hash=${actual%% *}
case "$actual_hash" in ''|*[!0-9a-f]*) skipped;; esac
[ "${#actual_hash}" -eq 64 ] || skipped
actual_name=${actual#* }; actual_name=${actual_name# }
[ "$actual_name" = "$2" ] || skipped
[ "$actual_hash" = "$5" ] || changed
check_identity "$@"
[ "$(pid_read "$1")" = "$pid" ] || skipped
dump=$(dumpsys window displays) || skipped
case "$dump" in *com.pairip.licensecheck.LicenseActivity*) printf 'CLEANUP_LICENSE\n'; exit 0;; esac
fresh=$(printf '%s\n' "$dump" | sed -n 's/^[[:space:]]*mCurrentFocus=//p' | sed 's/[[:space:]]*$//') || skipped
[ "$fresh" = "$focus" ] || skipped
alive || skipped
am force-stop --user 0 "$1" || { printf 'CLEANUP_UNCONFIRMED\n'; exit 0; }
[ "$(pid_read "$1")" = ABSENT ] || { printf 'CLEANUP_UNCONFIRMED\n'; exit 0; }
printf 'CLEANUP_CLOSED\n'
'''
        command = shlex.join(["timeout", "-s", "KILL", str(seconds - 2), "sh", "-c", body,
                              "xenoid-failed-attempt-close", self.package, path, str(uid), str(version), checksum,
                              expected_pid, str(guest_deadline)])
        self.failure_cleanup_requested = True
        self.close_unconfirmed = True
        try:
            result = self.device.adb(["shell", command], timeout=seconds)
        except Exception:
            return "unconfirmed"
        if result == "CLEANUP_LICENSE":
            raise PlayLicenseRequired()
        if result == "CLEANUP_CHANGED":
            raise AssignedAppRequired("Application identity changed during failed-attempt cleanup")
        if result == "CLEANUP_CLOSED":
            self.close_unconfirmed = False
            self.log("Failed attempt app closed without clearing data")
            return "closed"
        return "unconfirmed" if result == "CLEANUP_UNCONFIRMED" else "unverified"

    def screen(self, kind):
        if self.last_screen != kind:
            self.log("Foreground: " + kind)
            self.last_screen = kind

    def wait_for_read_retry(self, reason, label, deadline, reserve):
        # Share the existing per-round limit across WM and package reads.
        transient = reason in TRANSIENT_FOCUS_ERRORS.values() or reason in ("request_timeout", "adb_timeout")
        delay = 1 + self.focus_retries
        if (not transient or self.focus_retries >= MAX_FOCUS_RETRIES
                or time.monotonic() + delay + reserve >= deadline):
            return False
        self.focus_retries += 1
        self.retry_observation = self.check.previous = None
        self.check.next_read = float("-inf")
        self.log(f"{label} observation retry {self.focus_retries} of {MAX_FOCUS_RETRIES}")
        time.sleep(delay)
        return True

    def verify_action_identity(self, stage, deadline):
        """Repeat only the read-only user, package path and UID checks."""
        retried = False
        while True:
            started = time.monotonic()
            if started >= deadline:
                expire_attempt(None, None)
            try:
                identity = self.check._identity()
            except AssignedAppRequired:
                raise
            except (RuntimeError, TimeoutError) as exc:
                reason = focus_failure_reason(exc)
                self.log(f"Identity read failed stage={stage} reason={reason} seconds={time.monotonic()-started:.3f}")
                # Each of the three independent ADB reads can take up to 10 s.
                if not self.wait_for_read_retry(reason, "Identity", deadline, 30):
                    raise IdentityReadFailed() from None
                retried = True
                continue
            if identity != self.check.identity:
                raise AssignedAppRequired("Application identity changed")
            if time.monotonic() >= deadline:
                expire_attempt(None, None)
            if retried:
                # Even a successful retry cannot authorize the old control.
                # Start with a new foreground, including any intervening dialog.
                self.log(f"Identity read recovered stage={stage}, discarding earlier window")
                raise ResumeObservation()
            return

    def read_focus(self, stage):
        """Retry only this read-only WM query, never the action it was guarding."""
        # Keep the short normal poll. Give the next independent poll more time
        # when ownership verification or ADB consumed the previous budget.
        limit = 10 if self.focus_retry_pending else 6
        started = time.monotonic()
        try:
            focus = self.device.adb(CRASH_FOCUS_COMMAND, timeout=limit)
        except (RuntimeError, TimeoutError) as exc:
            reason = focus_failure_reason(exc)
            elapsed = time.monotonic() - started
            self.log(f"Focus read failed stage={stage} reason={reason} seconds={elapsed:.3f} limit={limit}")
            if not self.wait_for_read_retry(reason, "Focus", self.deadline, 10):
                raise FocusReadFailed() from None
            self.focus_retry_pending = True
            # Unwind all nested window, consent and VPN checks. Only the next
            # top-level poll may decide whether any new action is appropriate.
            raise ResumeObservation() from None
        if self.focus_retry_pending:
            self.focus_retry_pending = False
            self.log(f"Focus read recovered stage={stage} seconds={time.monotonic()-started:.3f}")
        return focus

    def check_target_crash(self):
        focus = self.read_focus("guard")
        if license_in_focus(focus):
            raise PlayLicenseRequired()
        if any(s in normalized(focus) for s in CRASH_FOCUS_HINTS):
            if (_anr_focus(focus, self.package, allow_permission_underlay=True, allow_store_underlay=True)
                    and recover_anr(self, self.deadline)):
                raise ResumeObservation()
            if _anr_focus(focus, ANR_STORE) and recover_store_anr(self, self.deadline):
                raise ResumeObservation()
            raise RuntimeError("Android reported an unresponsive or crashed application")

    def observe(self):
        try:
            w = self.device.inspect_window(windows=True, priority=0)
        except RuntimeError as exc:
            reason = focus_failure_reason(exc)
            if reason in ("runtime_changed", "stopped"):
                self.log(f"Focus read failed stage=window reason={reason}")
                raise FocusReadFailed() from None
            if (not FOREGROUND_REPEAT_ROUNDS and not BACKGROUND_VERIFIED_CONNECTIONS
                    and not self.sent and self.connect_count == 0 and self.attempt is None
                    and str(exc).startswith("Android UI inspection failed: ")):
                if self.recover_unreadable_ad():
                    raise FocusReadFailed() from None
                if self.recover_unreadable_permission():
                    raise FocusReadFailed() from None
            self.screen("reader waiting")
            return None
        if not isinstance(w, dict):
            return None
        if is_play_license(w):
            raise PlayLicenseRequired()
        return w

    def passive_ad_after_reader_error(self, deadline):
        """Read only Android state; never infer a hierarchy after reader failure."""
        expected = getattr(self.check, "cleanup_identity", None)
        if not expected:
            return None
        if expected[:3] != self.check.identity:
            raise AssignedAppRequired("Application identity changed during reader recovery")
        path, uid, version, checksum = expected

        def shell(*args):
            left = min(6, int(deadline - time.monotonic()))
            if left < 1:
                raise FocusReadFailed()
            return self.device.adb(["shell", *args], timeout=left).strip()

        user = shell("am", "get-current-user")
        if not re.fullmatch(r"[0-9]+", user):
            return None
        if user != "0":
            raise AssignedAppRequired("Android user changed during reader recovery")
        installed = shell("cmd", "package", "path", "--user", "0", self.package)
        if not re.fullmatch(r"package:/data/app/[-a-zA-Z0-9._+=~/]+/base\.apk", installed):
            return None
        if installed != "package:" + path:
            raise AssignedAppRequired("Application path changed during reader recovery")
        listing = shell("cmd", "package", "list", "packages", "-U", "--show-versioncode", "--user", "0", self.package)
        rows = [line.strip() for line in listing.splitlines() if line.split()[:1] == ["package:" + self.package]]
        if len(rows) != 1 or not re.fullmatch(re.escape("package:" + self.package) + r" versionCode:[0-9]+ uid:[0-9]+", rows[0]):
            return None
        if rows != [f"package:{self.package} versionCode:{version} uid:{uid}"]:
            raise AssignedAppRequired("Application UID or version changed during reader recovery")
        actual = shell("sha256sum", path).split()
        if len(actual) != 2 or not re.fullmatch(r"[a-f0-9]{64}", actual[0]) or actual[1] != path:
            return None
        if actual[0] != checksum:
            raise AssignedAppRequired("Application bytes changed during reader recovery")
        pid = shell("pidof", self.package)
        if (not re.fullmatch(r"[1-9][0-9]{0,8}", pid)
                or self.attempt and self.attempt[0] != pid):
            return None
        network = no_vpn_evidence(shell("dumpsys", "connectivity"))
        if network is None:
            return None
        focus = shell("dumpsys", "window", "displays")
        if license_in_focus(focus):
            raise PlayLicenseRequired()
        component = self.package + "/com.google.android.gms.ads.AdActivity"
        current = re.findall(r"(?m)^\s*mCurrentFocus=(.+?)\s*$", focus)
        focused = re.findall(r"(?m)^\s*mFocusedApp=(.+?)\s*$", focus)
        hit = re.fullmatch(r"Window\{([a-fA-F0-9]{1,32}) u0 " + re.escape(component) + r"\}", current[0]) if len(current) == 1 else None
        if (not hit or len(focused) != 1 or not re.fullmatch(
                r"ActivityRecord\{[a-fA-F0-9]+ u0 " + re.escape(component) + r" t[0-9]+(?: [^}]*)?\}", focused[0])):
            return None
        return hit[1], pid, network

    def guarded_unreadable_ad_close(self, proof, deadline):
        """One fixed Android force-stop after final token/PID/network checks."""
        token, pid, network = proof
        path, uid, version, checksum = self.check.cleanup_identity
        expected = f"Window{{{token} u0 {self.package}/com.google.android.gms.ads.AdActivity}}"
        seconds = min(12, int(deadline - time.monotonic()) - 2)
        if seconds < 4:
            return "AD_SKIPPED"
        uptime = self.device.adb(["shell", "cat", "/proc/uptime"], timeout=2).split()
        if len(uptime) != 2 or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", uptime[0]):
            return "AD_SKIPPED"
        until = int(float(uptime[0])) + int(deadline - time.monotonic()) - 2
        seconds = min(seconds, int(deadline - time.monotonic()) - 2)
        if seconds < 4:
            return "AD_SKIPPED"
        body = r'''set -f
skip() { printf 'AD_SKIPPED\n'; exit 0; }
changed() { printf 'AD_CHANGED\n'; exit 0; }
alive() { read uptime rest < /proc/uptime || return 1; [ "${uptime%%.*}" -lt "$9" ]; }
identity() {
 user=$(am get-current-user) || return 2
 case "$user" in ''|*[!0-9]*) return 2;; esac
 [ "$user" = 0 ] || return 1
 path=$(cmd package path --user 0 "$1") || return 2
 case "$path" in package:/*) ;; *) return 2;; esac
 case "$path" in *'
'*) return 2;; esac
 [ "$path" = "package:$2" ] || return 1
 listing=$(cmd package list packages -U --show-versioncode --user 0 "$1") || return 2
 row=$(printf '%s\n' "$listing" | awk -v p="package:$1" '$1==p {print}') || return 2
 valid=$(printf '%s\n' "$row" | awk -v p="package:$1" '$1==p && NF==3 && $2~/^versionCode:[0-9]+$/ && $3~/^uid:[0-9]+$/ {print "VALID"}') || return 2
 [ "$valid" = VALID ] || return 2
 [ "$row" = "package:$1 versionCode:$4 uid:$3" ] || return 1
 actual=$(sha256sum "$2") || return 2
 actual_hash=${actual%% *}; actual_name=${actual#* }; actual_name=${actual_name# }
 case "$actual_hash" in ''|*[!0-9a-f]*) return 2;; esac
 [ "${#actual_hash}" -eq 64 ] && [ "$actual_name" = "$2" ] || return 2
 [ "$actual_hash" = "$5" ] || return 1
 return 0
}
check_identity() {
 identity "$@"; state=$?
 case "$state" in 0) ;; 1) changed;; *) skip;; esac
}
alive "$@" || skip
check_identity "$@"
pid=$(pidof "$1") || skip
[ "$pid" = "$6" ] || skip
check_identity "$@"
dump=$(dumpsys connectivity) || skip
records=$(printf '%s\n' "$dump" | awk '
 /^Current Networks:[ \t]*\r?$/ {sections++; current=1; next}
 current && /^[^ \t]/ {if ($0 !~ /^[^:{}]+:([ \t].*)?$/) bad=1; ended=1; current=0}
 current && /^[ \t]*NetworkAgentInfo/ {sub(/^[ \t]+/, ""); sub(/[ \t\r]+$/, ""); print; count++}
 END {if (sections!=1 || !ended || !count || bad) exit 1}') || skip
digest=$(printf '%s\n' "$records" | sha256sum) || skip
[ "${digest%% *}" = "$8" ] || skip
focus=$(dumpsys window displays) || skip
case "$focus" in *com.pairip.licensecheck.LicenseActivity*) printf 'AD_LICENSE\n'; exit 0;; esac
current=$(printf '%s\n' "$focus" | sed -n 's/^[[:space:]]*mCurrentFocus=//p' | sed 's/[[:space:]]*$//') || skip
[ "$current" = "$7" ] || skip
pid=$(pidof "$1") || skip
[ "$pid" = "$6" ] || skip
alive "$@" || skip
am force-stop --user 0 "$1" || { printf 'AD_UNCONFIRMED\n'; exit 0; }
p=$(pidof "$1" 2>&1); status=$?
[ "$status" -eq 1 ] && [ -z "$p" ] || { printf 'AD_UNCONFIRMED\n'; exit 0; }
printf 'AD_CLOSED\n'
'''
        command = shlex.join(["timeout", "-s", "KILL", str(seconds - 2), "sh", "-c", body,
                              "xenoid-unreadable-ad-close", self.package, path, str(uid), str(version),
                              checksum, pid, expected, network, str(until)])
        self.reopened = True
        self.close_unconfirmed = True
        self.reader_recovery_blocked = True
        try:
            return self.device.adb(["shell", command], timeout=seconds).strip()
        except (RuntimeError, TimeoutError):
            return "AD_UNCONFIRMED"

    def recover_unreadable_ad(self):
        """True means a consumed close is uncertain; False keeps normal waiting."""
        if self.close_unconfirmed:
            return True
        if (self.reopened or self.failure_cleanup_requested
                or self.connect_count >= MAX_CONNECTS
                or time.monotonic() + RETRY_RESERVE + 25 >= self.deadline):
            return False
        self.log("UI inspection failed; checking the assigned advertisement without a hierarchy")
        until = min(self.deadline - RETRY_RESERVE, time.monotonic() + 50)
        try:
            first = self.passive_ad_after_reader_error(until - 12)
            if first is None:
                return False
            time.sleep(1)
            second = self.passive_ad_after_reader_error(until - 12)
            if second != first or time.monotonic() + 12 >= until:
                return False
            answer = self.guarded_unreadable_ad_close(second, until)
        except (AssignedAppRequired, PlayLicenseRequired):
            raise
        except (RuntimeError, TimeoutError, FocusReadFailed):
            return self.close_unconfirmed
        if answer == "AD_LICENSE":
            raise PlayLicenseRequired()
        if answer == "AD_CHANGED":
            raise AssignedAppRequired("Application identity changed before reader recovery close")
        if answer != "AD_CLOSED":
            if self.close_unconfirmed:
                self.log("Unreadable advertisement recovery not confirmed; no close replay")
            return self.close_unconfirmed
        self.close_unconfirmed = False
        self.log("Unreadable assigned advertisement closed without clearing data")
        try:
            self.reopen(self.deadline)
        except BaseException:
            self.reader_recovery_blocked = True
            raise
        self.log("Assigned app reopened after returned UI inspection failure")
        raise ResumeObservation()

    def passive_permission_after_reader_error(self, deadline):
        """Verify the requesting app without relying on permission-dialog UI."""
        expected = getattr(self.check, "cleanup_identity", None)
        if not expected:
            return None
        if expected[:3] != self.check.identity:
            raise AssignedAppRequired("Application identity changed during permission recovery")
        path, uid, version, checksum = expected

        def shell(*args):
            left = min(6, int(deadline - time.monotonic()))
            if left < 1:
                raise FocusReadFailed()
            return self.device.adb(["shell", *args], timeout=left).strip()

        user = shell("am", "get-current-user")
        if not re.fullmatch(r"[0-9]+", user):
            return None
        if user != "0":
            raise AssignedAppRequired("Android user changed during permission recovery")
        installed = shell("cmd", "package", "path", "--user", "0", self.package)
        if not re.fullmatch(r"package:/data/app/[-a-zA-Z0-9._+=~/]+/base\.apk", installed):
            return None
        if installed != "package:" + path:
            raise AssignedAppRequired("Application path changed during permission recovery")
        listing = shell("cmd", "package", "list", "packages", "-U", "--show-versioncode", "--user", "0", self.package)
        rows = [line.strip() for line in listing.splitlines() if line.split()[:1] == ["package:" + self.package]]
        if len(rows) != 1 or not re.fullmatch(re.escape("package:" + self.package) + r" versionCode:[0-9]+ uid:[0-9]+", rows[0]):
            return None
        if rows != [f"package:{self.package} versionCode:{version} uid:{uid}"]:
            raise AssignedAppRequired("Application UID or version changed during permission recovery")
        actual = shell("sha256sum", path).split()
        if len(actual) != 2 or not re.fullmatch(r"[a-f0-9]{64}", actual[0]) or actual[1] != path:
            return None
        if actual[0] != checksum:
            raise AssignedAppRequired("Application bytes changed during permission recovery")
        pid = shell("pidof", self.package)
        if not re.fullmatch(r"[1-9][0-9]{0,8}", pid) or self.attempt and self.attempt[0] != pid:
            return None
        network = no_vpn_evidence(shell("dumpsys", "connectivity"))
        if network is None:
            return None
        activities = shell("dumpsys", "activity", "-a", "activities")
        focus = shell("dumpsys", "window", "displays")
        if license_in_focus(focus):
            raise PlayLicenseRequired()
        request = owned_unreadable_permission(focus, activities, self.package, self.main, uid, pid)
        if request is None:
            return None
        token, focused, digest, count = request
        return token, pid, network, focused, digest, count

    def guarded_unreadable_permission_close(self, proof, deadline):
        """Cancel only the verified requester's app; never grant a permission."""
        token, pid, network, focused, activity_digest, record_count = proof
        path, uid, version, checksum = self.check.cleanup_identity
        expected = f"Window{{{token} u0 {NOTICE_WINDOW}}}"
        seconds = min(12, int(deadline - time.monotonic()) - 2)
        if seconds < 4:
            return "PERMISSION_SKIPPED"
        uptime = self.device.adb(["shell", "cat", "/proc/uptime"], timeout=2).split()
        if len(uptime) != 2 or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", uptime[0]):
            return "PERMISSION_SKIPPED"
        until = int(float(uptime[0])) + int(deadline - time.monotonic()) - 2
        seconds = min(seconds, int(deadline - time.monotonic()) - 2)
        if seconds < 4:
            return "PERMISSION_SKIPPED"
        body = r'''set -f
skip() { printf 'PERMISSION_SKIPPED\n'; exit 0; }
changed() { printf 'PERMISSION_CHANGED\n'; exit 0; }
alive() { read uptime rest < /proc/uptime || return 1; [ "${uptime%%.*}" -lt "${12}" ]; }
identity() {
 user=$(am get-current-user) || return 2
 case "$user" in ''|*[!0-9]*) return 2;; esac
 [ "$user" = 0 ] || return 1
 path=$(cmd package path --user 0 "$1") || return 2
 case "$path" in package:/*) ;; *) return 2;; esac
 case "$path" in *'
'*) return 2;; esac
 [ "$path" = "package:$2" ] || return 1
 listing=$(cmd package list packages -U --show-versioncode --user 0 "$1") || return 2
 row=$(printf '%s\n' "$listing" | awk -v p="package:$1" '$1==p {print}') || return 2
 valid=$(printf '%s\n' "$row" | awk -v p="package:$1" '$1==p && NF==3 && $2~/^versionCode:[0-9]+$/ && $3~/^uid:[0-9]+$/ {print "VALID"}') || return 2
 [ "$valid" = VALID ] || return 2
 [ "$row" = "package:$1 versionCode:$4 uid:$3" ] || return 1
 actual=$(sha256sum "$2") || return 2
 actual_hash=${actual%% *}; actual_name=${actual#* }; actual_name=${actual_name# }
 case "$actual_hash" in ''|*[!0-9a-f]*) return 2;; esac
 [ "${#actual_hash}" -eq 64 ] && [ "$actual_name" = "$2" ] || return 2
 [ "$actual_hash" = "$5" ] || return 1
 return 0
}
check_identity() {
 identity "$@"; state=$?
 case "$state" in 0) ;; 1) changed;; *) skip;; esac
}
same_network() {
 dump=$(dumpsys connectivity) || return 1
 records=$(printf '%s\n' "$dump" | awk '
 /^Current Networks:[ \t]*\r?$/ {sections++; current=1; next}
 current && /^[^ \t]/ {if ($0 !~ /^[^:{}]+:([ \t].*)?$/) bad=1; ended=1; current=0}
 current && /^[ \t]*NetworkAgentInfo/ {sub(/^[ \t]+/, ""); sub(/[ \t\r]+$/, ""); print; count++}
 END {if (sections!=1 || !ended || !count || bad) exit 1}') || return 1
 digest=$(printf '%s\n' "$records" | sha256sum) || return 1
 [ "${digest%% *}" = "$9" ]
}
same_request() {
 activities=$(dumpsys activity -a activities) || return 1
 records=$(printf '%s\n' "$activities" | awk -v limit="${11}" '
 {line=$0; sub(/^[ \t]+/, "", line); sub(/[ \t\r]+$/, "", line)}
 line ~ /^Display #[0-9]+ \(activities from top to bottom\):$/ {active=(line=="Display #0 (activities from top to bottom):"); next}
 !active {next}
 line ~ /^topResumedActivity=/ {print line; next}
 line ~ /^\* Hist +#[0-9]+: +/ {count++; sub(/^\* Hist +#[0-9]+: +/, "", line); if (count<=limit) print line; next}
 count>0 && count<=limit && line ~ /^(launchedFromUid=|Intent \{|resultTo=|app=)/ {print line}') || return 1
 digest=$(printf '%s\n' "$records" | sha256sum) || return 1
 [ "${digest%% *}" = "${10}" ]
}
same_focus() {
 focus=$(dumpsys window displays) || return 1
 case "$focus" in *com.pairip.licensecheck.LicenseActivity*) printf 'PERMISSION_LICENSE\n'; exit 0;; esac
 current=$(printf '%s\n' "$focus" | sed -n 's/^[[:space:]]*mCurrentFocus=//p' | sed 's/[[:space:]]*$//') || return 1
 app=$(printf '%s\n' "$focus" | sed -n 's/^[[:space:]]*mFocusedApp=//p' | sed 's/[[:space:]]*$//') || return 1
 [ "$current" = "$7" ] && [ "$app" = "$8" ]
}
alive "$@" || skip
check_identity "$@"
[ "$(pidof "$1")" = "$6" ] || skip
same_network "$@" || skip
same_request "$@" || skip
same_focus "$@" || skip
check_identity "$@"
[ "$(pidof "$1")" = "$6" ] || skip
same_network "$@" || skip
same_request "$@" || skip
same_focus "$@" || skip
alive "$@" || skip
am force-stop --user 0 "$1" || { printf 'PERMISSION_UNCONFIRMED\n'; exit 0; }
p=$(pidof "$1" 2>&1); status=$?
[ "$status" -eq 1 ] && [ -z "$p" ] || { printf 'PERMISSION_UNCONFIRMED\n'; exit 0; }
printf 'PERMISSION_CLOSED\n'
'''
        command = shlex.join(["timeout", "-s", "KILL", str(seconds - 2), "sh", "-c", body,
                              "xenoid-unreadable-permission-close", self.package, path, str(uid), str(version),
                              checksum, pid, expected, focused, network, activity_digest, str(record_count), str(until)])
        self.reopened = True
        self.close_unconfirmed = True
        self.reader_recovery_blocked = True
        try:
            result = self.device.adb(["shell", command], timeout=seconds)
            return result.strip() if isinstance(result, str) else "PERMISSION_UNCONFIRMED"
        except (RuntimeError, TimeoutError):
            return "PERMISSION_UNCONFIRMED"

    def recover_unreadable_permission(self):
        """One owned-request cancellation, then the unchanged normal app cycle."""
        if self.close_unconfirmed:
            return True
        if (self.reopened or self.failure_cleanup_requested or self.connect_count
                or self.sent or self.attempt is not None
                or time.monotonic() + RETRY_RESERVE + 25 >= self.deadline):
            return False
        until = min(self.deadline - RETRY_RESERVE, time.monotonic() + 50)
        try:
            # Normal Main/Launcher failures retain their original app-open path.
            focus = self.device.adb(["shell", "dumpsys", "window", "displays"], timeout=3)
            if license_in_focus(focus):
                raise PlayLicenseRequired()
            windows = re.findall(r"(?m)^\s*mCurrentFocus=Window\{([a-fA-F0-9]{1,32}) u0 "
                                 + re.escape(NOTICE_WINDOW) + r"\}\s*$", focus)
            if len(windows) != 1:
                return False
            self.log("UI reader unavailable on permission request; verifying the assigned requester")
            first = self.passive_permission_after_reader_error(until - 12)
            if first is None:
                return False
            time.sleep(1)
            second = self.passive_permission_after_reader_error(until - 12)
            if second != first or time.monotonic() + 12 >= until:
                return False
            answer = self.guarded_unreadable_permission_close(second, until)
        except (AssignedAppRequired, PlayLicenseRequired):
            raise
        except (RuntimeError, TimeoutError, FocusReadFailed):
            return self.close_unconfirmed
        if answer == "PERMISSION_LICENSE":
            raise PlayLicenseRequired()
        if answer == "PERMISSION_CHANGED":
            raise AssignedAppRequired("Application identity changed before permission recovery close")
        if answer != "PERMISSION_CLOSED":
            if self.close_unconfirmed:
                self.log("Permission requester recovery not confirmed; no close replay")
            return self.close_unconfirmed
        self.close_unconfirmed = False
        self.log("Assigned permission requester closed without clearing data; no permission granted")
        try:
            self.reopen(self.deadline)
        except BaseException:
            self.reader_recovery_blocked = True
            raise
        self.log("Assigned app reopened after unreadable permission request")
        raise ResumeObservation()

    def tap(self, control, reason):
        self.device.tap(*center(bounds(control)))
        self.last_action = time.monotonic()
        self.log("Input sent: " + reason)

    def visible_action(self, w, *, retry=False, action="connect"):
        if action not in {"connect", "disconnect"}:
            return None
        if not w or self.vpn_return_focus(w) != (0, 0):
            return None
        p = w["focus_observation"]
        if p.get("active_application_windows") != 1 or p["elapsed_seconds"] > 5:
            return None
        owner = w.get("package")
        component = self.canonical_component(w["component"])
        if owner == self.package and component == self.main and (not self.sent or retry):
            if action == "disconnect" and self.app_state(w) != "connected":
                return None
            if text_contains(w, {"data collection disclosure", "شفافیت جمع آوری داده", "agree and continue"}):
                return None
            if any("webview" in c.get("class_name", "").lower() for c in w.get("controls", ())):
                return None
            kind = "Connect button" if action == "connect" else "Disconnect button"
            wanted = CONNECT_WORDS if action == "connect" else DISCONNECT_WORDS
            nodes = [c for c in controls(w) if c.get("package") == self.package]
            names = [c for c in nodes if labels(c) and labels(c).issubset(wanted)]
            if len(names) != 1:
                return None
            name = names[0]
            matches = [name] if name.get("clickable") is True else []
            # Flutter exposes the connection label and its inner circular button
            # as separate nodes. Require the exact labelled parent and state.
            if not matches and name.get("class_name") == "android.widget.Button":
                state_words = (r"(?<!\w)(?:disconnected|not connected|متصل نیستید|قطع)(?!\w)"
                               if action == "connect" else r"(?<!\w)(?:connected|متصل)(?!\w)")
                if not any(n.get("package")==self.package and n.get("window_id")==name.get("window_id")
                           and any(re.search(state_words, line)
                                   for line in labels(n)) for n in w.get("controls", ())):
                    return None
                if name.get("window_active") is not True or name.get("window_focused") is not True:
                    return None
                l,t,r,b = bounds(name)
                for n in nodes:
                    if (n.get("clickable") is not True or n.get("class_name") != "android.widget.Button"
                            or labels(n) or n.get("resource_id") or any(n.get(k)!=name.get(k)
                            for k in ("display_id","window_id","window_layer","window_type"))):
                        continue
                    a,y,z,h = bounds(n)
                    if (l <= a < z <= r and (t,b) == (y,h) and abs((l+r)-(a+z)) <= 2
                            and abs((z-a)-(h-y)) <= 2):
                        matches.append(n)
        else:
            return None
        if len(matches) != 1:
            return None
        c = matches[0]
        if (c.get("clickable") is not True or c.get("window_type") != "TYPE_APPLICATION"
                or c.get("window_focused") is not True or c.get("window_active") is not True
                or type(c.get("window_id")) is not int or c["window_id"] < 0
                or c.get("display_id") != 0 or type(c.get("window_layer")) is not int):
            return None
        roots = [r for r in w.get("windows", ()) if r.get("window_id") == c["window_id"]]
        if (len(roots) != 1 or roots[0].get("root_package") != owner
                or roots[0].get("root_node_present_in_XML") is not True
                or roots[0].get("window_layer") != c["window_layer"]
                or roots[0].get("window_focused") is not True or roots[0].get("window_active") is not True):
            return None
        x,y = center(bounds(c))
        def covers(b):
            return b and b[0] <= x < b[2] and b[1] <= y < b[3]
        if not covers(bounds({"bounds": roots[0].get("window_bounds")})):
            return None
        for other in w.get("windows", ()):
            if type(other.get("window_layer")) is not int:
                return None
            if other["window_layer"] > c["window_layer"]:
                rect = bounds({"bounds": other.get("window_bounds")})
                if not rect or covers(rect):
                    return None
        for o in w["controls"]:
            if o is c or not o.get("clickable") or not covers(bounds(o)):
                continue
            return None
        return (kind, component, p["token"], bounds(c), c.get("resource_id"), labels(c)), c

    def continue_target(self, w):
        """Recognize the observed top-right Continue step, never a dismissal.

        The split SDK header exposes its label and arrow as separate native
        nodes. They must share one small, noninteractive header container.
        No content-area CTA or anonymous corner is inferred from its location.
        """
        if (not w or w.get("package") != self.package
                or w.get("component") != self.package + "/com.google.android.gms.ads.AdActivity"
                or self.vpn_return_focus(w) != (0, 0)):
            return None
        proof = w["focus_observation"]
        geometry = proof.get("geometry")
        if (proof.get("active_application_windows") != 1
                or proof.get("application_windows") != 1 or proof["elapsed_seconds"] > 5
                or not isinstance(geometry, (tuple, list)) or len(geometry) != 3
                or any(type(value) is not int for value in geometry)
                or geometry[0] <= 0 or geometry[1] <= 0 or geometry[2] != 0):
            return None
        windows = w.get("windows", ())
        roots = [root for root in windows if root.get("window_type") == "TYPE_APPLICATION"]
        if len(roots) != 1:
            return None
        root = roots[0]
        area = bounds({"bounds": root.get("window_bounds")})
        if (root.get("root_package") != self.package or root.get("root_node_present_in_XML") is not True
                or root.get("window_active") is not True or root.get("window_focused") is not True
                or root.get("display_id") != 0 or type(root.get("window_id")) is not int
                or root["window_id"] < 0 or type(root.get("window_layer")) is not int
                or area != (0, 0, geometry[0], geometry[1])):
            return None
        left, top, right, bottom = area
        width, height = right-left, bottom-top

        def native(node):
            box = bounds(node)
            return (box is not None and all(type(value) in (int, float) and math.isfinite(value) for value in box)
                    and left <= box[0] < box[2] <= right and top <= box[1] < box[3] <= bottom
                    and node.get("package") == self.package and node.get("enabled") is True
                    and node.get("window_type") == "TYPE_APPLICATION"
                    and type(node.get("display_id")) is int and node["display_id"] == 0
                    and node.get("window_active") is True and node.get("window_focused") is True
                    and type(node.get("window_id")) is int and node["window_id"] == root["window_id"]
                    and type(node.get("window_layer")) is int and node["window_layer"] == root["window_layer"]
                    and tuple(node.get("window_bounds") or ()) == area)

        def header(box):
            a, b, c, d = box
            return (a >= left + .65*width and c >= left + .95*width
                    and top <= b <= top + .025*height and d <= top + .06*height
                    and .18*width <= c-a <= .32*width and .02*height <= d-b <= .06*height)

        def labelled_header(box):
            a, b, c, d = box
            return (a >= left + .65*width and c >= left + .95*width
                    and top <= b <= top + .025*height and d <= top + .06*height
                    and .04*width <= c-a <= .32*width and .02*height <= d-b <= .06*height)

        def intersects(a, b):
            return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]

        nodes = list(w.get("controls", ()))
        candidates = []
        for button in nodes:
            if (not native(button) or button.get("class_name") != "android.widget.Button"
                    or button.get("clickable") is not True or button.get("resource_id")):
                continue
            box = bounds(button)
            if labels(button) == {"continue"} and labelled_header(box):
                candidates.append(("button", button, box, box, (button,)))
            elif not labels(button):
                a, b, c, d = box
                size = d-b
                if not (.85*size <= c-a <= 1.15*size and .04*width <= c-a <= .08*width):
                    continue
                for label in nodes:
                    if (not native(label) or label.get("class_name") != "android.widget.TextView"
                            or label.get("clickable") is not False or label.get("resource_id")
                            or normalized(label.get("text", "")) != "continue"
                            or label.get("content_desc") or labels(label) != {"continue"}):
                        continue
                    u, v, z, m = bounds(label)
                    if not (abs(v-b) <= .05*size and abs(m-d) <= .05*size
                            and 1.5*size <= z-u <= 3*size and 0 <= a-z <= .3*size):
                        continue
                    for container in nodes:
                        if (not native(container) or container.get("class_name") != "android.view.View"
                                or container.get("clickable") is not False or container.get("resource_id")
                                or labels(container)):
                            continue
                        envelope = bounds(container)
                        l, t, r, h = envelope
                        if (header(envelope) and l <= u < z <= a < c <= r
                                and t <= min(v, b) < max(m, d) <= h
                                and 1 <= (h-t)/size <= 1.7
                                and u-l <= size and r-c <= .5*size):
                            candidates.append(("split", button, envelope, bounds(label), (button, label)))
        if len(candidates) != 1:
            return None
        kind, button, envelope, label_box, semantic_nodes = candidates[0]
        box = bounds(button)
        for node in nodes:
            other = bounds(node)
            if node is button:
                continue
            if node.get("clickable") and (other is None or intersects(box, other)):
                return None
            # A second label inside the header makes its meaning ambiguous.
            if (all(node is not candidate for candidate in semantic_nodes) and labels(node)
                    and other is not None and intersects(envelope, other)):
                return None
        for window in windows:
            if type(window.get("window_layer")) is not int:
                return None
            if window["window_layer"] > root["window_layer"]:
                other = bounds({"bounds": window.get("window_bounds")})
                if other is None or intersects(box, other):
                    return None
        # Accessibility window IDs are reader-local. Bind the independent WM
        # token, display, geometry and semantic bounds across fresh reads.
        marker = (proof["token"], tuple(geometry), w["component"], area, "continue", kind,
                  envelope, label_box, box, root["window_layer"])
        return marker, center(box)

    def advance_overlay(self, w, deadline):
        """Tap one verified Continue step and resume normal observation."""
        target = self.continue_target(w)
        if target is None:
            return False
        marker, point = target
        if marker[0] in self.continue_sent:
            self.screen_hint("Waiting for the Continue step to settle")
            return True
        first = time.monotonic()
        if first + 10 >= deadline or first-self.last_action < ACTION_COOLDOWN_SECONDS:
            return True
        self.verify_action_identity("continue", deadline)
        if time.monotonic()-first > 9.65:
            self.screen_hint("Continue observation expired without input")
            return True
        time.sleep(max(0, first+3.0-time.monotonic()))
        fresh = self.observe()
        if self.continue_target(fresh) != target:
            self.screen_hint("Continue changed or disappeared during the wait")
            return True
        recorded = time.monotonic()
        time.sleep(max(0, first+5.0-recorded))
        if not self.has_focus(marker[0], fresh["component"], stage="continue"):
            return True
        now = time.monotonic()
        if (now-recorded+fresh["focus_observation"]["elapsed_seconds"] > 5
                or not 5 <= now-first <= 9.65 or now >= deadline):
            self.screen_hint("Continue observation expired without input")
            return True
        # Consume before dispatch: an unconfirmed reply can mean the tap was
        # delivered. Do not retry Continue within the same WM window.
        self.continue_sent.add(marker[0])
        self.last_action = now
        try:
            self.send_overlay_input(point, old_token=marker[0], deadline=deadline)
        finally:
            self.last_action = time.monotonic()
        self.log("Continue step requested; waiting for the next observed overlay or app window")
        return True

    def restart_blocked_overlay(self, key, deadline, label):
        """One verified assigned-app restart after bounded navigation cannot leave an overlay."""
        if (getattr(self, "reopened", False) or self.connect_count >= MAX_CONNECTS
                or time.monotonic() + 10 + RETRY_RESERVE >= deadline):
            return False
        component = key[2]
        if component == self.package + "/com.google.android.gms.ads.AdActivity":
            observed_key = self.ad_focus_key
        elif component.startswith("com.android.vending/"):
            observed_key = self.store_focus_key
        else:
            return False
        self.verify_action_identity("blocked-overlay-restart", deadline)
        pid = self.check._shell("pidof", self.package)
        if not re.fullmatch(r"[1-9][0-9]{0,8}", pid):
            return False
        fresh = self.observe()
        if observed_key(fresh) != key:
            return False
        checked_at = time.monotonic()
        if (self.check._identity() != self.check.identity
                or self.check._shell("pidof", self.package) != pid
                or not self.has_focus(key[0], component, "blocked-overlay-restart")
                or time.monotonic() - checked_at > 5
                or time.monotonic() + 10 + RETRY_RESERVE >= deadline):
            return False
        # Consume before close. A lost close/open acknowledgement must never
        # cause another restart within this attempt, including ANR recovery.
        self.reopened = True
        self.log("Restarting the assigned app after persistent " + label)
        self.close_assigned_app()
        self.reopen(deadline)
        self.log("Assigned app restarted without clearing data after " + label)
        raise ResumeObservation()

    def guarded_recovery_back(self, key):
        """Use Android's Back key only while the exact observed window owns focus."""
        token, geometry, component, user, display = key
        if (type(user) is not int or user != 0 or type(display) is not int or display != 0
                or not isinstance(token, str) or not re.fullmatch(r"[a-fA-F0-9]{1,32}", token)
                or not isinstance(component, str)
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+/"
                                    r"\.?[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*", component)
                or not (component == self.package + "/com.google.android.gms.ads.AdActivity"
                        or component.startswith("com.android.vending/"))
                or not isinstance(geometry, (tuple, list)) or len(geometry) != 3
                or any(type(v) is not int for v in geometry) or min(geometry[:2]) <= 0
                or geometry[2] not in range(4)):
            raise RuntimeError("Invalid recovery foreground")
        expected = "Window{" + token + " u0 " + component + "}"
        body = r'''user=$(am get-current-user) || exit 71
if [ "$user" != 0 ]; then printf 'KEY_SKIPPED\n'; exit 0; fi
focus=$(dumpsys window displays | sed -n 's/^[[:space:]]*mCurrentFocus=//p' | sed 's/[[:space:]]*$//') || exit 72
if [ "$focus" != "$1" ]; then printf 'KEY_SKIPPED\n'; exit 0; fi
input keyevent 4 || exit 73
printf 'KEY_SENT\n'
'''
        command = shlex.join(["timeout", "-s", "KILL", "5", "sh", "-c", body,
                              "xenoid-window-recovery", expected])
        try:
            reply = self.device.adb(["shell", command], timeout=8)
        except Exception:
            # The key may have reached Android even when its reply is lost.
            raise RuntimeError("Recovery Back result was not confirmed") from None
        if not isinstance(reply, str) or reply.strip() not in {"KEY_SENT", "KEY_SKIPPED"}:
            raise RuntimeError("Recovery Back result was not confirmed")
        return reply.strip()

    def recover_stalled_ad(self, w, deadline, *, defer_for_exit=False):
        """Bound a fixed ad window even when its complete hierarchy has no usable X."""
        key = self.ad_focus_key(w)
        if key is None:
            self.stalled_ad_observation = None
            return False
        now = time.monotonic()
        previous = getattr(self, "stalled_ad_observation", None)
        if previous is None or previous[0] != key:
            self.stalled_ad_observation = key, now
            return False
        if now - previous[1] < AD_STALL_SECONDS:
            return False
        if defer_for_exit:
            attempts = getattr(self, "exit_priority_attempts", None)
            if attempts is None:
                attempts = self.exit_priority_attempts = {}
            if attempts.get(key[0], 0) < 2:
                # Preserve the original watch. A candidate whose later checks
                # fail cannot defer an expired stall on every subsequent poll.
                attempts[key[0]] = attempts.get(key[0], 0) + 1
                self.log(f"Fresh verified ad exit prioritized before stalled recovery ({attempts[key[0]]}/2)")
                return False
        sent = getattr(self, "stalled_ad_back_sent", None)
        if sent is None:
            sent = self.stalled_ad_back_sent = {}
        if key[0] in sent:
            if now - sent[key[0]] >= RECOVERY_SETTLE_SECONDS:
                self.restart_blocked_overlay(key, deadline, "advertisement")
                self.log("Advertisement stayed after bounded Back; retrying the app cycle")
                raise RuntimeError("Advertisement remained after bounded Back recovery")
            return True
        if (key[0] in self.missing_ad_back_sent or len(self.back_sent.get(key[0], [])) >= 2
                or len(sent) >= 3):
            self.restart_blocked_overlay(key, deadline, "advertisement")
            self.log("Advertisement recovery limit reached; retrying the app cycle")
            raise RuntimeError("Advertisement recovery limit reached")
        if now - self.last_action < ACTION_COOLDOWN_SECONDS or now + 10 >= deadline:
            return True
        self.verify_action_identity("stalled-ad-back", deadline)
        fresh = self.observe()
        if self.ad_focus_key(fresh) != key:
            self.stalled_ad_observation = None
            return True
        if time.monotonic() + 8 >= deadline:
            return True
        # Consume before the bounded command. No unknown result can be replayed.
        sent[key[0]] = time.monotonic()
        try:
            answer = self.guarded_recovery_back(key)
        finally:
            self.last_action = time.monotonic()
        self.log("Stalled advertisement Back requested; awaiting a fresh window"
                 if answer == "KEY_SENT" else "Stalled advertisement changed before Back; no input sent")
        return True

    def store_focus_key(self, w):
        if (not getattr(self, "vpn_setup", False) or not isinstance(w, dict)
                or w.get("package") != "com.android.vending" or w.get("truncated") is not False
                or not (w.get("component") or "").startswith("com.android.vending/")):
            return None
        proof = self.paired_focus(w)
        if (not proof or proof.get("basis") != "independent_wm_focus_pair"
                or proof.get("user") != 0 or proof.get("display_id") != 0
                or proof["elapsed_seconds"] > 60):
            return None
        geometry = proof.get("geometry")
        if (not isinstance(geometry, (list, tuple)) or len(geometry) != 3
                or any(type(v) is not int for v in geometry) or min(geometry[:2]) <= 0
                or geometry[2] not in range(4)):
            return None
        return proof["token"], tuple(geometry), w["component"], proof["user"], proof["display_id"]

    def recover_store(self, w, deadline):
        """Leave a verified Store redirect without clicking its contents or installing anything."""
        key = self.store_focus_key(w)
        if key is None:
            return
        now = time.monotonic()
        previous = getattr(self, "store_observation", None)
        if previous is None or previous[0] != key:
            self.store_observation = key, now
            self.screen_hint("Play Store redirect observed; verifying return navigation")
            return
        sent = getattr(self, "store_back_sent", None)
        if sent is None:
            sent = self.store_back_sent = {}
        if key[0] in sent:
            if now - sent[key[0]] >= RECOVERY_SETTLE_SECONDS:
                self.restart_blocked_overlay(key, deadline, "Play Store redirect")
                self.log("Play Store stayed after Back; retrying the app cycle")
                raise RuntimeError("Play Store remained after bounded Back recovery")
            return
        if len(sent) >= 2:
            self.restart_blocked_overlay(key, deadline, "Play Store redirect")
            self.log("Repeated Play Store redirects; retrying the app cycle")
            raise RuntimeError("Play Store recovery limit reached")
        if (now - previous[1] < STORE_GRACE_SECONDS or now - self.last_action < ACTION_COOLDOWN_SECONDS
                or now + 10 >= deadline):
            return
        self.verify_action_identity("store-back", deadline)
        fresh = self.observe()
        if self.store_focus_key(fresh) != key or time.monotonic() + 8 >= deadline:
            self.store_observation = None
            return
        sent[key[0]] = time.monotonic()
        try:
            answer = self.guarded_recovery_back(key)
        finally:
            self.last_action = time.monotonic()
        self.store_return_pending = key[0] if answer == "KEY_SENT" else None
        self.log("Play Store Back requested; awaiting the assigned app"
                 if answer == "KEY_SENT" else "Play Store changed before Back; no input sent")

    def recover_store_return(self, w, deadline):
        """A Store that returns to the launcher may reopen only the verified assigned app."""
        if not getattr(self, "store_return_pending", None):
            return False
        token = self.launcher_token(w)
        if token is None:
            return False
        if getattr(self, "store_reopened", False):
            self.log("Repeated Store return to launcher; retrying the app cycle")
            raise RuntimeError("Play Store recovery limit reached")
        if time.monotonic() + 10 >= deadline:
            return True
        self.verify_action_identity("store-launcher-return", deadline)
        fresh = self.observe()
        if self.launcher_token(fresh) != token or not self.has_focus(token, LAUNCHER, "store-launcher-return"):
            return True
        self.store_reopened = True
        self.store_return_pending = None
        self.device.app_open()
        self.last_action = time.monotonic()
        self.log("Assigned app reopened after verified Play Store return to launcher")
        return True

    def ad_focus_key(self, w):
        """Identify the same verified assigned advertisement, independent of UI availability."""
        if (not isinstance(w, dict) or w.get("package") != self.package
                or w.get("component") != self.package + "/com.google.android.gms.ads.AdActivity"
                or self.user not in ("current", "0") or w.get("truncated") is not False):
            return None
        proof = self.paired_focus(w)
        if (proof is None or proof.get("basis") != "independent_wm_focus_pair"
                or proof.get("user") != 0 or proof.get("display_id") != 0
                or proof["elapsed_seconds"] > 60):
            return None
        geometry = proof.get("geometry")
        if (not isinstance(geometry, (list, tuple)) or len(geometry) != 3
                or any(type(value) is not int for value in geometry)
                or geometry[0] <= 0 or geometry[1] <= 0 or not 0 <= geometry[2] <= 3):
            return None
        return proof["token"], tuple(geometry), w["component"], proof["user"], proof["display_id"]

    def missing_ad_key(self, w):
        """Identify absent or expired ad controls without inventing a target."""
        key = self.ad_focus_key(w)
        if key is None:
            return None
        proof, geometry = w["focus_observation"], key[1]
        windows, nodes = w.get("windows"), w.get("controls")
        if (not isinstance(windows, list) or not isinstance(nodes, list)
                or any(not isinstance(node, dict) for node in windows + nodes)):
            return None
        apps = [node for node in windows if node.get("window_type") == "TYPE_APPLICATION"]
        active = [node for node in apps
                  if node.get("window_active") is True or node.get("window_focused") is True]
        if (type(proof.get("application_windows")) is not int
                or type(proof.get("active_application_windows")) is not int
                or proof["application_windows"] != len(apps)
                or proof["active_application_windows"] != len(active)):
            return None
        state = proof.get("hierarchy_state")
        exposed_app_nodes = any(node.get("window_type") == "TYPE_APPLICATION"
                                or node.get("package") == self.package for node in nodes)
        if state == "partial_application_window_missing":
            if apps or active or exposed_app_nodes:
                return None
        elif state == "partial_application_root_missing":
            if (exposed_app_nodes or len(active) != 1 or active[0].get("root_node_present_in_XML") is not False
                    or active[0].get("root_package") not in (None, "", self.package)):
                return None
        elif state == "available":
            # A slow stock read can return Close labels too old for content
            # input. Its final WM pair and fresh native Back offer remain valid.
            if (proof["elapsed_seconds"] <= 5 or len(apps) != 1 or len(active) != 1
                    or active[0].get("root_node_present_in_XML") is not True
                    or active[0].get("root_package") != self.package
                    or active[0].get("window_active") is not True
                    or active[0].get("window_focused") is not True
                    or type(active[0].get("window_id")) is not int or active[0]["window_id"] < 0
                    or type(active[0].get("window_layer")) is not int
                    or type(active[0].get("display_id")) is not int or active[0]["display_id"] != 0
                    or tuple(active[0].get("window_bounds") or ()) != (0, 0, geometry[0], geometry[1])):
                return None
        else:
            return None
        return key

    @staticmethod
    def observed_navigation_back(w):
        """Return one real SystemUI Back node bound to its observed root."""
        if not isinstance(w, dict) or w.get("stable") is not True or w.get("display_id") != 0:
            return None
        windows, nodes = w.get("windows"), w.get("navigation_controls")
        geometry = (w.get("focus_observation") or {}).get("geometry")
        if (not isinstance(windows, list) or not isinstance(nodes, list)
                or any(not isinstance(node, dict) for node in windows + nodes)
                or not isinstance(geometry, (list, tuple)) or len(geometry) != 3
                or any(type(value) is not int for value in geometry)
                or geometry[0] <= 0 or geometry[1] <= 0):
            return None
        matches = []
        for node in nodes:
            box, viewport = bounds(node), node.get("window_bounds")
            if (node.get("resource_id") != "com.android.systemui:id/back"
                    or node.get("package") != "com.android.systemui"
                    or node.get("class_name") != "android.widget.ImageView"
                    or node.get("enabled") is not True or node.get("clickable") is not True
                    or node.get("window_type") != "TYPE_SYSTEM"
                    or node.get("window_title") != "Navigation bar"
                    or type(node.get("display_id")) is not int or node["display_id"] != 0
                    or type(node.get("window_id")) is not int or node["window_id"] < 0
                    or type(node.get("window_layer")) is not int
                    or box is None or any(type(value) is not int for value in box)
                    or not isinstance(viewport, (list, tuple)) or len(viewport) != 4
                    or any(type(value) is not int for value in viewport)
                    or not (0 <= viewport[0] <= box[0] < box[2] <= viewport[2] <= geometry[0]
                            and 0 <= viewport[1] <= box[1] < box[3] <= viewport[3] <= geometry[1])):
                continue
            roots = [root for root in windows if root.get("window_id") == node["window_id"]]
            if len(roots) != 1:
                continue
            root = roots[0]
            if (root.get("root_package") != "com.android.systemui"
                    or root.get("root_node_present_in_XML") is not True
                    or any(root.get(key) != node.get(key) for key in
                           ("window_type", "window_title", "window_layer", "display_id",
                            "window_active", "window_focused"))
                    or tuple(root.get("window_bounds") or ()) != tuple(viewport)):
                continue
            matches.append(node)
        if len(matches) != 1:
            return None
        back = matches[0]
        x, y = center(bounds(back))
        for node in nodes + w.get("controls", []):
            if node is back or node.get("clickable") is not True:
                continue
            box = bounds(node)
            if box is None or box[0] <= x < box[2] and box[1] <= y < box[3]:
                return None
        for root in windows:
            if type(root.get("window_layer")) is not int:
                return None
            if root["window_layer"] > back["window_layer"]:
                box = bounds({"bounds": root.get("window_bounds")})
                if box is None or box[0] <= x < box[2] and box[1] <= y < box[3]:
                    return None
        return back

    def recover_missing_ad_hierarchy(self, w, deadline):
        """Use one observed Back after a steady unreadable ad; never infer an X."""
        key = self.missing_ad_key(w)
        if key is None:
            self.missing_ad_observation = None
            return False
        now = time.monotonic()
        if self.missing_ad_observation is None or self.missing_ad_observation[0] != key:
            self.missing_ad_observation = key, now
            self.screen_hint("Ad controls unavailable; observing the same foreground before recovery")
        if key[0] in self.missing_ad_back_sent:
            self.screen_hint("Waiting after the single unreadable-ad navigation attempt")
            return True
        if (now - self.missing_ad_observation[1] < MISSING_AD_HIERARCHY_GRACE_SECONDS
                or now - self.last_action < ACTION_COOLDOWN_SECONDS or now + 5 >= deadline):
            return True
        self.verify_action_identity("missing-ad-hierarchy", deadline)
        fresh = self.observe()
        observed_at = time.monotonic()
        if self.ad_focus_key(fresh) != key:
            self.missing_ad_observation = None
            self.screen_hint("Unreadable ad changed; waiting for a fresh observation")
            return True
        token = fresh.get("native_navigation_observation")
        handler = getattr(self.device, "click_window_action", None)
        if (self.observed_navigation_back(fresh) is None or not callable(handler)
                or not isinstance(token, str) or not token.startswith("xenoid-native-navigation/v1:")):
            self.screen_hint("Waiting for a verified native Back control")
            return True
        now = time.monotonic()
        # The broker creates this navigation offer after the final WM query.
        # A slow hierarchy read is not the age of that one-shot offer. The
        # broker independently rechecks Back, focus and mapping at dispatch.
        if not 0 <= now - observed_at < 5 or now >= deadline:
            self.screen_hint("Native Back observation expired without input")
            return True
        # Consume before the broker call. Lost acknowledgements must not cause
        # another physical input, even when a new UI read offers a new token.
        self.missing_ad_back_sent.add(key[0])
        self.last_action = now
        try:
            result = handler({"observation": token}, "back")
        finally:
            self.last_action = time.monotonic()
        if (not isinstance(result, dict) or result.get("official_backend") != "xenoid_native"
                or result.get("action") != "back"
                or type(result.get("handled")) is not bool
                or type(result.get("input_sent")) is not bool
                or result["handled"] != result["input_sent"]):
            raise RuntimeError("Native unreadable-ad navigation response was not verified")
        reason = result.get("reason", "")
        reason = reason if isinstance(reason, str) and re.fullmatch(r"[a-z_]{1,96}", reason) else "unclassified"
        if not result["handled"] and reason in {
                "navigation_routing_changed_or_unproven", "navigation_back_node_changed_or_unproven"}:
            # Only these explicit no-input replies allow one fresh, independently
            # focused Android key action. The original offer remains consumed.
            self.verify_action_identity("missing-ad-key-back", deadline)
            fresh = self.observe()
            checked_at = time.monotonic()
            if (self.ad_focus_key(fresh) == key and checked_at + 8 <= deadline
                    and self.has_focus(key[0], key[2], stage="missing-ad-key-back")
                    and time.monotonic() - checked_at <= 5 and time.monotonic() + 8 <= deadline):
                try:
                    answer = self.guarded_recovery_back(key)
                finally:
                    self.last_action = time.monotonic()
                self.log("Verified Android Back requested; awaiting fresh assigned app state" if answer == "KEY_SENT"
                         else "Unreadable advertisement changed before Android Back; no input sent")
                return True
        self.log("Verified native Back sent; awaiting fresh assigned app state" if result["handled"]
                 else "Native Back was not sent; unreadable-ad attempt consumed reason=" + reason)
        return True

    def close_marker(self, w):
        """Prefer one verified native dismissal; retain all nodes for occlusion checks."""
        if (not w or w.get("package") != self.package
                or w.get("component") != self.package + "/com.google.android.gms.ads.AdActivity"
                or self.vpn_return_focus(w) != (0, 0)):
            return None
        p = w["focus_observation"]
        if p.get("active_application_windows") != 1 or p["elapsed_seconds"] > 5:
            return None
        names = {"close", "close ad", "close advertisement", "بستن", "بستن تبلیغ", "fechar", "fechar anúncio",
                 "interstitial close button", "close button", "close ad button", "cerrar", "cerrar anuncio",
                 "cerrar el anuncio", "botón de cierre intersticial", "بستن آگهی"}
        found = []
        for c in controls(w):
            skip = (labels(c)=={"skip"} and c.get("class_name")=="android.widget.Button"
                    and c.get("clickable") is True and not c.get("resource_id"))
            if (c.get("package") != self.package or c.get("window_active") is not True
                    or c.get("window_focused") is not True or c.get("window_type") != "TYPE_APPLICATION"
                    or c.get("display_id") != 0 or type(c.get("window_id")) is not int
                    or not labels(c) or not (labels(c).issubset(names) or skip)):
                continue
            roots = [r for r in w.get("windows", ()) if r.get("window_id") == c["window_id"]]
            if (len(roots) != 1 or roots[0].get("root_package") != self.package
                    or roots[0].get("root_node_present_in_XML") is not True
                    or roots[0].get("window_layer") != c.get("window_layer")
                    or roots[0].get("window_focused") is not True or roots[0].get("window_active") is not True):
                continue
            area = bounds({"bounds": roots[0].get("window_bounds")})
            x, y = center(bounds(c))
            if not area or not (area[0] <= x < area[2] and area[1] <= y < area[3]):
                continue
            found.append(c)
        # An SDK X and a lower Close caption can both be exposed. Only the
        # uniquely proven native button may disambiguate them. native_close
        # still sees the entire snapshot, including every overlapping CTA.
        if len(found) > 1:
            native = []
            for candidate in found:
                marker = (p["token"], tuple(p.get("geometry") or ()), bounds(candidate),
                          tuple(sorted(labels(candidate))), ())
                if self.native_close(w, marker) is not None:
                    native.append(marker)
            if len(native) == 1:
                return native[0]
            if len(native) > 1:
                return None
        if len(found)==2:
            # One accessible View and its nested, non-clickable text can
            # describe a single dismissal.
            outer,inner=found
            a,b,c,d=bounds(outer)
            l,t,r,h=bounds(inner)
            if (outer.get("class_name")!="android.view.View" or outer.get("clickable") is not True
                    or inner.get("class_name")!="android.widget.TextView" or inner.get("clickable") is not False
                    or labels(outer)!=labels(inner) or len(labels(inner))!=1
                    or not outer.get("content_desc") or not inner.get("text")
                    or outer.get("window_id")!=inner.get("window_id")
                    or not (a<=l<r<=c and b<=t<h<=d)):
                return None
        elif len(found)!=1:
            return None
        return (p["token"],tuple(p.get("geometry") or ()),bounds(found[0]),
                tuple(sorted(labels(found[0]))),tuple(bounds(n) for n in found[1:]))

    def native_close(self, w, marker):
        # Require a labelled Android dismissal button, not free text or
        # an icon inferred from the corner of the screen.
        if not marker or marker[3] not in {("interstitial close button",),("close",)}:
            return None
        if marker[4]:
            return self.labelled_row(w,marker)
        if marker[3]==("close",):
            title=self.header_close(w,marker)
            if title:
                return title
        matches = [c for c in self.device.clickable_controls(w)
                   if ((c.get("class_name") == "android.widget.ImageButton" and not c.get("text")
                        and normalized(c.get("content_desc"))=="interstitial close button")
                       or (c.get("class_name")=="android.widget.Button" and not c.get("content_desc")
                           and normalized(c.get("text"))=="close"))
                   and c.get("package")==self.package and c.get("enabled") is True
                   and c.get("window_active") is True and c.get("window_focused") is True
                   and c.get("window_type")=="TYPE_APPLICATION" and c.get("display_id")==0
                   and not c.get("resource_id") and tuple(sorted(labels(c)))==marker[3]
                   and bounds(c)==marker[2]]
        if len(matches) != 1:
            return None
        button = matches[0]
        root = [r for r in w["windows"] if r.get("window_id")==button.get("window_id")]
        if len(root)!=1 or type(button.get("window_layer")) is not int:
            return None
        area = bounds({"bounds":root[0].get("window_bounds")})
        if not area:
            return None
        l,t,r,b = area
        x,y = center(marker[2])
        a,h,c,k = marker[2]
        if not (l <= a < c <= r and t <= h < k <= b and 0.6 <= (c-a)/(k-h) <= 1.7
                and c-a <= (r-l)*0.25 and y-t <= (b-t)*0.17 and min(x-l,r-x) <= (r-l)*0.2):
            return None
        for win in w["windows"]:
            if type(win.get("window_layer")) is not int:
                return None
            if win["window_layer"] > button["window_layer"]:
                box = bounds({"bounds":win.get("window_bounds")})
                if not box or (box[0] <= x < box[2] and box[1] <= y < box[3]):
                    return None
        overlapping = [node for node in self.device.clickable_controls(w)
                       if bounds(node) and bounds(node)[0] <= x < bounds(node)[2]
                       and bounds(node)[1] <= y < bounds(node)[3]]
        if overlapping == [button]:
            return (button, (x,y))
        if marker[3]==("interstitial close button",):
            # The SDK wraps its own ImageButton in an exact-size FrameLayout.
            # Only the part outside all other interactive content is eligible.
            if not (2 <= len(overlapping) <= 3 and overlapping[-1]==button):
                return None
            frame=overlapping[-2]
            if (frame.get("class_name")!="android.widget.FrameLayout" or labels(frame)
                    or bounds(frame)!=bounds(button) or frame.get("resource_id")
                    or frame.get("index",0)+1 != button["index"]):
                return None
            for other in overlapping[:-1]:
                if any(other.get(q)!=button.get(q) for q in
                       ("window_id","window_type","window_active","window_focused","display_id",
                        "window_layer","package","window_bounds")):
                    return None
            if len(overlapping)==3:
                backing=overlapping[0]
                u,v,z,m=bounds(backing)
                if (backing.get("class_name")!="android.view.View" or u!=l or z!=r
                        or m-v < (b-t)*.75 or not h+(k-h)*.35 <= v <= y or h!=t):
                    return None
                y=(h+v)//2
            for node in self.device.clickable_controls(w):
                if node in (frame,button):
                    continue
                area=bounds(node)
                if not area or (area[0]<=x<area[2] and area[1]<=y<area[3]):
                    return None
            for win in w["windows"]:
                if win["window_layer"]>button["window_layer"]:
                    area=bounds({"bounds":win.get("window_bounds")})
                    if not area or (area[0]<=x<area[2] and area[1]<=y<area[3]):
                        return None
            return (button,(x,y))
        # One observed layout has a large square background behind the X.
        # Permit only that hierarchy, with no second control at the X.
        if len(overlapping)!=2 or overlapping[-1]!=button or marker[3]!=("close",):
            return None
        bg=overlapping[0]
        if (bg.get("class_name")!="android.view.View" or bg.get("resource_id")
                or any(bg.get(q)!=button.get(q) for q in
                       ("window_id","window_type","window_active","window_focused","display_id",
                        "window_layer","package","window_bounds"))
                or any(re.search(r"install|open|download|shop|learn|play",v) for v in labels(bg))):
            return None
        left,top,right,bottom = bounds(bg)
        if (left < a < c < right and top < h < k < bottom and
                right-left >= (r-l)*0.90 and abs((right-left)-(bottom-top)) <= 2
                and abs((c-a)-(k-h))<=2 and c-a < (right-left)*0.1
                and min(x-left,right-x)<(right-left)*0.1 and y-top<(right-left)*0.1):
            return (button,(x,y))
        return None

    def header_close(self,w,marker):
        # The observed Android header button exposes just its inner TextView.
        # Only the small labelled control in an otherwise empty header qualifies.
        items=[c for c in controls(w) if bounds(c)==marker[2] and
               c.get("class_name")=="android.widget.TextView" and c.get("package")==self.package
               and c.get("text")=="Close" and not c.get("content_desc") and not c.get("resource_id")
               and c.get("clickable") is False and c.get("window_type")=="TYPE_APPLICATION"
               and c.get("window_active") is True and c.get("window_focused") is True
               and c.get("display_id")==0 and type(c.get("window_layer")) is int]
        if len(items)!=1:
            return None
        item=items[0]
        root=[win for win in w["windows"] if win.get("window_id")==item.get("window_id")]
        if len(root)!=1:
            return None
        l,t,r,b=bounds({"bounds":root[0].get("window_bounds")})
        a,h,c,k=marker[2]
        height=k-h
        x,y=center(marker[2])
        if not (l<a<c<r and t<h<k<b and 1.8*height<=c-a<=2.25*height
                and .065*(r-l)<c-a<.125*(r-l) and y-t<.05*(b-t)
                and min(x-l,r-x)<.18*(r-l)):
            return None
        for node in self.device.clickable_controls(w):
            box=bounds(node)
            if not box or box[1]<k+height:
                return None
        for win in w["windows"]:
            if type(win.get("window_layer")) is not int:
                return None
            if win["window_layer"]>item["window_layer"]:
                box=bounds({"bounds":win.get("window_bounds")})
                if not box or (box[0]<c and box[2]>a and box[1]<k and box[3]>h):
                    return None
        return item,(x,y)

    def labelled_row(self,w,marker):
        # A text dismissal beneath a separate action. The button and the
        # nested text both have to say Close. Require a clear region within
        # the text itself, with no second clickable control at that point.
        if marker[3]!=("close",) or len(marker[4])!=1:
            return None
        targets=self.device.clickable_controls(w)
        row=[n for n in targets if n.get("class_name")=="android.view.View"
             and n.get("package")==self.package and n.get("enabled") is True
             and n.get("window_type")=="TYPE_APPLICATION"
             and n.get("window_active") is True and n.get("window_focused") is True
             and n.get("display_id")==0 and bounds(n)==marker[2] and not n.get("resource_id")
             and not n.get("text") and normalized(n.get("content_desc"))=="close"]
        if len(row)!=1:
            return None
        control=row[0]
        root=[win for win in w["windows"] if win.get("window_id")==control.get("window_id")]
        if len(root)!=1 or type(control.get("window_layer")) is not int:
            return None
        l,t,r,b=bounds({"bounds":root[0].get("window_bounds")})
        a,h,c,k=marker[2]
        u,v,z,m=marker[4][0]
        if not (l<a<=u<z<=c<r and t<h<v<m<k<b and
                .65*(r-l)<c-a<.95*(r-l) and .02*(b-t)<k-h<.07*(b-t)
                and abs(a+c-l-r)<.02*(r-l) and abs(u+z-a-c)<.02*(r-l)
                and .6*(b-t)<h-t<.87*(b-t) and m-v>.25*(k-h)):
            return None
        x,y=center((u,v,z,m))
        pad=max(4,(m-v)//3)
        blocked=[]
        for n in targets:
            if n==control:
                continue
            area=bounds(n)
            if not area:
                return None
            blocked.append(area)
        for win in w["windows"]:
            if type(win.get("window_layer")) is not int:
                return None
            if win["window_layer"]>control["window_layer"]:
                area=bounds({"bounds":win.get("window_bounds")})
                if not area:
                    return None
                blocked.append(area)
        for point in (x,x-2*pad,x+2*pad):
            if u+pad<=point<z-pad and not any(
                    left-pad<=point<right+pad and top-pad<=y<bottom+pad
                    for left,top,right,bottom in blocked):
                return (control,(point,y))
        return None

    def has_focus(self, key, component, stage="confirm"):
        return self.focus_matches(self.read_focus(stage), key, component)

    def focus_matches(self, focus, key, component):
        if license_in_focus(focus):
            raise PlayLicenseRequired()
        now = [v.strip().partition("=")[2].strip() for v in focus.splitlines()
               if v.strip().startswith("mCurrentFocus=")]
        if len(now) != 1:
            return False
        match = re.fullmatch(r"Window\{" + re.escape(key) + r" u0 ([\w.$]+/[\w.$]+)\}", now[0])
        return bool(match and self.canonical_component(match[1]) == self.canonical_component(component))

    def transition_target(self, w, *, privacy=False):
        """Recognize only a verified replacement foreground, never another overlay."""
        if not w or self.vpn_return_focus(w) != (0, 0):
            return None
        proof = w["focus_observation"]
        if proof.get("active_application_windows") != 1 or proof["elapsed_seconds"] > 5:
            return None
        roots = [r for r in w.get("windows", ()) if r.get("window_type") == "TYPE_APPLICATION"
                 and (r.get("window_active") or r.get("window_focused"))]
        if (len(roots) != 1 or roots[0].get("root_package") != w["package"]
                or roots[0].get("root_node_present_in_XML") is not True
                or roots[0].get("window_active") is not True or roots[0].get("window_focused") is not True
                or roots[0].get("display_id") != 0 or type(roots[0].get("window_id")) is not int):
            return None
        if (notice := self.optional_notice(w)) and notice not in self.notice_back_sent:
            kind = "notification"
        elif (w["package"] == self.package and self.canonical_component(w["component"]) == self.main
              and not self.optional_sheet(w)
              and not any("webview" in n.get("class_name", "").lower() for n in w.get("controls", ()))):
            # The form lives inside the launcher activity. Its disappearance alone (or an
            # incomplete hierarchy) cannot prove a return to the home screen.
            if privacy and (self.has_privacy_text(w) or not self.visible_action(w)):
                return None
            kind = "home"
        elif (not privacy and w["package"] == VPN_PACKAGE and self.sent and self.vpn_consent_focus is None
              and self.vpn_prompt(w, phase="interruption")):
            kind = "vpn"
        else:
            return None
        return kind, w["component"], proof["token"], tuple(proof.get("geometry") or ())

    def transition_pending(self, w, old_token):
        """Only extend observation. This never establishes a transition."""
        if not w:
            return True
        proof = w.get("focus_observation") or {}
        if (not isinstance(proof, dict) or proof.get("user") not in (0, None)
                or w.get("display_id") not in (0, None) or proof.get("display_id") not in (0, None)):
            return False
        owner, component = w.get("package"), w.get("component")
        if not component:
            # When WM has no focus, inspect_window may still supply a package
            # from the XML. It can only justify waiting for a new focus pair.
            return (owner in (None, "", self.package, NOTICE_PACKAGE)
                    and not w.get("stable") and not proof.get("exact_match")
                    and proof.get("token") is None and not proof.get("component")
                    and proof.get("package") in (None, "", owner))
        if (owner == NOTICE_PACKAGE and component == NOTICE_WINDOW
                and (component, proof.get("token")) not in self.notice_back_sent):
            return True
        if owner != self.package:
            return False
        if self.canonical_component(component) == self.main:
            return True
        return (component == self.package + "/com.google.android.gms.ads.AdActivity"
                and proof.get("token") in (None, old_token))

    def observe_interruption(self, old_token, deadline, *, privacy=False):
        """Read only. A changed foreground never implies that input succeeded."""
        used = self.privacy_rechecks if privacy else self.overlay_rechecks
        if (not self.vpn_setup or not old_token or used
                or time.monotonic() + 10 >= deadline):
            return False
        if privacy:
            self.privacy_rechecks += 1
        else:
            self.overlay_rechecks += 1
        label = "Privacy" if privacy else "Overlay"
        self.last_action = time.monotonic()
        self.retry_observation = self.check.previous = self.pending_return = None
        self.check.next_read = float("-inf")
        # A notification request can become visible several seconds after
        # the broker has stopped waiting for the touch acknowledgement.
        # Read only during this interval and never dispatch an old offer.
        # On first launch the notice can arrive near 30s. Reserve room for
        # two complete hierarchy reads without extending the round deadline.
        until = min(deadline - 5, self.last_action + (30 if self.sent else 60))
        if AssignedVpnCheck(self).identity != self.check.identity:
            raise AssignedAppRequired("Application identity changed")
        while time.monotonic() < until:
            window = self.observe()
            target = self.transition_target(window, privacy=privacy)
            if target:
                kind, component, token, _ = target
                if time.monotonic() >= until or (token == old_token and not (privacy and kind == "home")):
                    return False
                if kind == "vpn":
                    activities = self.check._shell("dumpsys", "activity", "-a", "activities")
                    if not vpn_request_matches(activities, self.package, self.check.identity[1], 0, 0):
                        return False
                if self.device.app_package() != self.package or self.check._identity() != self.check.identity:
                    raise AssignedAppRequired("Application identity changed")
                fresh = self.observe()
                verified = self.transition_target(fresh, privacy=privacy)
                if verified == target:
                    break
                # The hierarchy can be one frame behind WM while Android
                # takes focus. Discard both samples and require a new pair.
                if verified or kind == "vpn" or not self.transition_pending(fresh, old_token):
                    return False
                if fresh and fresh.get("component"):
                    proof = fresh.get("focus_observation") or {}
                    if fresh["component"] != component or proof.get("token") not in (None, token):
                        return False
            elif not self.transition_pending(window, old_token):
                return False
            time.sleep(min(POLL_SECONDS, max(0, until - time.monotonic())))
        else:
            self.log(label + " observation expired without two stable foreground samples")
            return False
        if time.monotonic() >= until:
            return False
        # read_focus can unwind into a fresh cycle on a transient error. At
        # this point a failed read must instead leave the round unconfirmed.
        started = time.monotonic()
        focus = self.device.adb(CRASH_FOCUS_COMMAND, timeout=6)
        if license_in_focus(focus):
            raise PlayLicenseRequired()
        now = time.monotonic()
        if (not self.focus_matches(focus, token, component)
                or any(s in normalized(focus) for s in CRASH_FOCUS_HINTS)
                or now - started + fresh["focus_observation"]["elapsed_seconds"] > 5
                or now >= deadline):
            return False
        if privacy and kind == "notification":
            self.privacy_notice = (component, token)
        self.log(label + " interruption verified foreground=" + kind + ", resuming observation")
        return True

    def send_overlay_input(self, point=None, *, old_token=None, deadline=None, privacy=False):
        # If the broker lost the reply, delivery is unknown. Never retry input.
        try:
            if point is None:
                self.device.back()
            else:
                self.device.tap(*point)
        except (RuntimeError, TimeoutError) as exc:
            kind = "back" if point is None else "tap"
            reason = overlay_input_reason(exc)
            label = "Privacy input unconfirmed" if privacy else f"Overlay input unconfirmed method={kind}"
            self.log(f"{label} reason={reason}")
            if (reason in {"tap_unconfirmed", "mapping_timeout_before_input", "deadline_before_input",
                           "request_timeout", "adb_timeout"}
                    and deadline is not None and self.observe_interruption(old_token, deadline, privacy=privacy)):
                # The next top-level poll must independently authorize every
                # action. The prior navigation offer remains consumed.
                raise ResumeObservation() from None
            raise

    def fresh_native_close_offer(self, w, marker, button, *, require_navigation=True):
        if not button or not marker:
            return False
        token = w.get("native_navigation_observation")
        valid_token = isinstance(token, str) and token.startswith("xenoid-native-navigation/v1:")
        if require_navigation and not valid_token:
            return False
        attempts = getattr(self, "native_close_sent", {}).get(marker[0], ())
        return (len(attempts) < 2
                and (not valid_token or all(token not in attempt["observations"] for attempt in attempts))
                and not any(attempt["marker"] == marker and not attempt["confirmed"]
                            for attempt in attempts))

    def dismiss_overlay(self, w, deadline):
        self.screen("VPN app overlay")
        marker = self.close_marker(w)
        button = self.native_close(w, marker) if isinstance(self.device, PilotDevice) else None
        continuation = self.continue_target(w) if marker is None else None
        now = time.monotonic()
        native_ready = (self.fresh_native_close_offer(w, marker, button, require_navigation=False)
                        and now - self.last_action >= 1 and now + 10 < deadline)
        continue_ready = (continuation is not None and continuation[0][0] not in self.continue_sent
                          and now - self.last_action >= ACTION_COOLDOWN_SECONDS and now + 10 < deadline)
        if self.recover_stalled_ad(w, deadline, defer_for_exit=native_ready or continue_ready):
            return
        if self.missing_ad_key(w) is None:
            self.missing_ad_observation = None
        if marker is None and continuation is not None:
            self.advance_overlay(w, deadline)
            return
        if marker is None and self.recover_missing_ad_hierarchy(w, deadline):
            return
        if w and w.get("package")==self.package:
            for item in w.get("controls", ()):
                seen = labels(item)
                if not seen.intersection({"close","close ad","interstitial close button","close button","skip"}):
                    continue
                status = (item.get("class_name","").rsplit(".",1)[-1][:18],bool(marker),
                          bool(item.get("clickable")), bool(item.get("enabled")),
                          bool(bounds(item)), bool(item.get("window_focused")), len(seen))
                if status not in self.overlay_notes:
                    self.overlay_notes.add(status)
                    self.log("Dismissal control %s verified=%r clickable=%r enabled=%r visible=%r focused=%r labels=%d" % status)
        if marker is None:
            self.screen_hint("Awaiting a visible Close control")
            return
        if button and not native_ready:
            self.screen_hint("Waiting after the bounded native Close attempts")
            return
        # A video and its end sheet can share one Activity and the same WM token.
        # Allow at most one more verified Back, only after a fresh observation.
        prev = self.back_sent.get(marker[0], [])
        if not button and (len(prev) >= 2 or (prev and (w.get("native_navigation_observation") in prev[-1]
                                                       or time.monotonic() - self.last_action < 1))):
            self.screen_hint("Waiting for the overlay to leave")
            return
        first = time.monotonic()
        if first + 10 >= deadline:
            return
        self.log(("Skip" if marker[3]==("skip",) else "Close")+" observed on the foreground overlay")
        # Never act on the earlier snapshot. Re-read the same visible window.
        self.verify_action_identity("overlay", deadline)
        if time.monotonic() - first > 9.65:
            self.log("Close observation expired without input")
            return
        # Use the first part of the wait for the UI reader, which often
        # needs several seconds. Keep the 5 s lower bound on dispatch.
        time.sleep(max(0, first + 3.0 - time.monotonic()))
        def verify_at_send(fresh):
            recorded = time.monotonic()
            time.sleep(max(0,first + 5.0 - recorded))
            if not self.has_focus(marker[0],fresh["component"]):
                return False
            now = time.monotonic()
            age = now-recorded + fresh["focus_observation"]["elapsed_seconds"]
            return age <= 5 and 5 <= now-first <= 9.65 and now < deadline
        fresh = self.observe()
        if self.close_marker(fresh) != marker:
            self.log("Close changed or disappeared during the wait")
            return
        token = fresh.get("native_navigation_observation")
        if not isinstance(token, str) or not token.startswith("xenoid-native-navigation/v1:"):
            self.screen_hint("No verified Android navigation control")
            return
        # Accessibility window IDs are scoped to a reader connection.
        # Both snapshots must prove their own root and stable WindowManager
        # token. Compare all remaining properties of the actual button.
        current = self.native_close(fresh, marker) if button else None
        if button:
            def stable_properties(control):
                return {k:v for k,v in control.items() if k != "window_id"}
            if (not current or not self.fresh_native_close_offer(fresh, marker, current)
                    or current[1]!=button[1] or
                    stable_properties(current[0]) != stable_properties(button[0])):
                self.log("Close changed or disappeared during the wait")
                return
        if not verify_at_send(fresh):
            self.screen_hint("Foreground changed or expired before Android Back")
            return
        elapsed = time.monotonic() - first
        if not 5 <= elapsed <= 10 or time.monotonic() >= deadline:
            self.log("Close observation expired without input")
            return
        if not current and prev and any(token in used for used in prev):
            return
        method = "Android Back"
        native_attempt = None
        if current:
            method = "Native Close"
            if not hasattr(self, "native_close_sent"):
                self.native_close_sent = {}
            native_attempt = {"marker": marker, "observations": (w.get("native_navigation_observation"), token),
                              "confirmed": False}
            self.native_close_sent.setdefault(marker[0], []).append(native_attempt)
        else:
            self.back_sent.setdefault(marker[0], []).append((w.get("native_navigation_observation"), token))
        try:
            self.send_overlay_input(current[1] if current else None, old_token=marker[0], deadline=deadline)
            if native_attempt is not None:
                native_attempt["confirmed"] = True
        finally:
            self.last_action = time.monotonic()
        self.pending_return = first
        self.log(f"{method} requested at {elapsed:.2f}s, acknowledged at {self.last_action-first:.2f}s after Close")
        if current or len(self.back_sent[marker[0]])!=1 or time.monotonic()-first>7.5:
            return
        # A Back can leave the very same labelled control on screen. Check
        # immediately before the slower VPN poll. A different end card must
        # establish its own interval. Never replay a physical button press.
        if not self.has_focus(marker[0],fresh["component"]):
            return
        def identity(view):
            return [(c.get("class_name"),c.get("clickable"),c.get("resource_id"),
                     c.get("text"),c.get("content_desc"),c.get("window_layer"))
                    for c in controls(view) if bounds(c)==marker[2] and
                    tuple(sorted(labels(c)))==marker[3] and c.get("package")==self.package]
        old = identity(fresh)
        if len(old)!=1:
            return
        retry = self.observe()
        if self.close_marker(retry) != marker or identity(retry)!=old:
            return
        key = retry.get("native_navigation_observation")
        if (not isinstance(key,str) or not key.startswith("xenoid-native-navigation/v1:")
                or key in self.back_sent[marker[0]][0]
                or time.monotonic()-self.last_action < 1 or not verify_at_send(retry)):
            return
        elapsed = time.monotonic()-first
        if elapsed > 9.65 or time.monotonic() >= deadline:
            return
        self.back_sent[marker[0]].append((key,))
        self.send_overlay_input(old_token=marker[0], deadline=deadline)
        self.last_action = time.monotonic()
        self.log(f"Android Back requested at {elapsed:.2f}s, acknowledged at {self.last_action-first:.2f}s after Close")

    def screen_hint(self, message):
        if self.hint != message:
            self.log(message)
            self.hint = message

    def privacy_target(self, w):
        """Recognize the UMP sheet in the assigned app's own focused WebView."""
        if (not w or w.get("package") != self.package or self.canonical_component(w.get("component") or "") != self.main
                or self.vpn_return_focus(w) != (0, 0)):
            return None
        p = w["focus_observation"]
        if p.get("active_application_windows") != 1 or p["elapsed_seconds"] > 5:
            return None
        roots = [r for r in w.get("windows", ()) if r.get("window_active") or r.get("window_focused")]
        if len(roots) != 1:
            return None
        root = roots[0]
        area = bounds({"bounds": root.get("window_bounds")})
        if (root.get("window_type") != "TYPE_APPLICATION" or root.get("display_id") != 0
                or root.get("root_package") != self.package or not area
                or root.get("root_node_present_in_XML") is not True
                or root.get("window_active") is not True or root.get("window_focused") is not True
                or type(root.get("window_id")) is not int or root["window_id"] < 0
                or type(root.get("window_layer")) is not int):
            return None
        # The accessibility ID binds controls to one root only within a read.
        fields = ("window_id", "window_type", "window_layer", "display_id", "window_bounds")
        items = [c for c in w.get("controls", ()) if c.get("package") == self.package
                 and c.get("window_active") is True and c.get("window_focused") is True
                 and c.get("visible", True) is True and bounds(c)
                 and all(c.get(k) == root[k] for k in fields)]
        if (not any(c.get("class_name") == "android.webkit.WebView" for c in items)
                or not any("asks for your consent to use your personal data" in name
                           for c in items for name in labels(c))):
            return None
        buttons = []
        for label in ("consent", "manage options", "do not consent"):
            found = [c for c in items if label in labels(c)]
            if (len(found) != 1 or labels(found[0]) != {label}
                    or found[0].get("class_name") != "android.widget.Button"
                    or found[0].get("enabled") is not True or found[0].get("clickable") is not True):
                return None
            buttons.append(found[0])
        negative = buttons[-1]
        box = bounds(negative)
        if not (area[0] <= box[0] < box[2] <= area[2] and area[1] <= box[1] < box[3] <= area[3]):
            return None
        x, y = center(box)

        def covers(rect):
            return rect and rect[0] <= x < rect[2] and rect[1] <= y < rect[3]

        for node in w["controls"]:
            if node is not negative and node.get("clickable") and covers(bounds(node)):
                return None
        for other in w["windows"]:
            if other is root:
                continue
            if type(other.get("window_layer")) is not int or other.get("window_id") == root["window_id"]:
                return None
            if other["window_layer"] >= root["window_layer"]:
                rect = bounds({"bounds": other.get("window_bounds")})
                if not rect or covers(rect):
                    return None
        return (p["token"], root["window_layer"], area, tuple(map(bounds, buttons))), negative

    @staticmethod
    def has_privacy_text(w):
        return text_contains(w, {"asks for your consent to use your personal data", "do not consent"})

    def handle_privacy(self, w, deadline):
        if not self.has_privacy_text(w):
            return False
        self.screen_hint("Privacy form detected in the assigned app")
        target = self.privacy_target(w)
        if not target or self.privacy_sent or time.monotonic() + 3 >= deadline:
            return True
        self.verify_action_identity("privacy", deadline)
        started = time.monotonic()
        fresh = self.privacy_target(self.observe())
        if (fresh and target[0] == fresh[0] and self.has_focus(fresh[0][0], self.main)
                and time.monotonic() - started <= 5 and time.monotonic() + 2 < deadline):
            self.privacy_sent = True
            self.send_overlay_input(center(bounds(fresh[1])), old_token=fresh[0][0],
                                    deadline=deadline, privacy=True)
            self.last_action = time.monotonic()
            self.log("Input sent: Do not consent on app privacy form")
        return True

    def optional_sheet(self, w):
        if (not w or self.canonical_component(w.get("component") or "") != self.main or w.get("package") != self.package
                or self.vpn_return_focus(w) != (0,0) or w["focus_observation"]["elapsed_seconds"] > 5):
            return None
        visible = [c for c in w.get("controls", ()) if c.get("package") == self.package and bounds(c)
                   and c.get("window_active") is True and c.get("window_focused") is True]
        data = {"controls": visible}
        if (text_contains(data, {"data collection disclosure", "شفافیت جمع آوری داده"})
                and text_contains(data, {"agree and continue", "موافقم و ادامه می دهم"})):
            return ("disclosure", w["focus_observation"]["token"])
        if (text_contains(data, {"enjoying ", "راضی هستی؟"})
                and text_contains(data, {"tap the stars and tell us how your connection feels", "روی ستاره ها بزن"})
                and text_contains(data, {"choose stars", "ستاره را انتخاب کن"})):
            return ("rating", w["focus_observation"]["token"])
        return None

    def disclosure_close(self, w):
        """Match the observed native disclosure sheet's separate top-left X."""
        if self.optional_sheet(w) is None or self.optional_sheet(w)[0] != "disclosure":
            return None
        proof = w["focus_observation"]
        geometry = proof.get("geometry")
        windows, nodes = w.get("windows"), w.get("controls")
        if (w.get("truncated") is not False or proof.get("basis") != "independent_wm_focus_pair"
                or not isinstance(geometry, (list, tuple)) or len(geometry) != 3
                or any(type(v) is not int for v in geometry) or min(geometry[:2]) <= 0 or geometry[2] != 0
                or not isinstance(windows, list) or not isinstance(nodes, list)
                or any(not isinstance(n, dict) for n in windows + nodes)
                or any("webview" in n.get("class_name", "").lower() for n in nodes)):
            return None
        roots = [r for r in windows if r.get("window_type") == "TYPE_APPLICATION"]
        if len(roots) != 1 or proof.get("application_windows") != 1:
            return None
        root = roots[0]
        area = bounds({"bounds": root.get("window_bounds")})
        if (root.get("root_package") != self.package or root.get("root_node_present_in_XML") is not True
                or root.get("window_active") is not True or root.get("window_focused") is not True
                or type(root.get("window_id")) is not int or root["window_id"] < 0
                or type(root.get("window_layer")) is not int or root.get("display_id") != 0
                or area != (0, 0, geometry[0], geometry[1])):
            return None
        fields = ("window_id", "window_layer", "window_type", "window_bounds", "display_id")
        items = [n for n in nodes if n.get("package") == self.package and n.get("enabled") is True
                 and n.get("visible", True) is True and n.get("window_active") is True
                 and n.get("window_focused") is True and bounds(n)
                 and all(n.get(k) == root.get(k) for k in fields)]
        titles = {"data collection disclosure": "agree and continue",
                  "شفافیت جمع آوری داده": "موافقم و ادامه می دهم"}
        title = [n for n in items if len(labels(n)) == 1 and labels(n).issubset(titles)
                 and n.get("class_name") in {"android.view.View", "android.widget.TextView"}
                 and n.get("clickable") is False]
        if len(title) != 1:
            return None
        title = title[0]
        agree = [n for n in items if labels(n) == {titles[next(iter(labels(title)))]}
                 and n.get("class_name") == "android.widget.Button" and n.get("clickable") is True]
        if len(agree) != 1:
            return None
        title_box, agree_box = bounds(title), bounds(agree[0])
        left, top, right, bottom = title_box
        al, at, ar, ab = agree_box
        width, height = geometry[:2]
        if (not .8 * width <= right - left <= .96 * width or not 0 < bottom - top < .05 * height
                or not .25 * height < top < .65 * height or abs(al - left) > 2 or abs(ar - right) > 2
                or not bottom + .2 * height < at < ab < height
                or not .03 * height < ab - at < .1 * height):
            return None
        sheets = [n for n in items if n.get("class_name") == "android.view.View"
                  and not labels(n) and n.get("clickable") is False
                  and (box := bounds(n))[0] == 0 and box[2] == width
                  and .1 * height < box[1] < top and ab <= box[3] <= height]
        if len(sheets) != 1:
            return None
        sheet = bounds(sheets[0])
        candidates = []
        for n in items:
            if (n.get("class_name") != "android.widget.Button" or n.get("clickable") is not True
                    or labels(n) or n.get("resource_id")):
                continue
            l, t, r, b = bounds(n)
            size = r - l
            if (.06 * width <= size <= .15 * width and .9 <= size / (b - t) <= 1.1
                    and abs(l - left) <= 2 and r < width * .2
                    and 0 <= t - sheet[1] <= size * .4
                    and 1.5 * size <= top - t <= 4 * size and b < top):
                candidates.append(n)
        if len(candidates) != 1:
            return None
        button = candidates[0]
        box = bounds(button)

        def overlaps(rect):
            return rect and rect[0] < box[2] and box[0] < rect[2] and rect[1] < box[3] and box[1] < rect[3]

        for n in nodes:
            if n is not button and n.get("clickable") is True:
                rect = bounds(n)
                if rect is None or overlaps(rect):
                    return None
        for other in windows:
            if type(other.get("window_layer")) is not int:
                return None
            if other is not root and other["window_layer"] >= root["window_layer"]:
                rect = bounds({"bounds": other.get("window_bounds")})
                if rect is None or overlaps(rect):
                    return None
        return (proof["token"], tuple(geometry), root["window_layer"], sheet, title_box, agree_box, box), center(box)

    def dismiss_sheet(self, w, deadline):
        key = self.optional_sheet(w)
        if not key:
            return False
        if key in self.dismissed_sheets:
            self.screen_hint(key[0]+" sheet still active after dismissal")
            return True
        close = self.disclosure_close(w) if key[0] == "disclosure" else None
        if close:
            self.verify_action_identity("disclosure-close", deadline)
            fresh = self.observe()
            observed = time.monotonic()
            if (self.optional_sheet(fresh) == key and self.disclosure_close(fresh) == close
                    and observed + 2 < deadline and self.has_focus(key[1], self.main, "disclosure-close")
                    and time.monotonic() - observed + fresh["focus_observation"]["elapsed_seconds"] <= 5
                    and time.monotonic() + 2 < deadline):
                # Consume before dispatch: an unknown reply must never repeat the X.
                self.dismissed_sheets.add(key)
                try:
                    self.send_overlay_input(close[1], old_token=key[1], deadline=deadline)
                finally:
                    self.last_action = time.monotonic()
                self.log("Native Close requested on optional disclosure sheet")
            return True
        fresh = self.observe()
        if self.optional_sheet(fresh) == key and time.monotonic() + 2 < deadline:
            if self.has_focus(key[1], self.main, "sheet"):
                self.dismissed_sheets.add(key)
                self.device.back()
                self.last_action = time.monotonic()
                self.log("Back on optional " + key[0] + " sheet")
        return True

    def report_home(self, w):
        same = [c for c in controls(w) if c.get("package") == self.package and labels(c) & CONNECT_WORDS]
        embedded = sum("webview" in c.get("class_name", "").lower() for c in w.get("controls", ()))
        self.screen_hint("Home readiness controls=%d clickable=%d web=%d verified=%r" % (
             len(same), sum(bool(c.get("clickable")) for c in same), embedded, self.vpn_return_focus(w)==(0,0)))

    def refresh_detached_notice(self, w, deadline):
        """Repair only a caller-bound permission task that has no input window.

        The ad visible underneath is not the focused input target. Do not send
        its X, Continue or Back: first restore the assigned task's real focus.
        """
        if (not self.vpn_setup or w.get("package") != NOTICE_PACKAGE
                or w.get("component") != NOTICE_WINDOW):
            return False
        shell = self.check._shell

        def snapshot():
            activities = shell("dumpsys", "activity", "-a", "activities")
            inputs = shell("dumpsys", "input")
            focus = self.read_focus("notice")
            if license_in_focus(focus):
                raise PlayLicenseRequired()
            return detached_notice(focus, inputs, activities, self.check.identity[1], self.package, self.main)

        current = snapshot()
        if not current:
            self.notice_missing = None
            return False
        now = time.monotonic()
        if not self.notice_missing or self.notice_missing[0] != current:
            self.notice_missing = current, now
            self.screen_hint("Assigned permission request has no input window; observing recovery")
            return True
        if now - self.notice_missing[1] < 20:
            return True
        if (time.monotonic() + 10 + RETRY_RESERVE >= deadline
                or self.connect_count >= MAX_CONNECTS):
            return True
        if self.reopened:
            self.log("Unroutable permission task remained after the one app restart")
            raise RuntimeError("Unroutable permission window remained after app recovery")
        self.verify_action_identity("detached-permission", deadline)
        pid = shell("pidof", self.package)
        if not re.fullmatch(r"[1-9][0-9]{0,8}", pid):
            return True

        # Keep the older non-destructive Home/refocus option before Connect.
        # It is one-shot; if the same ghost still owns focus, use the bounded
        # assigned-app restart below instead of repeating Home or blind Back.
        if (not self.notice_refreshed and not self.sent and not self.connect_count
                and not self.vpn_pending and not self.vpn_consent_focus
                and no_vpn(shell("dumpsys", "connectivity"))):
            home = shell("cmd", "package", "resolve-activity", "--brief", "--user", "0",
                         "-a", "android.intent.action.MAIN", "-c", "android.intent.category.HOME")
            if home and self.canonical_component(home.splitlines()[-1]) == LAUNCHER:
                started = time.monotonic()
                if (snapshot() == current and self.check._identity() == self.check.identity
                        and shell("pidof", self.package) == pid
                        and no_vpn(shell("dumpsys", "connectivity"))
                        and self.has_focus(current[0], NOTICE_WINDOW, "detached-permission-home")
                        and time.monotonic() - started <= 5 and time.monotonic() + 60 < deadline):
                    self.notice_refreshed = True
                    self.notice_home_at = time.monotonic()
                    self.retry_observation = self.check.previous = self.pending_return = None
                    self.log("Detached permission task verified before Connect, requesting Home")
                    shell("am", "start", "--user", "0", "-a", "android.intent.action.MAIN",
                          "-c", "android.intent.category.HOME", "-n", LAUNCHER)
                    time.sleep(2)
                    token = self.launcher_token(self.observe())
                    if (token and self.check._identity() == self.check.identity
                            and shell("pidof", self.package) == pid
                            and self.has_focus(token, LAUNCHER) and time.monotonic() + 45 < deadline):
                        self.device.app_open()
                        self.last_action = time.monotonic()
                        self.log("Assigned app foregrounded after detached permission window")
                    return True
        if self.notice_refreshed and now - getattr(self, "notice_home_at", float("-inf")) < 10:
            return True
        # Closing only the identified requesting app cancels its own orphaned
        # permission request. No permission is accepted and no app data is reset.
        if snapshot() != current:
            return True
        checked_at = time.monotonic()
        if (self.check._identity() != self.check.identity or shell("pidof", self.package) != pid
                or not self.has_focus(current[0], NOTICE_WINDOW, "detached-permission-restart")
                or time.monotonic() - checked_at > 5
                or time.monotonic() + 10 + RETRY_RESERVE >= deadline):
            return True
        self.reopened = True
        self.log("Restarting the assigned app to cancel its unroutable permission request")
        self.close_assigned_app()
        self.reopen(deadline)
        self.log("Assigned app restarted without clearing data after detached permission window")
        raise ResumeObservation()

    def optional_notice(self, w):
        if not w or not is_notification(w) or self.vpn_return_focus(w) != (0,0):
            return None
        if not (w["component"].endswith(".GrantPermissionsActivity") and
                w["focus_observation"]["elapsed_seconds"]<=5):
            return None
        buttons = {c.get("resource_id","").partition(":id/")[2] for c in controls(w)
                   if c.get("package")==w.get("package") and c.get("clickable")
                   and c.get("window_active") is True and c.get("window_focused") is True}
        if ("permission_allow_button" not in buttons or
                not buttons & {"permission_deny_button","permission_deny_and_dont_ask_again_button"}):
            return None
        return (self.canonical_component(w["component"]), w["focus_observation"]["token"])

    def leave_notice(self, w, deadline):
        key = self.optional_notice(w)
        if not key or key in self.notice_back_sent or time.monotonic()+5 >= deadline:
            return
        activities = self.check._shell("dumpsys", "activity", "-a", "activities")
        if not notice_request_matches(activities, key[0], self.package, self.check.identity[1]):
            self.screen_hint("Notification requester not verified")
            return
        self.verify_action_identity("notice", deadline)
        if self.optional_notice(self.observe()) != key:
            return
        if not self.has_focus(key[1], key[0], "notice"):
            self.screen_hint("Notification focus changed")
            return
        if time.monotonic()+5 >= deadline:
            return
        if len(self.notice_back_sent) >= MAX_NOTIFICATION_BACKS:
            raise RuntimeError("Notification recovery limit reached")
        # Consume this exact request before dispatch, including an unknown
        # acknowledgement. A later request gets its own fresh ownership proof.
        self.notice_back_sent.add(key)
        self.device.back()
        if self.privacy_notice == key:
            # Only a successfully dismissed, independently verified notice
            # allows a newly observed form to offer the refusal again.
            self.privacy_sent = False
        self.privacy_notice = None
        self.last_action = time.monotonic()
        self.log("Optional notification prompt dismissed via Back")

    def app_state(self, w):
        """Read status and button from the same foreground Flutter window."""
        if (not w or self.canonical_component(w.get("component") or "") != self.main or w.get("package") != self.package
                or self.vpn_return_focus(w) != (0, 0) or w["focus_observation"]["elapsed_seconds"] > 5
                or any("webview" in n.get("class_name", "").lower() for n in w.get("controls", ()))):
            return "unknown"
        roots = [r for r in w.get("windows", ()) if r.get("root_package") == self.package
                 and r.get("root_node_present_in_XML") is True
                 and r.get("window_active") is True and r.get("window_focused") is True]
        if len(roots) != 1 or type(roots[0].get("window_id")) is not int:
            return "unknown"
        words = set()
        for c in w.get("controls", ()):
            if (c.get("package") != self.package or c.get("window_active") is not True
                    or c.get("window_focused") is not True or c.get("display_id") != 0
                    or c.get("window_id") != roots[0]["window_id"] or not bounds(c)):
                continue
            for field in ("text", "content_desc"):
                for line in str(c.get(field) or "").splitlines():
                    words.add(normalized(re.split("[,،]", line, maxsplit=1)[0]))
        if words & {"connecting", "disconnecting", "preparing connection", "cancel",
                    "در حال اتصال", "در حال قطع", "لغو"}:
            return "busy"
        if words & {"temporary vpn", "اتصال موقت"}:
            return "temporary"
        on = bool(words & {"connected", "متصل"})
        off = bool(words & {"disconnected", "not connected", "قطع", "متصل نیستید"})
        stop = bool(words & {"disconnect", "قطع اتصال"})
        start = bool(words & CONNECT_WORDS)
        if on and stop and not (off or start):
            return "connected"
        if off and start and not (on or stop):
            return "disconnected"
        return "unknown"

    def round_disconnect_confirmation_target(self, w):
        """Match only the owned Disconnect/Cancel bottom sheet, never a generic dialog."""
        if (not w or w.get("package") != self.package
                or self.canonical_component(w.get("component") or "") != self.main
                or self.vpn_return_focus(w) != (0, 0) or w.get("truncated") is not False):
            return None
        proof = w["focus_observation"]
        geometry = proof.get("geometry")
        if (proof["elapsed_seconds"] > 5 or proof.get("basis") != "independent_wm_focus_pair"
                or not isinstance(geometry, (list, tuple)) or len(geometry) != 3
                or any(type(v) is not int for v in geometry) or min(geometry[:2]) <= 0
                or geometry[2] not in range(4)
                or any("webview" in c.get("class_name", "").lower() for c in w.get("controls", ()))):
            return None
        width, height, _ = geometry
        roots = [r for r in w.get("windows", ()) if r.get("window_type") == "TYPE_APPLICATION"
                 and (r.get("window_active") or r.get("window_focused"))]
        if len(roots) != 1:
            return None
        root = roots[0]
        if (root.get("root_package") != self.package or root.get("root_node_present_in_XML") is not True
                or root.get("window_active") is not True or root.get("window_focused") is not True
                or type(root.get("display_id")) is not int or root["display_id"] != 0
                or type(root.get("window_id")) is not int or root["window_id"] < 0
                or type(root.get("window_layer")) is not int or root["window_layer"] < 0
                or tuple(root.get("window_bounds") or ()) != (0, 0, width, height)):
            return None
        fields = ("window_id", "window_layer", "window_type", "window_bounds", "display_id")
        items = [c for c in controls(w) if c.get("package") == self.package
                 and c.get("window_active") is True and c.get("window_focused") is True
                 and c.get("visible", True) is True and bounds(c)
                 and all(c.get(k) == root.get(k) for k in fields)]
        def exact(words, cls, clickable):
            return [c for c in items if c.get("class_name") == cls and c.get("clickable") is clickable
                    and len(labels(c)) == 1 and labels(c).issubset(words)]
        buttons = exact(DISCONNECT_WORDS, "android.widget.Button", True)
        cancel = exact({"cancel", "لغو"}, "android.widget.Button", True)
        title = exact(DISCONNECT_WORDS, "android.view.View", False)
        dismiss = exact({"dismiss", "بستن"}, "android.widget.Button", True)
        scrim = exact({"scrim"}, "android.view.View", True)
        if any(len(part) != 1 for part in (buttons, cancel, title, dismiss, scrim)):
            return None
        button, cancel, title, dismiss, scrim = (part[0] for part in (buttons, cancel, title, dismiss, scrim))
        a, b, c, d = bounds(button)
        e, f, g, h = bounds(cancel)
        tl, tt, tr, tb = bounds(title)
        dl, dt, dr, db = bounds(dismiss)
        sl, st, sr, sb = bounds(scrim)
        left, right = sorted((bounds(button), bounds(cancel)))
        if (not (0.03 * width < left[0] < 0.08 * width and 0.92 * width < right[2] < 0.97 * width
                 and 0.35 * width < c-a < 0.48 * width and abs((c-a)-(g-e)) <= 2
                 and abs(b-f) <= 2 and abs(d-h) <= 2 and 0.01 * width < right[0]-left[2] < 0.08 * width
                 and 0.78 * height < b < d < 0.95 * height and 0.03 * height < d-b < 0.08 * height
                 and (sl, st, sr) == (0, 0, width) and 0.5 * height < sb < 0.8 * height
                 and abs(dt-sb) <= 2 and abs(dl+dr-width) < 0.02 * width
                 and sb < db <= tt < tb < b and tr-tl > 0.6 * width)):
            return None
        timers = [n for n in items if n.get("class_name") == "android.view.View"
                  and n.get("clickable") is False and len(labels(n)) == 1
                  and re.fullmatch(r"\d{2,3}:\d{2}:\d{2}", next(iter(labels(n))))
                  and tb < bounds(n)[1] < bounds(n)[3] < b]
        if len(timers) != 1:
            return None
        x, y = center(bounds(button))
        def covers(box):
            return box and box[0] <= x < box[2] and box[1] <= y < box[3]
        if any(n is not button and n.get("clickable") and (not bounds(n) or covers(bounds(n))) for n in w["controls"]):
            return None
        for other in w["windows"]:
            if type(other.get("window_layer")) is not int:
                return None
            if other["window_layer"] > root["window_layer"]:
                box = bounds({"bounds": other.get("window_bounds")})
                if not box or covers(box):
                    return None
        key = ("disconnect-confirmation", self.main, proof["token"], tuple(geometry), root["window_id"], root["window_layer"],
               bounds(button), bounds(cancel), bounds(title), bounds(scrim), tuple(sorted(labels(button))))
        return key, button

    def guarded_round_disconnect(self, w, target, pid, *, confirmation=False):
        """Check identity and logical display focus inside the same Android tap command."""
        candidate = (self.round_disconnect_confirmation_target(w) if confirmation
                     else self.visible_action(w, action="disconnect"))
        if not candidate or candidate[1] != target:
            raise RuntimeError("Foreground round Disconnect target changed")
        proof = w["focus_observation"]
        geometry = proof.get("geometry")
        if (not isinstance(geometry, (list, tuple)) or len(geometry) != 3
                or any(type(v) is not int for v in geometry) or min(geometry[:2]) <= 0
                or geometry[2] not in range(4)):
            raise RuntimeError("Foreground round display could not be verified")
        x, y = center(bounds(target))
        if not (0 <= x < geometry[0] and 0 <= y < geometry[1]):
            raise RuntimeError("Foreground round Disconnect target changed")
        expected = "Window{" + proof["token"] + " u0 " + w["component"] + "}"
        path, uid, version = self.check.identity
        row = f"package:{self.package} versionCode:{version} uid:{uid}"
        frame = f"w={geometry[0]} h={geometry[1]} r={geometry[2]}"
        body = r'''skip() { printf 'ROUND_DISCONNECT_SKIPPED\n'; exit 0; }
user=$(am get-current-user) || exit 71
[ "$user" = 0 ] || skip
path=$(cmd package path --user 0 "$3") || exit 72
[ "$path" = "package:$4" ] || skip
listing=$(cmd package list packages -U --show-versioncode --user 0 "$3") || skip
row=$(printf '%s\n' "$listing" | grep -F -x -- "$5") || skip
[ "$row" = "$5" ] || skip
pid=$(pidof "$3") || skip
[ "$pid" = "$2" ] || skip
dump=$(dumpsys window displays) || exit 73
focus=$(printf '%s\n' "$dump" | sed -n 's/^[[:space:]]*mCurrentFocus=//p' | sed 's/[[:space:]]*$//')
frame=$(printf '%s\n' "$dump" | sed -n 's/^[[:space:]]*DisplayFrames \(w=[0-9][0-9]* h=[0-9][0-9]* r=[0-3]\)[[:space:]]*$/\1/p')
[ "$focus" = "$1" ] && [ "$frame" = "$6" ] || skip
pid=$(pidof "$3") || skip
[ "$pid" = "$2" ] || skip
input tap "$7" "$8" || exit 74
printf 'ROUND_DISCONNECT_SENT\n'
'''
        command = shlex.join(["timeout", "-s", "KILL", "5", "sh", "-c", body,
                              "xenoid-round-disconnect-confirm" if confirmation else "xenoid-round-disconnect",
                              expected, pid, self.package,
                              path, row, frame, str(x), str(y)])
        return self.device.adb(["shell", command], timeout=8)

    def begin_round_disconnect(self, w, deadline, pid, record):
        if (self.round_disconnect_sent or self.sent or self.round_ready
                or time.monotonic() + ROUND_DISCONNECT_SECONDS + RETRY_RESERVE + 10 >= deadline):
            return False
        first = self.visible_action(w, action="disconnect")
        if not first:
            self.screen_hint("Awaiting the assigned app's verified Disconnect control")
            return False
        self.verify_action_identity("round-disconnect", deadline)
        if self.device.app_package() != self.package:
            raise AssignedAppRequired("Application assignment changed before Disconnect")
        if self.check._shell("pidof", self.package) != pid or self.check._read() != record:
            return False
        fresh = self.observe()
        checked_at = time.monotonic()
        target = self.visible_action(fresh, action="disconnect")
        if (not target or target[0] != first[0]
                or fresh["focus_observation"].get("geometry") != w["focus_observation"].get("geometry")
                or fresh["focus_observation"]["elapsed_seconds"] + time.monotonic() - checked_at > 5
                or time.monotonic() + ROUND_DISCONNECT_SECONDS + RETRY_RESERVE + 10 >= deadline):
            return False
        self.round_disconnect_sent = True
        self.round_disconnect_pid = pid
        self.round_disconnect_until = min(deadline - RETRY_RESERVE,
                                          time.monotonic() + ROUND_DISCONNECT_SECONDS)
        self.round_off_observation = None
        self.check.previous = None
        self.check.next_read = float("-inf")
        try:
            reply = self.guarded_round_disconnect(fresh, target[1], pid)
        except (RuntimeError, TimeoutError):
            reply = None
        if isinstance(reply, str) and reply.strip() == "ROUND_DISCONNECT_SENT":
            self.log("Foreground round: Disconnect sent; awaiting Disconnected and no VPN")
        elif isinstance(reply, str) and reply.strip() == "ROUND_DISCONNECT_SKIPPED":
            self.log("Foreground round: Disconnect guard changed; observing without replay")
        else:
            self.log("Foreground round: Disconnect result unconfirmed; observing without replay")
        self.last_action = time.monotonic()
        return True

    def confirm_round_disconnect(self, w, deadline):
        first = self.round_disconnect_confirmation_target(w)
        if (not first or self.round_disconnect_confirm_sent or self.sent or self.round_ready
                or time.monotonic() + RETRY_RESERVE + 10 >= deadline):
            return False
        if self.round_disconnect_until is not None and time.monotonic() >= self.round_disconnect_until:
            raise RuntimeError("Foreground round Disconnect did not settle")
        self.verify_action_identity("round-disconnect-confirmation", deadline)
        if self.device.app_package() != self.package:
            raise AssignedAppRequired("Application assignment changed before Disconnect confirmation")
        pid = self.check._shell("pidof", self.package)
        if (not re.fullmatch(r"[1-9][0-9]{0,8}", pid)
                or self.round_disconnect_pid is not None and pid != self.round_disconnect_pid):
            return False
        # Complete the full identity/route checks before the short-lived UI proof.
        record = self.check._read()
        if not record or self.check._read() != record:
            return False
        fresh = self.observe()
        checked_at = time.monotonic()
        target = self.round_disconnect_confirmation_target(fresh)
        # Stock reads use separate UiAutomation connections. Bind each
        # candidate to its own root ID, then compare the shared WM identity
        # and complete semantic geometry; retain the fresh ID when consumed.
        if (not target or target[0][:4] != first[0][:4] or target[0][5:] != first[0][5:]
                or vpn_snapshot(self.check._shell("dumpsys", "connectivity"), self.check.identity[1]) != record
                or fresh["focus_observation"]["elapsed_seconds"] + time.monotonic() - checked_at > 5
                or time.monotonic() + RETRY_RESERVE + 10 >= deadline):
            return False
        # The final PID and WM focus checks run in the guarded Android tap,
        # without spending the UI lease on redundant broker round trips.
        if self.round_disconnect_until is not None:
            if time.monotonic() >= self.round_disconnect_until:
                raise RuntimeError("Foreground round Disconnect did not settle")
            if time.monotonic() + 8 >= self.round_disconnect_until:
                return False
        if not self.round_disconnect_sent:
            if time.monotonic() + ROUND_DISCONNECT_SECONDS + RETRY_RESERVE + 10 >= deadline:
                return False
            self.round_disconnect_sent = True
            self.round_disconnect_pid = pid
            self.round_disconnect_until = min(deadline - RETRY_RESERVE,
                                              time.monotonic() + ROUND_DISCONNECT_SECONDS)
            self.log("Foreground round: Resuming verified Disconnect confirmation")
        self.round_disconnect_confirm_sent = True
        self.round_disconnect_confirm_key = target[0]
        self.round_off_observation = None
        try:
            reply = self.guarded_round_disconnect(fresh, target[1], pid, confirmation=True)
        except (RuntimeError, TimeoutError):
            reply = None
        if isinstance(reply, str) and reply.strip() == "ROUND_DISCONNECT_SENT":
            self.log("Foreground round: Disconnect confirmation sent; awaiting Disconnected and no VPN")
        elif isinstance(reply, str) and reply.strip() == "ROUND_DISCONNECT_SKIPPED":
            self.log("Foreground round: Disconnect confirmation guard changed; observing without replay")
        else:
            self.log("Foreground round: Disconnect confirmation result unconfirmed; observing without replay")
        self.last_action = time.monotonic()
        return True

    def prepare_foreground_round(self, w, deadline):
        if not FOREGROUND_REPEAT_ROUNDS or self.round_ready or self.sent:
            return
        if (self.round_disconnect_sent and self.round_disconnect_until is not None
                and time.monotonic() >= self.round_disconnect_until):
            raise RuntimeError("Foreground round Disconnect did not settle")
        if self.round_disconnect_confirmation_target(w):
            self.confirm_round_disconnect(w, deadline)
            return
        if self.app_state(w) != "disconnected" or not self.confirmed_home(w):
            self.round_off_observation = None
            return
        self.verify_action_identity("round-disconnected", deadline)
        pid = self.check._shell("pidof", self.package)
        if not re.fullmatch(r"[1-9][0-9]{0,8}", pid):
            self.round_off_observation = None
            return
        if self.round_disconnect_pid is not None and pid != self.round_disconnect_pid:
            raise RuntimeError("Foreground round process changed before Disconnect settled")
        if not no_vpn(self.check._shell("dumpsys", "connectivity")):
            self.round_off_observation = None
            return
        fresh = self.observe()
        checked_at = time.monotonic()
        if self.app_state(fresh) != "disconnected" or not self.confirmed_home(fresh):
            self.round_off_observation = None
            return
        proof = fresh["focus_observation"]
        geometry = proof.get("geometry")
        if (not isinstance(geometry, (tuple, list)) or len(geometry) != 3
                or any(type(value) is not int for value in geometry) or min(geometry[:2]) <= 0
                or geometry[2] not in range(4)
                or self.check._shell("pidof", self.package) != pid
                or not no_vpn(self.check._shell("dumpsys", "connectivity"))
                or not self.has_focus(proof["token"], self.main)
                or proof["elapsed_seconds"] + time.monotonic() - checked_at > 5
                or time.monotonic() + RETRY_RESERVE >= deadline):
            self.round_off_observation = None
            return
        if self.round_disconnect_until is not None and time.monotonic() >= self.round_disconnect_until:
            raise RuntimeError("Foreground round Disconnect did not settle")
        key = pid, proof["token"], tuple(geometry)
        previous = self.round_off_observation
        if previous is None or previous[0] != key:
            self.round_off_observation = key, time.monotonic()
            self.log("Foreground round: Disconnected and no VPN observed (1/2)")
            return
        if time.monotonic() - previous[1] < RETRY_QUIET:
            return
        self.round_ready = True
        self.log("Foreground round: Disconnected and no VPN confirmed (2/2); ready for Connect")

    def maybe_connect(self, w, deadline, prior):
        if FOREGROUND_REPEAT_ROUNDS and not self.round_ready:
            return
        retry = self.sent
        first = self.visible_action(w, retry=retry)
        if not first or time.monotonic() - self.last_action < ACTION_COOLDOWN_SECONDS:
            return
        if self.connect_count >= MAX_CONNECTS:
            # A recovery reopens the app but retains the original Connect budget.
            raise RuntimeError("VPN app confirmed disconnection after connection attempts")
        if retry:
            if (self.app_state(w) != "disconnected" or not self.check.permission_logged
                    or not no_vpn(self.check._shell("dumpsys", "connectivity"))):
                return
            now = time.monotonic()
            if not prior or first[0] != prior[0] or now - prior[1] > 30:
                self.retry_observation = first[0], now
                self.log("VPN app returned to Disconnected without a VPN, checking again")
                return
            if now - prior[1] < RETRY_QUIET:
                self.retry_observation = prior
                return
            if self.connect_count >= MAX_CONNECTS or deadline - now < RETRY_RESERVE:
                raise RuntimeError("VPN app confirmed disconnection after connection attempts")
        self.verify_action_identity("connect", deadline)
        pid = self.check._shell("pidof", self.package)
        if not re.fullmatch("[1-9][0-9]{0,8}", pid):
            return
        if FOREGROUND_REPEAT_ROUNDS:
            if (self.connect_count == 0 and (self.round_off_observation is None
                    or pid != self.round_off_observation[0][0])):
                raise RuntimeError("Foreground round process changed before Connect")
            if not no_vpn(self.check._shell("dumpsys", "connectivity")):
                if not retry:
                    self.round_ready = False
                    self.round_off_observation = None
                return
        fresh_window = self.observe()
        fresh = self.visible_action(fresh_window, retry=retry)
        if not fresh or fresh[0] != first[0]:
            return
        if retry and self.app_state(fresh_window) != "disconnected":
            return
        epoch = self.check._shell("date", "+%s%3N")
        if not re.fullmatch("[0-9]{13}", epoch):
            return
        if deadline - time.monotonic() < RETRY_RESERVE:
            raise RuntimeError("Insufficient time remains to verify a new VPN connection")
        self.connect_count += 1
        self.check.previous = self.check.last_reason = None
        self.check.next_read = float("-inf")
        self.attempt = pid, int(epoch)
        self.sent = True
        self.tap(fresh[1], fresh[0][0])
        self.log(f"VPN app connection attempt {self.connect_count} of {MAX_CONNECTS}")

    def reopen(self, deadline):
        """Keep the original budgets and invalidate all process-specific state."""
        count, declined = self.connect_count, self.privacy_sent
        close_unconfirmed = self.close_unconfirmed
        notice_back_sent = self.notice_back_sent.copy()
        round_state = (self.round_ready, self.round_disconnect_sent,
                       self.round_disconnect_pid, self.round_disconnect_until,
                       self.round_disconnect_confirm_sent, self.round_disconnect_confirm_key)
        retries, rechecks = self.focus_retries, self.overlay_rechecks
        privacy_rechecks = self.privacy_rechecks
        expected = self.package, self.main, self.check.identity
        self.__init__(self.device)
        if (self.package, self.main, self.check.identity) != expected:
            raise AssignedAppRequired("Application identity changed during recovery")
        self.deadline = deadline
        self.reopened = True
        self.close_unconfirmed = close_unconfirmed
        self.focus_retries = retries
        self.overlay_rechecks = rechecks
        self.privacy_rechecks = privacy_rechecks
        self.connect_count = count
        self.privacy_sent = declined
        self.notice_back_sent = notice_back_sent
        (self.round_ready, self.round_disconnect_sent,
         self.round_disconnect_pid, self.round_disconnect_until,
         self.round_disconnect_confirm_sent, self.round_disconnect_confirm_key) = round_state
        if FOREGROUND_REPEAT_ROUNDS:
            self.round_ready = False
            self.round_disconnect_pid = None
            if round_state[0]:
                self.round_disconnect_until = None
        self.device.app_open()
        self.launch_requested = True
        self.vpn_setup = True

    def launcher_token(self, w):
        if (w and w.get("package") == "com.android.launcher3" and w.get("component") == LAUNCHER
                and self.vpn_return_focus(w) == (0, 0) and w["focus_observation"]["elapsed_seconds"] <= 5
                and w["focus_observation"].get("active_application_windows") == 1):
            return w["focus_observation"]["token"]

    def recover_service_exit(self, w, deadline):
        token = self.launcher_token(w)
        if not self.sent or not self.attempt or not token:
            return
        shell = self.check._shell
        # APP_ID excludes shell metacharacters.
        check_absent = 'pidof ' + self.package + ' 2>&1 || { [ "$?" = 1 ] && echo ABSENT; }'
        if shell(check_absent) != "ABSENT":
            return
        lines = shell("logcat", "-d", "-b", "events", "-v", "epoch", "-t", "10000", "--uid=1000",
                      "-e", self.package, "-s", "am_crash:I", "am_proc_died:I")
        if not service_exit(lines, *self.attempt, self.package):
            return
        self.screen_hint("VPN service startup crash and process exit confirmed")
        if self.reopened or self.connect_count >= MAX_CONNECTS or time.monotonic() + 5 + RETRY_RESERVE >= deadline:
            raise RuntimeError("VPN service exited without recovery budget")
        resolved = shell("cmd", "package", "resolve-activity", "--brief", "--user", "0",
                         "-a", "android.intent.action.MAIN", "-c", "android.intent.category.HOME")
        if (not resolved or self.canonical_component(resolved.splitlines()[-1]) != LAUNCHER
                or not no_vpn(shell("dumpsys", "connectivity"))):
            return
        time.sleep(3)
        if AssignedVpnCheck(self).identity != self.check.identity:
            raise AssignedAppRequired("Application identity changed")
        if self.launcher_token(self.observe()) != token:
            return
        now = time.monotonic()
        if (self.check._identity() != self.check.identity or not no_vpn(shell("dumpsys", "connectivity"))
                or shell(check_absent) != "ABSENT" or not self.has_focus(token, LAUNCHER)
                or time.monotonic() - now > 5 or time.monotonic() + RETRY_RESERVE >= deadline):
            return
        # The OS already stopped the assigned app. Never issue an app-close for a service exit.
        self.reopen(deadline)
        self.log("VPN service exit: reopened app after verified process death")
        raise ResumeObservation()

    def assigned_process_absent(self):
        """Only an empty pidof result with exit 1 proves process absence."""
        command = ("xenoid_pid_output=$(pidof " + self.package + " 2>&1); xenoid_pid_status=$?\n"
                   'if [ "$xenoid_pid_status" -eq 1 ] && [ -z "$xenoid_pid_output" ]; then '
                   "printf 'XENOID_PID_ABSENT\\n'; else printf 'XENOID_PID_UNPROVEN\\n'; fi")
        try:
            return self.check._shell(command) == "XENOID_PID_ABSENT"
        except AssignedAppRequired:
            raise
        except (RuntimeError, TimeoutError):
            return False

    def start_fresh_assigned_task(self, launcher, deadline):
        """Repair one dead stale-task launch, without stopping a live process."""
        if (getattr(self, "fresh_task_requested", False)
                or time.monotonic() + RETRY_RESERVE + 25 >= deadline):
            return False
        self.verify_action_identity("fresh-task-launch", deadline)
        info = self.check._shell("cmd", "package", "resolve-activity", "--user", "0",
                                 "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
                                 "-p", self.package)
        recents = self.check._shell("dumpsys", "activity", "recents")
        activities = self.check._shell("dumpsys", "activity", "-a", "activities")
        if not fresh_task_scope_matches(info, recents, activities, self.package, self.main, self.check.identity):
            return False
        fresh = self.observe()
        checked_at = time.monotonic()
        if (self.background_launcher_proof(fresh) != launcher or not self.default_launcher_matches()
                or self.check.launcher() != self.main or self.device.app_package() != self.package
                or not no_vpn(self.check._shell("dumpsys", "connectivity"))
                or not self.has_focus(launcher[0], LAUNCHER)
                or time.monotonic() - checked_at > 5
                or time.monotonic() + RETRY_RESERVE + 25 >= deadline):
            return False
        expected = "Window{" + launcher[0] + " u0 " + LAUNCHER + "}"
        body = r'''user=$(am get-current-user) || exit 71
if [ "$user" != 0 ]; then printf 'FRESH_TASK_SKIPPED\n'; exit 0; fi
focus=$(dumpsys window displays | sed -n 's/^[[:space:]]*mCurrentFocus=//p' | sed 's/[[:space:]]*$//') || exit 72
if [ "$focus" != "$1" ]; then printf 'FRESH_TASK_SKIPPED\n'; exit 0; fi
output=$(pidof "$2" 2>&1); status=$?
if [ "$status" -ne 1 ] || [ -n "$output" ]; then printf 'FRESH_TASK_SKIPPED\n'; exit 0; fi
am start --user 0 -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -f 0x10008000 -n "$3" >/dev/null 2>&1 || exit 73
printf 'FRESH_TASK_REQUESTED\n'
'''
        command = shlex.join(["timeout", "-s", "KILL", "10", "sh", "-c", body,
                              "xenoid-fresh-task", expected, self.package, self.main])
        # Consume before dispatch. This repairs an already requested launch;
        # no second stop, data reset, connection budget or replay is allowed.
        self.fresh_task_requested = True
        self.reopened = True
        # Retain consumed notification keys and privacy decisions. A new
        # process may present a distinct request within the original limit.
        self.notice_missing = self.privacy_notice = None
        self.check.previous = self.retry_observation = None
        self.check.next_read = float("-inf")
        try:
            reply = self.device.adb(["shell", command], timeout=13)
        except (RuntimeError, TimeoutError):
            reply = None
        self.preconnect_launch_grace_until = min(deadline, time.monotonic() + 15)
        if isinstance(reply, str) and reply.strip() == "FRESH_TASK_REQUESTED":
            self.log("Fresh assigned task launch requested; awaiting process and normal UI verification")
        elif isinstance(reply, str) and reply.strip() == "FRESH_TASK_SKIPPED":
            self.log("Fresh task launch guard changed; no start sent")
        else:
            self.log("Fresh task launch result unconfirmed; observing without replay")
        return True

    def fail_preconnect_exit(self, w, deadline):
        """Repair one dead requested launch, then fail early if it stays absent."""
        if (not self.launch_requested or not self.vpn_setup or self.sent or self.attempt is not None
                or time.monotonic() < getattr(self, "preconnect_launch_grace_until", float("-inf"))
                or time.monotonic() + 13 >= deadline):
            return
        launcher = self.background_launcher_proof(w)
        if not launcher:
            return
        self.verify_action_identity("preconnect-exit", deadline)
        if (not self.default_launcher_matches() or not self.assigned_process_absent()
                or not no_vpn(self.check._shell("dumpsys", "connectivity"))):
            return
        time.sleep(3)
        fresh = self.observe()
        if self.background_launcher_proof(fresh) != launcher:
            return
        checked_at = time.monotonic()
        if self.check._identity() != self.check.identity:
            raise AssignedAppRequired("Application identity changed")
        if (not self.default_launcher_matches() or not self.assigned_process_absent()
                or not no_vpn(self.check._shell("dumpsys", "connectivity"))
                or not self.has_focus(launcher[0], LAUNCHER)
                or time.monotonic() - checked_at > 5):
            return
        if time.monotonic() >= deadline:
            expire_attempt(None, None)
        if self.start_fresh_assigned_task(launcher, deadline):
            raise ResumeObservation()
        self.log("Assigned app launch exited before Connect; process absence verified twice")
        raise RuntimeError("Assigned app exited before Connect")

    def process(self, w, deadline):
        if self.missing_ad_key(w) is None:
            self.missing_ad_observation = None
        if self.ad_focus_key(w) is None:
            self.stalled_ad_observation = None
        prior, self.retry_observation = self.retry_observation, None
        if not w:
            return
        owner = w.get("package")
        if owner != "com.android.vending":
            self.store_observation = None
        if owner == self.package and self.canonical_component(w.get("component") or "") == self.main:
            self.store_return_pending = None
        if owner != NOTICE_PACKAGE or w.get("component") != NOTICE_WINDOW:
            self.notice_missing = None
        if (self.pending_return is not None and self.vpn_return_focus(w) == (0,0)
                and self.canonical_component(w.get("component") or "") == self.main and owner==self.package):
            self.log(f"Overlay return observed at {time.monotonic()-self.pending_return:.2f}s after Close")
            self.pending_return = None
        if owner == VPN_PACKAGE:
            self.screen("Android VPN prompt")
            self.respond_to_vpn(w, deadline)
            return
        if owner == NOTICE_PACKAGE and w.get("component") == NOTICE_WINDOW:
            if self.refresh_detached_notice(w, deadline):
                return
        if owner == self.package and self.canonical_component(w.get("component") or "") == self.main:
            self.screen("VPN app home")
            if self.handle_privacy(w, deadline) or self.dismiss_sheet(w, deadline):
                return
            if not self.sent:
                self.report_home(w)
        elif is_notification(w):
            self.screen("notification request")
            self.leave_notice(w, deadline)
            return
        elif "adactivity" in normalized(w.get("component", "")):
            self.dismiss_overlay(w, deadline)
            return
        elif owner == "com.android.vending":
            self.screen("store")
            self.recover_store(w, deadline)
            return
        else:
            self.screen("other window")
            if owner == NOTICE_PACKAGE:
                return
            if self.recover_store_return(w, deadline):
                return
            self.fail_preconnect_exit(w, deadline)
            self.recover_service_exit(w, deadline)
            return
        self.maybe_connect(w, deadline, prior)

    def confirmed_home(self, w):
        if (not w or w.get("package") != self.package or self.canonical_component(w.get("component") or "") != self.main
                or self.vpn_return_focus(w) != (0,0) or self.optional_sheet(w)
                or any("webview" in n.get("class_name","").lower() for n in w.get("controls",()))):
            return False
        proof = w["focus_observation"]
        return (proof.get("active_application_windows")==1 and proof["elapsed_seconds"]<=5
                and self.has_focus(proof["token"], self.main))

    def existing_connection_ready(self, w, deadline):
        """Verify an already-connected app without inventing a Connect attempt."""
        if (self.sent or self.attempt or self.connect_count
                or FOREGROUND_REPEAT_ROUNDS and (self.round_ready or self.round_disconnect_sent)
                or (not (FOREGROUND_REPEAT_ROUNDS or BACKGROUND_VERIFIED_CONNECTIONS)
                    and self.existing_connection_cleanup_requested)):
            return False

        def reset():
            self.existing_connection = None
            self.check.previous = None
            return False

        if self.app_state(w) != "connected" or not self.confirmed_home(w):
            return reset()
        proof = w["focus_observation"]
        geometry = proof.get("geometry")
        if (proof.get("basis") != "independent_wm_focus_pair"
                or not isinstance(geometry, (list, tuple)) or len(geometry) != 3
                or any(type(value) is not int for value in geometry)
                or min(geometry[:2]) <= 0 or geometry[2] not in range(4)):
            return reset()
        self.verify_action_identity("existing-connection", deadline)
        pid = self.check._shell("pidof", self.package)
        if not re.fullmatch(r"[1-9][0-9]{0,8}", pid):
            return reset()
        if FOREGROUND_REPEAT_ROUNDS:
            record = self.check._read()
            if record:
                self.begin_round_disconnect(w, deadline, pid, record)
            return False
        identity = pid, proof["token"], tuple(geometry)
        if identity != self.existing_connection:
            self.existing_connection = identity
            self.check.previous = None
            self.check.next_read = float("-inf")
        if not self.check.poll(deadline, existing=True):
            return False
        fresh = self.observe()
        if (self.app_state(fresh) != "connected" or not self.confirmed_home(fresh)
                or fresh["focus_observation"]["token"] != identity[1]
                or tuple(fresh["focus_observation"].get("geometry") or ()) != identity[2]
                or self.check.previous is None):
            return reset()
        record, observed_at = self.check.previous
        current = self.check._read()
        if (current != record or time.monotonic() - observed_at > 25
                or self.check._shell("pidof", self.package) != pid
                or not self.has_focus(identity[1], self.main)):
            return reset()
        if time.monotonic() >= deadline:
            expire_attempt(None, None)
        if not (FOREGROUND_REPEAT_ROUNDS or BACKGROUND_VERIFIED_CONNECTIONS):
            # A failed attempt can leave a valid tunnel behind. Consume this
            # cleanup before dispatch so an uncertain result cannot be replayed
            # or turned into a health-only success on every following loop.
            self.existing_connection_cleanup_requested = True
            if self.close_assigned_app() is not True:
                raise RuntimeError("Residual connection cleanup result was not confirmed")
            self.log("Residual assigned VPN connection closed without clearing data")
            return True
        self.park_verified_connection(fresh, deadline, pid, record)
        self.log("Existing assigned VPN connection verified; app left running")
        self.log("Existing connection check completed successfully")
        return True

    def background_launcher_proof(self, w):
        """Require the real, independently observed user-0 launcher root."""
        token = self.launcher_token(w)
        if not token or w.get("truncated") is not False:
            return None
        proof = w["focus_observation"]
        geometry = proof.get("geometry")
        roots = [r for r in w.get("windows", ())
                 if r.get("window_type") == "TYPE_APPLICATION"
                 and (r.get("window_active") or r.get("window_focused"))]
        if (proof.get("basis") != "independent_wm_focus_pair"
                or not isinstance(geometry, (list, tuple)) or len(geometry) != 3
                or any(type(value) is not int for value in geometry)
                or min(geometry[:2]) <= 0 or geometry[2] not in range(4)
                or len(roots) != 1 or roots[0].get("root_package") != "com.android.launcher3"
                or roots[0].get("root_node_present_in_XML") is not True
                or roots[0].get("window_active") is not True
                or roots[0].get("window_focused") is not True
                or tuple(roots[0].get("window_bounds") or ()) != (0, 0, *geometry[:2])
                or not self.has_focus(token, LAUNCHER)):
            return None
        return token, tuple(geometry)

    def default_launcher_matches(self):
        resolved = self.check._shell("cmd", "package", "resolve-activity", "--brief", "--user", "0",
                                     "-a", "android.intent.action.MAIN", "-c", "android.intent.category.HOME")
        components = [line.strip() for line in resolved.splitlines() if "/" in line]
        return len(components) == 1 and self.canonical_component(components[0]) == LAUNCHER

    def background_connection_ready(self, w, deadline, *, expected=None):
        """Verify native UID-owned VPN state while leaving the app backgrounded."""
        if FOREGROUND_REPEAT_ROUNDS or not BACKGROUND_VERIFIED_CONNECTIONS:
            return False
        launcher = self.background_launcher_proof(w)
        if not launcher or time.monotonic() + BACKGROUND_ROUTE_QUIET_SECONDS + 10 >= deadline:
            return False
        self.verify_action_identity("background-connection", deadline)
        if not self.default_launcher_matches():
            return False
        if self.assigned_process_absent():
            return False
        pid = self.check._shell("pidof", self.package)
        started = time.monotonic()
        record = self.check._read()
        if (not re.fullmatch(r"[1-9][0-9]{0,8}", pid) or not record
                or time.monotonic() - started > 10 or (expected is not None and (pid, record) != expected)):
            return False
        time.sleep(BACKGROUND_ROUTE_QUIET_SECONDS)
        started = time.monotonic()
        fresh = self.observe()
        if (self.background_launcher_proof(fresh) != launcher or self.check._read() != record
                or self.check._shell("pidof", self.package) != pid
                or self.check._identity() != self.check.identity
                or not self.has_focus(launcher[0], LAUNCHER)
                or time.monotonic() - started > 10 or time.monotonic() >= deadline):
            return False
        self.log("Assigned VPN remains validated in background after 15s (stable UID route and PID)")
        return True

    def retain_verified_foreground_connection(self, w, deadline, pid, record):
        """Defer optional parking only while the original foreground VPN is proven."""
        if (getattr(self, "background_home_requested", False) or not record
                or not isinstance(pid, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", pid)
                or time.monotonic() + 10 >= deadline
                or self.app_state(w) != "connected" or self.vpn_return_focus(w) != (0, 0)):
            return False
        token = w["focus_observation"]["token"]
        started = time.monotonic()
        if (self.device.app_package() != self.package
                or self.check._shell("pidof", self.package) != pid
                or self.check._read() != record
                or self.check._shell("pidof", self.package) != pid
                or not self.has_focus(token, self.main)
                or time.monotonic() - started > 10 or time.monotonic() >= deadline):
            return False
        self.log("Background parking deferred; assigned foreground VPN reverified and retained")
        return True

    def park_verified_connection(self, w, deadline, pid, record):
        """Park once when safe, otherwise reverify the untouched foreground VPN."""
        if FOREGROUND_REPEAT_ROUNDS or not BACKGROUND_VERIFIED_CONNECTIONS:
            return
        def defer():
            if not self.retain_verified_foreground_connection(w, deadline, pid, record):
                raise RuntimeError("Background VPN preservation could not be verified")
        reserve = BACKGROUND_ROUTE_QUIET_SECONDS + RETRY_RESERVE + 10
        if getattr(self, "background_home_requested", False):
            raise RuntimeError("Background VPN preservation could not be verified")
        if time.monotonic() + reserve >= deadline:
            return defer()
        self.verify_action_identity("background-home", deadline)
        fresh = self.observe()
        started = time.monotonic()
        proof = self.paired_focus(fresh) if fresh else None
        if proof and (fresh.get("package") != self.package
                      or self.canonical_component(fresh.get("component") or "") != self.main
                      or proof["user"] != 0 or proof["display_id"] != 0
                      or proof["token"] != w["focus_observation"]["token"]):
            raise RuntimeError("Background VPN preservation could not be verified")
        if (not proof or self.vpn_return_focus(fresh) != (0, 0)
                or proof["elapsed_seconds"] > 5):
            return defer()
        if not self.confirmed_home(fresh):
            raise RuntimeError("Background VPN preservation could not be verified")
        if self.check._shell("pidof", self.package) != pid or self.check._read() != record:
            raise RuntimeError("Background VPN preservation could not be verified")
        if not self.default_launcher_matches():
            return defer()
        if not self.has_focus(fresh["focus_observation"]["token"], self.main):
            raise RuntimeError("Background VPN preservation could not be verified")
        if time.monotonic() - started > 5 or time.monotonic() + reserve >= deadline:
            return defer()
        self.background_home_requested = True
        try:
            self.device.keyevent("KEYCODE_HOME")
        except (RuntimeError, TimeoutError):
            self.log("Background Home result unconfirmed; verifying without replay")
        time.sleep(1)
        if not self.background_connection_ready(self.observe(), deadline, expected=(pid, record)):
            raise RuntimeError("Background VPN preservation could not be verified")

    def stage_fingerprint(self, w):
        """Arm only in the assigned launcher's own, independently focused window."""
        if (not w or w.get("package") != self.package
                or self.canonical_component(w.get("component") or "") != self.main
                or self.vpn_return_focus(w) != (0, 0) or w.get("truncated") is not False):
            return None
        proof = w["focus_observation"]
        geometry = proof.get("geometry")
        if (proof.get("basis") != "independent_wm_focus_pair"
                or proof["elapsed_seconds"] > 5
                or not isinstance(geometry, (list, tuple)) or len(geometry) != 3
                or any(type(value) is not int for value in geometry)
                or min(geometry[:2]) <= 0 or geometry[2] not in range(4)):
            return None
        roots = [r for r in w.get("windows", ())
                 if r.get("window_type") == "TYPE_APPLICATION"
                 and (r.get("window_active") or r.get("window_focused"))]
        if (len(roots) != 1 or roots[0].get("root_package") != self.package
                or roots[0].get("root_node_present_in_XML") is not True
                or roots[0].get("window_active") is not True
                or roots[0].get("window_focused") is not True
                or tuple(roots[0].get("window_bounds") or ()) != (0, 0, *geometry[:2])
                or not self.has_focus(proof["token"], self.main)):
            return None
        state = self.app_state(w)
        if state == "connected":
            # A stale Connected UI may have a ticking timer despite no tunnel.
            # Actual route validation completes through existing_connection_ready.
            content = ("connected-awaiting-route",)
        else:
            content = tuple(sorted((str(c.get("class_name", "")), str(c.get("resource_id", "")),
                                    str(c.get("text", "")), str(c.get("content_desc", "")),
                                    tuple(bounds(c)), bool(c.get("enabled")), bool(c.get("clickable")))
                                   for c in w.get("controls", ())
                                   if c.get("package") == self.package and bounds(c)
                                   and c.get("window_active") is True and c.get("window_focused") is True))
        return proof["token"], tuple(geometry), state, content

    def recover_stalled_home(self, w, deadline):
        """One restart of a stationary app stage, only after proving no VPN."""
        identity = self.stage_fingerprint(w)
        now = time.monotonic()
        if identity is None or self.reopened:
            self.stage_watch = None
            return False
        watch = identity, self.last_action
        if not self.stage_watch or self.stage_watch[0] != watch:
            self.stage_watch = watch, now
            return False
        if now - self.stage_watch[1] < STAGE_STALL_SECONDS or now + RETRY_RESERVE + 10 >= deadline:
            return False
        self.verify_action_identity("stalled-home", deadline)
        pid = self.check._shell("pidof", self.package)
        if (not re.fullmatch(r"[1-9][0-9]{0,8}", pid)
                or not no_vpn(self.check._shell("dumpsys", "connectivity"))):
            return False
        fresh = self.observe()
        checked = time.monotonic()
        if (self.stage_fingerprint(fresh) != identity
                or self.check._shell("pidof", self.package) != pid
                or not no_vpn(self.check._shell("dumpsys", "connectivity"))
                or not self.has_focus(identity[0], self.main)
                or time.monotonic() - checked > 5
                or time.monotonic() + RETRY_RESERVE >= deadline):
            return False
        self.log("Stationary app stage verified without a VPN; restarting assigned app once")
        self.close_assigned_app()
        self.reopen(deadline)
        raise ResumeObservation()

    def run(self, deadline):
        self.deadline = deadline
        opened = None
        while time.monotonic() < deadline:
            was_relaunched = getattr(self, "reopened", False)
            try:
                if not self.vpn_setup:
                    self.check_target_crash()
                    current = self.observe()
                    if self.background_connection_ready(current, deadline):
                        self.log("Background connection check completed successfully")
                        return "background_connected"
                    if FOREGROUND_REPEAT_ROUNDS and self.round_disconnect_confirmation_target(current):
                        self.log("Assigned Disconnect confirmation already visible; verifying its VPN")
                    elif self.app_state(current) == "connected" and self.confirmed_home(current):
                        self.log("Assigned app already shows Connected; validating its existing VPN")
                    else:
                        self.device.app_open()
                        self.launch_requested = True
                        self.log("App opened: " + self.package)
                    self.vpn_setup = True
                if opened is None:
                    opened = time.monotonic()
                return self._session(deadline, opened)
            except ResumeObservation:
                if not was_relaunched and getattr(self, "reopened", False):
                    opened = time.monotonic()
                    self.log("App opened: " + self.package)
        expire_attempt(None, None)

    def _session(self, deadline, opened):
        waiting = False
        while time.monotonic() < deadline:
            if self.sent:
                if not waiting:
                    self.log("Waiting for the assigned VPN on Android")
                    waiting = True
                if self.check.poll(deadline):
                    self.check_target_crash()
                    fresh = self.observe()
                    state = self.app_state(fresh)
                    if state != "connected" or not self.confirmed_home(fresh):
                        self.check._wait("return to the assigned app still pending")
                        self.screen_hint("VPN app status while Android is validated: " + state)
                        self.process(fresh, deadline)
                        continue
                    # Production builds may omit application logs. Require the
                    # original process, matching foreground and a third live
                    # sample of the same validated, UID-owned VPN route.
                    if not self.attempt:
                        self.check._wait("missing connection attempt")
                        continue
                    record, observed_at = self.check.previous
                    current = self.check._read()
                    if (current != record or time.monotonic() - observed_at > 25
                            or self.check._shell("pidof", self.package) != self.attempt[0]
                            or not self.has_focus(fresh["focus_observation"]["token"], self.main)):
                        self.check._wait("connection changed before final verification")
                        continue
                    if time.monotonic() >= deadline:
                        expire_attempt(None,None)
                    if FOREGROUND_REPEAT_ROUNDS or BACKGROUND_VERIFIED_CONNECTIONS:
                        self.park_verified_connection(fresh, deadline, self.attempt[0], record)
                        self.log("VPN app final connection verified for current attempt")
                        self.log("Verified app home; app and assigned VPN left running")
                    else:
                        self.log("VPN app final connection verified for current attempt")
                        self.log("Verified app home before cleanup")
                        self.close_assigned_app()
                        self.log("App closed without clearing data")
                    self.log("QA cycle completed successfully")
                    return "connected"
                if self.check.previous is not None:
                    time.sleep(max(0.1, self.check.next_read - time.monotonic()))
                    continue
            else:
                self.check_target_crash()
            w = self.observe()
            if not self.sent and self.existing_connection_ready(w, deadline):
                return ("already_connected" if FOREGROUND_REPEAT_ROUNDS or BACKGROUND_VERIFIED_CONNECTIONS
                        else "residual_connection_closed")
            self.prepare_foreground_round(w, deadline)
            self.recover_stalled_home(w, deadline)
            self.process(w, deadline)
            if not self.sent and not self.vpn_consent_focus and time.monotonic()-opened > 210:
                raise RuntimeError("Connect unavailable in the verified foreground")
            if w and "adactivity" in normalized(w.get("component", "")):
                time.sleep(0.35)
            else:
                time.sleep(POLL_SECONDS)
        expire_attempt(None, None)


class PilotDevice(Device):
    """Use the verified Android SDK controls on the assigned device."""


def cooldown_failed_attempt(device, deadline):
    """Reduce retry startup pressure without extending the original deadline."""
    try:
        started = time.monotonic()
        until = min(started + FAILED_ATTEMPT_IDLE_SECONDS, deadline - 1)
        if until <= started:
            return
        device.log("Retry cooldown within the original attempt deadline")
        while True:
            remaining = until - time.monotonic()
            if remaining <= 0:
                break
            # Stop signals must propagate; the attempt alarm only ends the wait.
            time.sleep(min(1, remaining))
    except AttemptExpired:
        # This runs inside a failure handler. Preserve its retryable exit 75
        # if CPU starvation lets the original deadline alarm overtake the wait.
        return


def retry_failure(device, cycle, budget, message, *, cooldown=True):
    budget.recovery()
    device.log("QA attempt failed: " + message)
    status = "unverified"
    if cycle is not None:
        status = cycle.cleanup_failed_attempt(budget.recovery_deadline)
        if status not in {"closed", "unconfirmed", "unverified", "budget"}:
            status = "unverified"
    if cooldown:
        cooldown_failed_attempt(device, budget.recovery_deadline)
    terminal_marker("QA retry cleanup status: " + status)
    terminal_marker("QA retry ready after bounded round cleanup")
    raise SystemExit(75)


def main():
    budget = RoundBudget()
    old = signal.signal(signal.SIGALRM, budget.expire)
    device = cycle = None
    try:
        budget.arm()
        device = PilotDevice()
        try:
            device.log("QA round budget armed for 300s: 270s app work, 30s recovery reserve")
            cycle = Cycle(device)
            outcome = cycle.run(budget.work_deadline)
            if (outcome in {"already_connected", "residual_connection_closed"}
                    or (FOREGROUND_REPEAT_ROUNDS or BACKGROUND_VERIFIED_CONNECTIONS)
                    and outcome in {"connected", "background_connected"}):
                idle = min(EXISTING_CONNECTION_IDLE_SECONDS, max(0, budget.work_deadline - time.monotonic() - 1))
                if idle:
                    device.log("Residual connection cleanup finished; pausing before a fresh app cycle"
                               if outcome == "residual_connection_closed" else
                               "Foreground round completed; pausing inside the app before the next round"
                               if FOREGROUND_REPEAT_ROUNDS else
                               "Assigned connection preserved; pausing before the next check")
                    time.sleep(idle)
            terminal_marker("QA round handoff: completed")
        except FocusReadFailed:
            retry_failure(device, cycle, budget, "active window read could not be verified")
        except IdentityReadFailed:
            retry_failure(device, cycle, budget, "assigned application identity read unavailable")
        except AttemptExpired:
            retry_failure(device, cycle, budget,
                          "app work deadline reached after 270s (300s round limit)", cooldown=False)
        except (PlayLicenseRequired, AssignedAppRequired):
            raise
        except Exception as e:
            text = str(e)
            if text in {"The APK installed through the panel was not found on this Android device",
                        "The selected APK is not installed for the selected Android user",
                        "The installed app differs from the uploaded APK selected for this test",
                        "APK verification requires an assigned APK"}:
                raise AssignedAppRequired(text) from None
            if text not in {"Android reported an unresponsive or crashed application",
                        "Assigned app close result was not confirmed",
                        "Insufficient time remains to verify a new VPN connection",
                        "Connect unavailable in the verified foreground",
                        "Recovery Back result was not confirmed",
                        "Advertisement remained after bounded Back recovery",
                        "Advertisement recovery limit reached",
                        "Play Store remained after bounded Back recovery",
                        "Play Store recovery limit reached",
                        "Notification recovery limit reached",
                        "Foreground round Disconnect did not settle",
                        "Foreground round process changed before Disconnect settled",
                        "Foreground round process changed before Connect",
                        "Residual connection cleanup result was not confirmed",
                        "VPN app confirmed disconnection after connection attempts",
                        "Android VPN consent required; requester could not be verified",
                        "VPN service exited without recovery budget",
                        "Assigned app exited before Connect",
                        "Background VPN preservation could not be verified",
                        "Unknown Android navigation result", "ADB command failed"}:
                text = type(e).__name__ + " during VPN QA"
            retry_failure(device, cycle, budget, text)
    except PlayLicenseRequired:
        terminal_marker("QA blocked: Google Play license check requires attention")
        raise SystemExit(78) from None
    except AssignedAppRequired as e:
        terminal_marker("QA stopped before any further attempt. " + str(e))
        raise SystemExit(1) from None
    except AttemptExpired:
        budget.recovery()
        terminal_marker("QA attempt failed: app work deadline reached after 270s (300s round limit)")
        terminal_marker("QA retry cleanup status: unverified")
        terminal_marker("QA retry ready after bounded round cleanup")
        raise SystemExit(75) from None
    except HardRoundExpired:
        raise SystemExit(75) from None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


if __name__ == "__main__":
    main()
