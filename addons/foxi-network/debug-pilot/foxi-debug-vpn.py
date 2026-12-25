"""Foxi 45 Debug, network QA. One bounded connection test per panel iteration."""
import math
import re
import signal
import time
from xenoid_device import Device

RUN_SETTINGS = {"repeat_count": 3, "interval": 10, "initial_delay": 0, "timeout": 400,
                "command_timeout": 60, "verify_apk": True}
DEBUG_PACKAGE = "com.foxivpn.company"
DEBUG_APK_SHA256 = "99c151f5f6ed87661cef7b564c7fe03a1b5c1d6e46e2aad6c9df7d132246816a"
MAIN = DEBUG_PACKAGE + "/com.xdvpn.app.MainActivity"
BUDGET = 360
MAX_CONNECTS = 3
RETRY_QUIET = 6
RETRY_RESERVE = 55

CONNECTED_QUIET_SECONDS = 5            # Catch late same-window popups after verified connection.

CONNECTED_ROUTE_POLL_SECONDS = 5       # Poll the assigned route independently from the UI.

POLL_SECONDS = 2

ACTION_COOLDOWN_SECONDS = 2

PLAY_LICENSE_ACTIVITY = "com.pairip.licensecheck.LicenseActivity"

CONNECT_WORDS = {"connect", "اتصال", "وصل شدن"}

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
    # The monotonic guard may win just before SIGALRM. Cancel the competing
    # alarm before unwinding so it cannot interrupt the retry exit/logging.
    signal.setitimer(signal.ITIMER_REAL, 0)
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


def final_marker(lines, pid, after_ms):
    """Only Foxi's final general tunnel check for this process and this tap."""
    for line in lines.splitlines():
        match = re.fullmatch(
            r"\s*(\d{10})\.(\d{3})\s+(\d+)\s+\d+\s+I\s+flutter\s*:\s*"
            r"\[KeyAd\] general verified node=\S+ kind=\S+\s*", line)
        if match and match[3] == pid and int(match[1] + match[2]) > after_ms:
            return True
    return False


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


class DebugBuildRequired(RuntimeError):
    """Stop when the installed package is no longer the pinned debug build."""

class DebugVpnCheck:
    def __init__(self, cycle):
        self.cycle = cycle
        self.previous = None
        self.next_read = float("-inf")
        self.probes = 0
        self.permission_logged = False
        self.last_reason = None
        if cycle.package != DEBUG_PACKAGE or cycle.user not in ("0", "current"):
            raise DebugBuildRequired("Select Foxi 45 debug on Android user 0")
        self.identity = self._identity()
        if (self.identity is None or cycle.device.app_package() != DEBUG_PACKAGE
                or self._shell("sha256sum", self.identity[0]).split()
                != [DEBUG_APK_SHA256, self.identity[0]] or self._identity() != self.identity):
            raise DebugBuildRequired("The installed APK differs from the verified debug build")

    def _shell(self, *args):
        return self.cycle.device.adb(["shell", *args], timeout=10).strip()

    def _identity(self):
        if self._shell("am", "get-current-user") != "0":
            return None
        path = self._shell("cmd", "package", "path", "--user", "0", DEBUG_PACKAGE)
        if not re.fullmatch(r"package:/data/app/[-a-zA-Z0-9._+=~/]+/base\.apk", path) or ".." in path:
            return None
        listing = self._shell("cmd", "package", "list", "packages", "-U", "--show-versioncode",
                              "--user", "0", DEBUG_PACKAGE)
        uid = re.fullmatch(r"package:" + re.escape(DEBUG_PACKAGE) + r" versionCode:45 uid:([1-9]\d{4})", listing)
        if uid:
            return path[8:], int(uid[1])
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
            raise DebugBuildRequired("Android user or APK changed during the VPN check")
        grant = self._shell("cmd", "appops", "get", "--user", "0", DEBUG_PACKAGE, "ACTIVATE_VPN")
        if not re.fullmatch(r"ACTIVATE_VPN\s*:\s*allow(?:\s*;[^\n]*)?", grant, re.I):
            return self._wait("grant not confirmed")
        if not self.permission_logged:
            cycle.log("Android VPN permission confirmed by AppOps for the debug build")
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
            raise DebugBuildRequired("Android user or APK changed during the VPN check")
        return record

    def poll(self, deadline):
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
        except (DebugBuildRequired, PlayLicenseRequired):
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
        cycle.log("Assigned VPN route verified before cleanup "
                  f"(Android VALIDATED, debug, probes={self.probes}, IPv4={record[2]}, IPv6={record[3]})")
        return True


LAUNCHER = "com.android.launcher3/com.android.launcher3.uioverrides.QuickstepLauncher"
NOTICE_PACKAGE = "com.android.permissioncontroller"
NOTICE_ACTIVITY = NOTICE_PACKAGE + "/.permission.ui.GrantPermissionsActivity"
NOTICE_WINDOW = NOTICE_PACKAGE + "/" + NOTICE_PACKAGE + ".permission.ui.GrantPermissionsActivity"



def detached_notice(focus, inputs, activities, uid):
    """Match the orphaned permission window, activity and same-task Foxi caller."""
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
    sections = inputs.split("FocusedApplications:")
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
    caller = entries[1].splitlines()[0]
    if not re.fullmatch(r"ActivityRecord\{[a-f0-9]+ u0 " + re.escape(MAIN) + " t" + app[1] + r"\}", caller):
        return None
    values = [s.strip() for s in entries[0].splitlines()]
    owners = [s for s in values if s.startswith("launchedFromUid=")]
    returns = [s for s in values if s.startswith("resultTo=")]
    if (len(owners) != 1 or not owners[0].startswith(f"launchedFromUid={uid} launchedFromPackage={DEBUG_PACKAGE} ")
            or not owners[0].endswith(" userId=0")
            or returns != [f"resultTo={caller} resultWho=@android:requestPermissions: resultCode=240"]
            or not any(s.startswith("Intent { act=android.content.pm.action.REQUEST_PERMISSIONS ")
                       and "pkg=" + NOTICE_PACKAGE + " " in s for s in values)):
        return None
    return win[1], apps[0], caller


CHECK_ABSENT = 'pidof com.foxivpn.company 2>&1 || { [ "$?" = 1 ] && echo ABSENT; }'


def service_exit(lines, pid, after_ms):
    """Match both system events. Android logs PID and user in opposite orders."""
    header = r"\s*(\d{10})\.(\d{3})\s+(\d+)\s+\d+\s+I\s+"
    app = re.escape(DEBUG_PACKAGE)
    crash = re.compile(header + r"am_crash\s*:\s*\[" + re.escape(pid) + r",0," + app
                       + r",-?\d+,android\.app\.RemoteServiceException\$ForegroundServiceDidNotStartInTimeException,"
                       + r"[^,\n]*\bcom\.xdvpn\.app\.RayVpnService\b.*\]\s*")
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


ANR_TITLE = "Application Not Responding: " + DEBUG_PACKAGE
ANR_WAIT = "android:id/aerr_wait"
ANR_READ_LIMIT = 18  # Slow hierarchy reads are common while the main thread is blocked.


def _anr_focus(focus):
    """Only live, single-display WM focus, never history or a process suffix."""
    lines = [line.strip() for line in focus.splitlines() if line.strip()]
    current = [line for line in lines if line.startswith("mCurrentFocus=")]
    apps = [line for line in lines if line.startswith("mFocusedApp=")]
    if (len(current) != 1 or len(apps) > 1 or len(lines) != 1 + len(apps)
            or license_in_focus(focus) or (apps and not re.fullmatch(
                r"mFocusedApp=ActivityRecord\{[a-fA-F0-9]+ u0 " + re.escape(DEBUG_PACKAGE)
                + r"/[.\w$]+[\s}].*", apps[0]))):
        return None
    hit = re.fullmatch(r"mCurrentFocus=Window\{([a-fA-F0-9]{1,32}) u0 " + re.escape(ANR_TITLE) + r"\}", current[0])
    return hit[1] if hit else None


def _anr_wait_target(cycle, token):
    w = cycle.observe()
    proof = cycle.paired_focus(w) if w else None
    # Framework dialogs are TYPE_SYSTEM. SDK hierarchy_state only describes
    # application windows, so require the actual focused Android root here.
    if (not proof or proof["user"] != 0 or proof["display_id"] != 0 or proof["token"] != token
            or proof["elapsed_seconds"] > ANR_READ_LIMIT or w.get("truncated") is not False
            or w["component"] != ANR_TITLE or w.get("package") != "android"):
        return None
    windows = w.get("windows", ())
    roots = [r for r in windows if r.get("window_active") or r.get("window_focused")]
    targets = [n for n in w.get("controls", ()) if n.get("resource_id") == ANR_WAIT]
    if len(roots) != 1 or len(targets) != 1:
        return None
    root, button = roots[0], targets[0]
    if (root.get("root_package") != "android" or root.get("root_node_present_in_XML") is not True
            or root.get("window_type") != "TYPE_SYSTEM" or root.get("display_id") != 0
            or root.get("window_active") is not True or root.get("window_focused") is not True
            or type(root.get("window_layer")) is not int or type(root.get("window_id")) is not int
            or button.get("package") != "android" or button.get("enabled") is not True
            or button.get("clickable") is not True or any(button.get(k) != root[k] for k in
                ("window_type", "display_id", "window_id", "window_layer", "window_active", "window_focused"))):
        return None
    box, area = bounds(button), bounds({"bounds": root.get("window_bounds")})
    if not box or not area or not (area[0] <= box[0] < box[2] <= area[2] and area[1] <= box[1] < box[3] <= area[3]):
        return None
    x, y = center(box)
    for win in windows:
        if type(win.get("window_layer")) is not int:
            return None
        if win["window_layer"] > root["window_layer"]:
            other = bounds({"bounds": win.get("window_bounds")})
            if not other or (other[0] <= x < other[2] and other[1] <= y < other[3]):
                return None
    return area, box, tuple(proof.get("geometry") or ())


def recover_anr(cycle, deadline):
    """True restarts observation, never resume a pre-ANR success/cleanup path."""
    check, device = cycle.check, cycle.device

    def focus():
        return _anr_focus(cycle.read_focus("anr"))

    token = focus()
    if (not token or cycle.package != DEBUG_PACKAGE or time.monotonic() + 8 >= deadline
            or getattr(cycle, "reopened", False)):
        return False
    pid = check._shell("pidof", DEBUG_PACKAGE)
    if (not re.fullmatch(r"[1-9][0-9]{0,8}", pid) or (cycle.attempt and cycle.attempt[0] != pid)
            or DebugVpnCheck(cycle).identity != check.identity):
        return False
    waited = getattr(cycle, "anr_waited_pid", None)
    if waited and (waited != pid or cycle.connect_count >= MAX_CONNECTS
                   or time.monotonic() + 10 + RETRY_RESERVE >= deadline):
        return False
    first = _anr_wait_target(cycle, token)
    if not first:
        cycle.log("ANR recovery deferred: system Wait control not verified")
        return False
    cycle.log("Android ANR confirmed for Foxi debug, allowing recovery")
    time.sleep(10 if waited else 2)
    if check._identity() != check.identity or check._shell("pidof", DEBUG_PACKAGE) != pid:
        return False
    check.previous = cycle.retry_observation = None
    check.next_read = float("-inf")
    current = cycle.read_focus("anr")
    if _anr_focus(current) != token:
        # Resume observation only on a clean return to the assigned foreground.
        live = [s.strip() for s in current.splitlines() if s.strip().startswith("mCurrentFocus=")]
        return (len(live) == 1 and not license_in_focus(current) and bool(re.fullmatch(
            r"mCurrentFocus=Window\{[a-fA-F0-9]+ u0 " + re.escape(DEBUG_PACKAGE) + r"/[.\w$]+\}", live[0])))
    if waited and not no_vpn(check._shell("dumpsys", "connectivity")):
        return False
    if _anr_wait_target(cycle, token) != first:
        return False
    if device.app_package() != DEBUG_PACKAGE or check._identity() != check.identity:
        return False
    now = time.monotonic()
    if ((waited and not no_vpn(check._shell("dumpsys", "connectivity")))
            or check._shell("pidof", DEBUG_PACKAGE) != pid or focus() != token
            or time.monotonic() - now > 5 or time.monotonic() + (RETRY_RESERVE if waited else 4) >= deadline):
        cycle.log("ANR recovery deferred: device state or timing changed")
        return False
    if not waited:
        if device.app_tap(ANR_WAIT) is not True:
            cycle.log("ANR recovery deferred: named Wait control unavailable on final read")
            return False
        cycle.anr_waited_pid = pid
        cycle.log("Android ANR: requested Wait for Foxi debug")
        time.sleep(2)
        return True
    # The same process remained in a verified system ANR after Wait. Preserve
    # app data, the original round deadline, and the total Connect budget.
    cycle.log("Android ANR: persistent unresponsive Foxi, no active VPN, restarting once")
    device.app_close()
    cycle.reopen(deadline)
    cycle.log("Android ANR: relaunched Foxi debug once without clearing data")
    return True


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
        self.package = device.app_package()
        self.user = "current"
        self.last_action = float("-inf")
        self.vpn_setup = False
        self.vpn_pending = False
        self.vpn_consent_focus = None
        self.vpn_wait_reasons = set()
        self.last_screen = None
        self.sent = False
        self.notify_handled = False
        self.notice_missing = None
        self.notice_refreshed = False
        self.privacy_sent = False
        self.privacy_rechecks = 0
        self.privacy_notice = None
        self.reopened = False
        self.dismissed_sheets = set()
        self.back_sent = {}
        self.overlay_rechecks = 0
        self.overlay_notes = set()
        self.hint = None
        self.pending_return = None
        self.connect_count = 0
        self.attempt = None
        self.retry_observation = None
        self.check = DebugVpnCheck(self)

    def log(self, message):
        self.device.log(message)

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
            except DebugBuildRequired:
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
                raise DebugBuildRequired("Application identity changed")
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
            if _anr_focus(focus) and recover_anr(self, self.deadline):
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
            self.screen("reader waiting")
            return None
        if not isinstance(w, dict):
            return None
        if is_play_license(w):
            raise PlayLicenseRequired()
        return w

    def tap(self, control, reason):
        self.device.tap(*center(bounds(control)))
        self.last_action = time.monotonic()
        self.log("Input sent: " + reason)

    def visible_action(self, w, *, retry=False):
        if not w or self.vpn_return_focus(w) != (0, 0):
            return None
        p = w["focus_observation"]
        if p.get("active_application_windows") != 1 or p["elapsed_seconds"] > 5:
            return None
        owner = w.get("package")
        component = self.canonical_component(w["component"])
        if owner == self.package and component == MAIN and (not self.sent or retry):
            if text_contains(w, {"data collection disclosure", "شفافیت جمع آوری داده", "agree and continue"}):
                return None
            if any("webview" in c.get("class_name", "").lower() for c in w.get("controls", ())):
                return None
            kind = "Connect button"
            nodes = [c for c in controls(w) if c.get("package") == self.package]
            names = [c for c in nodes if labels(c) and labels(c).issubset(CONNECT_WORDS)]
            if len(names) != 1:
                return None
            name = names[0]
            matches = [name] if name.get("clickable") is True else []
            # Flutter exposes the connection label and its inner circular button
            # as separate nodes. Require the exact labelled parent and state.
            if not matches and name.get("class_name") == "android.widget.Button":
                if not any(n.get("package")==self.package and n.get("window_id")==name.get("window_id")
                           and any(re.search(r"(?<!\w)(?:disconnected|not connected|متصل نیستید|قطع)(?!\w)", line)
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

    def close_marker(self, w):
        """Only a uniquely labelled, enabled foreground dismissal is eligible."""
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

    def has_focus(self, key, component):
        focus = self.read_focus("confirm")
        if license_in_focus(focus):
            raise PlayLicenseRequired()
        now = [v.strip().partition("=")[2].strip() for v in focus.splitlines()
               if v.strip().startswith("mCurrentFocus=")]
        return now == ["Window{" + key + " u0 " + component + "}"]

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
        if not self.notify_handled and self.optional_notice(w):
            kind = "notification"
        elif (w["package"] == self.package and w["component"] == MAIN
              and not self.optional_sheet(w)
              and not any("webview" in n.get("class_name", "").lower() for n in w.get("controls", ()))):
            # The form lives inside MAIN. Its disappearance alone (or an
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
        if owner == NOTICE_PACKAGE and component == NOTICE_WINDOW and not self.notify_handled:
            return True
        if owner != self.package:
            return False
        if component == MAIN:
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
        if DebugVpnCheck(self).identity != self.check.identity:
            raise DebugBuildRequired("Application identity changed")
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
                    raise DebugBuildRequired("Application identity changed")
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
        windows = [v.strip().partition("=")[2].strip() for v in focus.splitlines()
                   if v.strip().startswith("mCurrentFocus=")]
        if (windows != ["Window{" + token + " u0 " + component + "}"]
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

    def dismiss_overlay(self, w, deadline):
        self.screen("Foxi overlay")
        marker = self.close_marker(w)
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
        # A video and its end sheet can share one Activity and the same WM token.
        # Allow at most one more verified Back, only after a fresh observation.
        prev = self.back_sent.get(marker[0], [])
        if len(prev) >= 2 or (prev and (w.get("native_navigation_observation") in prev[-1]
                                    or time.monotonic() - self.last_action < 1)):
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
        button = self.native_close(w, marker) if isinstance(self.device, PilotDevice) else None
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
            if (not current or current[1]!=button[1] or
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
        if prev and any(token in used for used in prev):
            return
        self.back_sent.setdefault(marker[0], []).append((w.get("native_navigation_observation"), token))
        method = "Android Back"
        if current:
            method = "Native Close"
        self.send_overlay_input(current[1] if current else None, old_token=marker[0], deadline=deadline)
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
        """Recognize the UMP sheet in the pinned app's own focused WebView."""
        if (not w or w.get("package") != self.package or w.get("component") != MAIN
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
        self.screen_hint("Privacy form detected in Foxi")
        target = self.privacy_target(w)
        if not target or self.privacy_sent or time.monotonic() + 3 >= deadline:
            return True
        self.verify_action_identity("privacy", deadline)
        started = time.monotonic()
        fresh = self.privacy_target(self.observe())
        if (fresh and target[0] == fresh[0] and self.has_focus(fresh[0][0], MAIN)
                and time.monotonic() - started <= 5 and time.monotonic() + 2 < deadline):
            self.privacy_sent = True
            self.send_overlay_input(center(bounds(fresh[1])), old_token=fresh[0][0],
                                    deadline=deadline, privacy=True)
            self.last_action = time.monotonic()
            self.log("Input sent: Do not consent on Foxi privacy form")
        return True

    def optional_sheet(self, w):
        if (not w or w.get("component") != MAIN or w.get("package") != self.package
                or self.vpn_return_focus(w) != (0,0) or w["focus_observation"]["elapsed_seconds"] > 5):
            return None
        visible = [c for c in w.get("controls", ()) if c.get("package") == self.package and bounds(c)
                   and c.get("window_active") is True and c.get("window_focused") is True]
        data = {"controls": visible}
        if (text_contains(data, {"data collection disclosure", "شفافیت جمع آوری داده"})
                and text_contains(data, {"agree and continue", "موافقم و ادامه می دهم"})):
            return ("disclosure", w["focus_observation"]["token"])
        if (text_contains(data, {"enjoying foxi vpn?", "از foxi vpn راضی هستی؟"})
                and text_contains(data, {"tap the stars and tell us how your connection feels", "روی ستاره ها بزن"})
                and text_contains(data, {"choose stars", "ستاره را انتخاب کن"})):
            return ("rating", w["focus_observation"]["token"])
        return None

    def dismiss_sheet(self, w, deadline):
        key = self.optional_sheet(w)
        if not key:
            return False
        if key in self.dismissed_sheets:
            self.screen_hint(key[0]+" sheet still active after Back")
            return True
        fresh = self.observe()
        if self.optional_sheet(fresh) == key and time.monotonic() + 2 < deadline:
            focus = self.read_focus("sheet")
            windows = [v.strip().partition("=")[2].strip() for v in focus.splitlines()
                       if v.strip().startswith("mCurrentFocus=")]
            if windows == ["Window{" + key[1] + " u0 " + MAIN + "}"]:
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
        """Refocus the task once, only before Connect with no active VPN."""
        if (self.notice_refreshed or not self.vpn_setup or self.notify_handled or self.sent
                or self.connect_count or self.vpn_pending or self.vpn_consent_focus
                or time.monotonic() + 70 >= deadline
                or w.get("package") != NOTICE_PACKAGE or w.get("component") != NOTICE_WINDOW):
            return
        shell = self.check._shell

        def snapshot():
            activities = shell("dumpsys", "activity", "-a", "activities")
            inputs = shell("dumpsys", "input")
            focus = self.read_focus("notice")
            if license_in_focus(focus):
                raise PlayLicenseRequired()
            return detached_notice(focus, inputs, activities, self.check.identity[1])

        current = snapshot()
        if not current:
            self.notice_missing = None
            return
        if not self.notice_missing or self.notice_missing[0] != current:
            self.notice_missing = current, time.monotonic()
            return
        if time.monotonic() - self.notice_missing[1] < 20:
            return
        if DebugVpnCheck(self).identity != self.check.identity:
            raise DebugBuildRequired("Application identity changed")
        home = shell("cmd", "package", "resolve-activity", "--brief", "--user", "0",
                     "-a", "android.intent.action.MAIN", "-c", "android.intent.category.HOME")
        if not home or self.canonical_component(home.splitlines()[-1]) != LAUNCHER:
            return
        started = time.monotonic()
        if (not no_vpn(shell("dumpsys", "connectivity")) or snapshot() != current
                or time.monotonic() - started > 5 or time.monotonic() + 60 >= deadline):
            return
        self.notice_refreshed = True
        self.retry_observation = self.check.previous = self.pending_return = None
        self.log("Detached notification window verified before Connect, requesting Home")
        shell("am", "start", "--user", "0", "-a", "android.intent.action.MAIN",
              "-c", "android.intent.category.HOME", "-n", LAUNCHER)
        time.sleep(2)
        token = self.launcher_token(self.observe())
        if (token and self.check._identity() == self.check.identity
                and no_vpn(shell("dumpsys", "connectivity"))
                and self.has_focus(token, LAUNCHER) and time.monotonic() + 45 < deadline):
            self.device.app_open()
            self.last_action = time.monotonic()
            self.log("Foxi debug task foregrounded after detached notification window")

    def optional_notice(self, w):
        if not w or not is_notification(w) or self.vpn_return_focus(w) != (0,0):
            return None
        if not (w["component"].endswith(".GrantPermissionsActivity") and
                text_contains(w, {"foxi","فاکسی"}) and w["focus_observation"]["elapsed_seconds"]<=5):
            return None
        buttons = {c.get("resource_id","").partition(":id/")[2] for c in controls(w)
                   if c.get("package")==w.get("package") and c.get("clickable")
                   and c.get("window_active") is True and c.get("window_focused") is True}
        if ("permission_allow_button" not in buttons or
                not buttons & {"permission_deny_button","permission_deny_and_dont_ask_again_button"}):
            return None
        return (w["component"], w["focus_observation"]["token"])

    def leave_notice(self, w, deadline):
        key = self.optional_notice(w)
        if not key or self.notify_handled or time.monotonic()+5 >= deadline:
            return
        if self.optional_notice(self.observe()) != key:
            return
        focus = self.read_focus("notice")
        windows = [v.strip().partition("=")[2].strip() for v in focus.splitlines()
                   if v.strip().startswith("mCurrentFocus=")]
        if windows != ["Window{" + key[1] + " u0 " + key[0] + "}"]:
            self.screen_hint("Notification focus changed")
            return
        self.notify_handled = True
        self.device.back()
        if self.privacy_notice == key:
            # Only a successfully dismissed, independently verified notice
            # allows a newly observed form to offer the refusal again.
            self.privacy_sent = False
        self.privacy_notice = None
        self.last_action = time.monotonic()
        self.log("Optional notification prompt dismissed via Back")

    def foxi_state(self, w):
        """Read status and button from the same foreground Flutter window."""
        if (not w or w.get("component") != MAIN or w.get("package") != self.package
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

    def app_verified(self):
        if not self.attempt:
            return False
        pid, after_ms = self.attempt
        if self.check._shell("pidof", self.package) != pid:
            return False
        # The device filters by the pinned app UID, its main PID, tag and message.
        # Neither the raw log nor server names enter panel events.
        lines = self.check._shell("logcat", "-d", "-b", "main", "-v", "epoch", "-t", "8000",
                                  "--uid=" + str(self.check.identity[1]), "--pid=" + pid,
                                  "-e", "general.verified", "-s", "flutter:I")
        return final_marker(lines, pid, after_ms)

    def maybe_connect(self, w, deadline, prior):
        retry = self.sent
        first = self.visible_action(w, retry=retry)
        if not first or time.monotonic() - self.last_action < ACTION_COOLDOWN_SECONDS:
            return
        if retry:
            if (self.foxi_state(w) != "disconnected" or not self.check.permission_logged
                    or not no_vpn(self.check._shell("dumpsys", "connectivity"))):
                return
            now = time.monotonic()
            if not prior or first[0] != prior[0] or now - prior[1] > 30:
                self.retry_observation = first[0], now
                self.log("Foxi returned to Disconnected without a VPN, checking again")
                return
            if now - prior[1] < RETRY_QUIET:
                self.retry_observation = prior
                return
            if self.connect_count >= MAX_CONNECTS or deadline - now < RETRY_RESERVE:
                raise RuntimeError("Foxi confirmed disconnection after connection attempts")
        self.verify_action_identity("connect", deadline)
        pid = self.check._shell("pidof", self.package)
        if not re.fullmatch("[1-9][0-9]{0,8}", pid):
            return
        fresh_window = self.observe()
        fresh = self.visible_action(fresh_window, retry=retry)
        if not fresh or fresh[0] != first[0]:
            return
        if retry and self.foxi_state(fresh_window) != "disconnected":
            return
        epoch = self.check._shell("date", "+%s%3N")
        if not re.fullmatch("[0-9]{13}", epoch) or time.monotonic() + 2 >= deadline:
            return
        self.connect_count += 1
        self.check.previous = self.check.last_reason = None
        self.check.next_read = float("-inf")
        self.attempt = pid, int(epoch)
        self.sent = True
        self.tap(fresh[1], fresh[0][0])
        self.log(f"Foxi connection attempt {self.connect_count} of {MAX_CONNECTS}")

    def reopen(self, deadline):
        """Keep the original budgets and invalidate all process-specific state."""
        count, declined = self.connect_count, self.privacy_sent
        retries, rechecks = self.focus_retries, self.overlay_rechecks
        privacy_rechecks = self.privacy_rechecks
        self.__init__(self.device)
        self.deadline = deadline
        self.reopened = True
        self.focus_retries = retries
        self.overlay_rechecks = rechecks
        self.privacy_rechecks = privacy_rechecks
        self.connect_count = count
        self.privacy_sent = declined
        self.device.configure_run(package=self.package)
        self.device.app_open()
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
        if shell(CHECK_ABSENT) != "ABSENT":
            return
        lines = shell("logcat", "-d", "-b", "events", "-v", "epoch", "-t", "10000", "--uid=1000",
                      "-e", DEBUG_PACKAGE, "-s", "am_crash:I", "am_proc_died:I")
        if not service_exit(lines, *self.attempt):
            return
        self.screen_hint("Foxi VPN service startup crash and process exit confirmed")
        if self.reopened or self.connect_count >= MAX_CONNECTS or time.monotonic() + 5 + RETRY_RESERVE >= deadline:
            raise RuntimeError("VPN service exited without recovery budget")
        resolved = shell("cmd", "package", "resolve-activity", "--brief", "--user", "0",
                         "-a", "android.intent.action.MAIN", "-c", "android.intent.category.HOME")
        if (not resolved or self.canonical_component(resolved.splitlines()[-1]) != LAUNCHER
                or not no_vpn(shell("dumpsys", "connectivity"))):
            return
        time.sleep(3)
        if DebugVpnCheck(self).identity != self.check.identity:
            raise DebugBuildRequired("Application identity changed")
        if self.launcher_token(self.observe()) != token:
            return
        now = time.monotonic()
        if (self.check._identity() != self.check.identity or not no_vpn(shell("dumpsys", "connectivity"))
                or shell(CHECK_ABSENT) != "ABSENT" or not self.has_focus(token, LAUNCHER)
                or time.monotonic() - now > 5 or time.monotonic() + RETRY_RESERVE >= deadline):
            return
        # The OS already stopped Foxi. Never issue an app-close for a service exit.
        self.reopen(deadline)
        self.log("Foxi VPN service exit: reopened debug app after verified process death")
        raise ResumeObservation()

    def process(self, w, deadline):
        prior, self.retry_observation = self.retry_observation, None
        if not w:
            return
        owner = w.get("package")
        if owner != NOTICE_PACKAGE or w.get("component") != NOTICE_WINDOW or is_notification(w):
            self.notice_missing = None
        if (self.pending_return is not None and self.vpn_return_focus(w) == (0,0)
                and w.get("component")==MAIN and owner==self.package):
            self.log(f"Overlay return observed at {time.monotonic()-self.pending_return:.2f}s after Close")
            self.pending_return = None
        if owner == VPN_PACKAGE:
            self.screen("Android VPN prompt")
            self.respond_to_vpn(w, deadline)
            return
        if owner == self.package and w.get("component") == MAIN:
            self.screen("Foxi home")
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
            return
        else:
            self.screen("other window")
            if owner == NOTICE_PACKAGE:
                self.refresh_detached_notice(w, deadline)
                return
            self.recover_service_exit(w, deadline)
            return
        self.maybe_connect(w, deadline, prior)

    def confirmed_home(self, w):
        if (not w or w.get("package") != self.package or w.get("component") != MAIN
                or self.vpn_return_focus(w) != (0,0) or self.optional_sheet(w)
                or any("webview" in n.get("class_name","").lower() for n in w.get("controls",()))):
            return False
        proof = w["focus_observation"]
        return (proof.get("active_application_windows")==1 and proof["elapsed_seconds"]<=5
                and self.has_focus(proof["token"],MAIN))

    def run(self, deadline):
        self.deadline = deadline
        self.device.configure_run(package=self.package)
        opened = None
        while time.monotonic() < deadline:
            was_relaunched = getattr(self, "reopened", False)
            try:
                if not self.vpn_setup:
                    self.check_target_crash()
                    self.device.app_open()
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
                    self.log("Waiting for the assigned debug VPN on Android")
                    waiting = True
                if self.check.poll(deadline):
                    self.check_target_crash()
                    fresh = self.observe()
                    state = self.foxi_state(fresh)
                    if state != "connected" or not self.confirmed_home(fresh):
                        self.check._wait("return to Foxi still pending")
                        self.screen_hint("Foxi status while Android is validated: " + state)
                        self.process(fresh, deadline)
                        continue
                    if not self.app_verified():
                        self.check._wait("no fresh final verification from Foxi")
                        continue
                    # Re-read after the UI and log. A different or vanished route
                    # invalidates both prior samples even if Android validated it.
                    record, observed_at = self.check.previous
                    current = self.check._read()
                    if (current != record or time.monotonic() - observed_at > 25
                            or self.check._shell("pidof", self.package) != self.attempt[0]
                            or not self.has_focus(fresh["focus_observation"]["token"], MAIN)):
                        self.check._wait("connection changed before cleanup")
                        continue
                    if time.monotonic() >= deadline:
                        expire_attempt(None,None)
                    self.log("Foxi final connection verified for current attempt")
                    self.log("Verified Foxi home before cleanup")
                    self.device.app_close()
                    self.log("App closed without clearing data")
                    self.log("QA cycle completed successfully")
                    return
                if self.check.previous is not None:
                    time.sleep(max(0.1, self.check.next_read - time.monotonic()))
                    continue
            else:
                self.check_target_crash()
            w = self.observe()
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


def main():
    device = PilotDevice()
    old = signal.signal(signal.SIGALRM, expire_attempt)
    deadline = time.monotonic() + BUDGET
    try:
        signal.setitimer(signal.ITIMER_REAL, BUDGET)
        device.configure_run(package=None, verify_apk=True)
        device.log("QA app deadline armed for 360s")
        Cycle(device).run(deadline)
    except FocusReadFailed:
        device.log("QA attempt failed: active window read could not be verified")
        raise SystemExit(75) from None
    except IdentityReadFailed:
        device.log("QA attempt failed: assigned application identity read unavailable")
        raise SystemExit(75) from None
    except PlayLicenseRequired:
        device.log("QA blocked: Google Play license check requires attention")
        raise SystemExit(78) from None
    except DebugBuildRequired as e:
        device.log("QA stopped before any further attempt. " + str(e))
        raise SystemExit(1) from None
    except AttemptExpired:
        device.log("QA attempt failed: app deadline reached after 360s")
        raise SystemExit(75) from None
    except Exception as e:
        text = str(e)
        if text not in {"Android reported an unresponsive or crashed application",
                        "Connect unavailable in the verified foreground",
                        "Foxi confirmed disconnection after connection attempts",
                        "Android VPN consent required; requester could not be verified",
                        "VPN service exited without recovery budget",
                        "Unknown Android navigation result", "ADB command failed"}:
            text = type(e).__name__ + " during debug QA"
        device.log("QA attempt failed: " + text)
        raise SystemExit(75) from None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


if __name__ == "__main__":
    main()
