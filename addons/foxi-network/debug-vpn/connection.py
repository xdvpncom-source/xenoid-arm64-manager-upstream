"""Read current Android evidence only in the verified Foxi debug QA build."""
import re
import time

DEBUG_PACKAGE = "com.foxivpn.company"
DEBUG_APK_SHA256 = "99c151f5f6ed87661cef7b564c7fe03a1b5c1d6e46e2aad6c9df7d132246816a"


class DebugBuildRequired(RuntimeError):
    """Stop when the installed package is no longer the test build."""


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
        focus = cycle.device.adb(CRASH_FOCUS_COMMAND, timeout=6)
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
        except DebugBuildRequired:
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
