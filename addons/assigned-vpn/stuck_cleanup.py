"""One-off cleanup for explicitly selected, previously confirmed stuck windows.

Append this helper to the assigned-VPN script without its __main__ invocation.
It uses that script's Cycle class and never joins automatic shared startup.
"""
import math as _cleanup_math
import re as _cleanup_re
import shlex as _cleanup_shlex
import time as _cleanup_time


_CLEANUP_COMPONENT = _cleanup_re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+/"
    r"\.?[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*"
)
_CLEANUP_TOKEN = _cleanup_re.compile(r"[0-9a-fA-F]{1,32}")
_CLEANUP_AD_ACTIVITY = "/com.google.android.gms.ads.AdActivity"


def _cleanup_expected(cycle, values):
    if not isinstance(values, (list, tuple)) or not 1 <= len(values) <= 128:
        raise ValueError("Supply one to 128 confirmed cleanup windows")
    result = set()
    for row in values:
        if (not isinstance(row, dict) or set(row) != {"token", "component"}
                or not isinstance(row["token"], str) or not _CLEANUP_TOKEN.fullmatch(row["token"])
                or not isinstance(row["component"], str)
                or not _CLEANUP_COMPONENT.fullmatch(row["component"])):
            raise ValueError("Invalid confirmed cleanup window")
        result.add((row["token"], cycle.canonical_component(row["component"])))
    return result


def _cleanup_focus(cycle, window):
    if (not isinstance(window, dict) or window.get("truncated") is not False
            or type(window.get("display_id")) is not int or window["display_id"] != 0):
        return None
    proof = cycle.paired_focus(window)
    if (not proof or proof.get("basis") != "independent_wm_focus_pair"
            or proof.get("user") != 0 or proof.get("display_id") != 0
            or type(proof.get("elapsed_seconds")) not in (int, float)
            or not _cleanup_math.isfinite(proof["elapsed_seconds"])
            or not 0 <= proof["elapsed_seconds"] <= 60
            or not isinstance(proof.get("token"), str)
            or not _CLEANUP_TOKEN.fullmatch(proof["token"])):
        return None
    geometry = proof.get("geometry")
    component = cycle.canonical_component(window.get("component") or "")
    if (not _CLEANUP_COMPONENT.fullmatch(component)
            or component.partition("/")[0] != window.get("package")
            or not isinstance(geometry, (list, tuple)) or len(geometry) != 3
            or any(type(v) is not int for v in geometry)
            or geometry[0] <= 0 or geometry[1] <= 0 or not 0 <= geometry[2] <= 3):
        return None
    return proof["token"], component, tuple(geometry)


def _cleanup_kind(cycle, window, focus, store_allowed):
    if focus is None:
        return None
    if (window.get("package") == cycle.package
            and focus[1] == cycle.package + _CLEANUP_AD_ACTIVITY):
        return "ad"
    if store_allowed and window.get("package") == "com.android.vending":
        return "store"
    return None


def _cleanup_home(cycle, window, focus):
    return (focus is not None and window.get("package") == cycle.package
            and focus[1] == cycle.canonical_component(cycle.main)
            and cycle.confirmed_home(window))


def _cleanup_launcher(cycle, window, focus):
    if focus is None or window.get("package") != "com.android.launcher3":
        return False
    token = cycle.launcher_token(window)
    return token == focus[0] and cycle.has_focus(token, focus[1], stage="cleanup-launcher")


def _cleanup_guarded_back(device, focus):
    """Recheck Android user and exact foreground inside the bounded SDK call."""
    token, component, _geometry = focus
    if not _CLEANUP_TOKEN.fullmatch(token) or not _CLEANUP_COMPONENT.fullmatch(component):
        raise ValueError("Invalid cleanup input scope")
    expected = "Window{" + token + " u0 " + component + "}"
    body = r'''user=$(am get-current-user) || exit 71
if [ "$user" != 0 ]; then printf 'KEY_SKIPPED\n'; exit 0; fi
focus=$(dumpsys window displays | sed -n 's/^[[:space:]]*mCurrentFocus=//p' | sed 's/[[:space:]]*$//') || exit 72
if [ "$focus" != "$1" ]; then printf 'KEY_SKIPPED\n'; exit 0; fi
input keyevent 4 || exit 73
printf 'KEY_SENT\n'
'''
    command = _cleanup_shlex.join(
        ["timeout", "-s", "KILL", "5", "sh", "-c", body, "xenoid-stuck-cleanup", expected]
    )
    try:
        reply = device.adb(["shell", command], timeout=8)
    except Exception:
        # A lost reply can follow an injected key. The caller has already
        # consumed the token; never repeat this command based on an exception.
        raise RuntimeError("Cleanup Back result was not confirmed") from None
    if not isinstance(reply, str) or reply.strip() not in {"KEY_SENT", "KEY_SKIPPED"}:
        raise RuntimeError("Cleanup Back result was not confirmed")
    return reply.strip()


def run_cleanup(device, expected_windows, store_allowed=False, budget=90):
    """Return a bounded cleanup result for this one selected device.

    Status is cleared, already_clear, launcher_returned, changed or unresolved.

    expected_windows is a list of {"token": hex WM token, "component": activity}
    observations made by the operator's fleet scan. store_allowed is only true
    after ad provenance or the user's explicit authorization to leave that store.
    """
    if type(store_allowed) is not bool:
        raise ValueError("store_allowed must be Boolean")
    if (type(budget) not in (int, float) or not _cleanup_math.isfinite(budget)
            or not 0 < budget <= 300):
        raise ValueError("Cleanup budget must be positive and no more than 300 seconds")
    # Cycle construction verifies the assigned APK, Android user and launcher.
    cycle = Cycle(device)
    expected = _cleanup_expected(cycle, expected_windows)
    store_components = {component for _token, component in expected
                        if component.startswith("com.android.vending/")}
    deadline = _cleanup_time.monotonic() + budget
    window = cycle.observe()
    seen = set()
    sent = 0
    first = True
    home_candidate = None
    waiting_token = None
    settle_until = 0
    next_input_at = 0
    started_store = False

    def finish(status, reason):
        device.log("Targeted cleanup " + status + ": " + reason)
        return {"status": status, "back_count": sent, "reason": reason}

    def observe_later(seconds=1):
        remaining = deadline - _cleanup_time.monotonic()
        if remaining > 0:
            _cleanup_time.sleep(min(seconds, remaining))
        return cycle.observe() if _cleanup_time.monotonic() < deadline else None

    while _cleanup_time.monotonic() < deadline:
        now = _cleanup_time.monotonic()
        focus = _cleanup_focus(cycle, window)
        completion = ("home" if _cleanup_home(cycle, window, focus) else
                      "launcher" if sent and started_store and _cleanup_launcher(cycle, window, focus) else None)
        if completion is not None:
            if home_candidate is not None and home_candidate[0] == (completion, focus):
                if now - home_candidate[1] >= 2:
                    if completion == "launcher":
                        return finish("launcher_returned", "verified_launcher_after_store")
                    return finish("cleared" if sent else "already_clear", "assigned_home_verified")
            else:
                home_candidate = (completion, focus), now
            window = observe_later(2)
            continue
        home_candidate = None
        kind = _cleanup_kind(cycle, window, focus, store_allowed)
        if kind is None:
            # A main activity with a still-visible sheet may settle after Back,
            # but this cleanup never touches permissions, terms or app controls.
            if (sent and focus is not None and window.get("package") == cycle.package
                    and focus[1] == cycle.canonical_component(cycle.main)
                    and now < settle_until):
                window = observe_later()
                continue
            changed = first or focus is None or window.get("package") != cycle.package
            return finish("changed" if changed else "unresolved", "foreground_not_eligible")
        if first:
            if (focus[0], focus[1]) not in expected:
                return finish("changed", "initial_window_changed")
            first = False
            started_store = kind == "store"
        if kind == "store" and focus[1] not in store_components:
            return finish("changed", "store_scope_changed")
        if focus[0] in seen:
            if focus[0] == waiting_token and now < settle_until:
                window = observe_later()
                continue
            return finish("unresolved", "unchanged_after_back")
        if len(seen) >= 3:
            return finish("unresolved", "attempt_limit")
        if now < next_input_at:
            window = observe_later(next_input_at - now)
            continue
        if deadline - now < 8:
            return finish("unresolved", "budget_exhausted")
        cycle.verify_action_identity("targeted-cleanup", deadline)
        if deadline - _cleanup_time.monotonic() < 8:
            return finish("unresolved", "budget_exhausted")
        # Consume before dispatch. Even a transport exception must not replay.
        seen.add(focus[0])
        answer = _cleanup_guarded_back(device, focus)
        if answer == "KEY_SKIPPED":
            return finish("changed", "foreground_guard_rejected")
        sent += 1
        device.log("Targeted cleanup Back requested for verified " + kind + " window")
        waiting_token = focus[0]
        next_input_at = _cleanup_time.monotonic() + 2
        settle_until = _cleanup_time.monotonic() + 12
        window = observe_later()
    return finish("unresolved", "budget_exhausted")
