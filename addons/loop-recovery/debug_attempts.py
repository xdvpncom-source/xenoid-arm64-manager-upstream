"""Read-only attempt accounting for the pinned Foxi debug workflow.

The caller verifies the current assignment, worker, APK and device binding.
This file also runs verbatim ahead of the host helper over SSH.
"""
from itertools import groupby
import sqlite3

DEBUG_WORKFLOW = "088a30b9ca9135e047dd774db5bdf6255d4fa2ffb45d8295b8d07207a92a9cb8"
DEBUG_APK_SHA256 = "99c151f5f6ed87661cef7b564c7fe03a1b5c1d6e46e2aad6c9df7d132246816a"

_DEBUG_PRE_APP = ("identity_location_epoch_unverified", "identity_readback_failed")
_DEBUG_CLEANUP = ("ui_reader_cleanup_unconfirmed", "Device request cleanup did not finish before shutdown")
_DEBUG_WAIT = ("warning", "Waiting for native ownership before UI reader cleanup")
_DEBUG_SUCCESS = ("output", "QA cycle completed successfully")
_DEBUG_RETRY = {
    ("output", "QA attempt failed: " + message) for message in (
        "app deadline reached after 360s",
        "active window read could not be verified",
        "Android reported an unresponsive or crashed application",
        "Connect unavailable in the verified foreground",
        "Foxi confirmed disconnection after connection attempts",
        "VPN service exited without recovery budget",
        "ADB command failed",
    )
}


def _debug_counts(iteration, repeat_count):
    return (type(iteration) is int and iteration > 0 and type(repeat_count) is int
            and repeat_count >= 0 and (repeat_count == 0 or iteration <= repeat_count))


def debug_terminal(detail, iteration, repeat_count):
    """Cheap filter for a failed run. Never authorize a retry from this alone."""
    return (_debug_counts(iteration, repeat_count)
            and (detail in _DEBUG_PRE_APP + _DEBUG_CLEANUP
                 or (iteration == repeat_count
                     and detail == f"Iteration {iteration} failed; configured attempt count exhausted")))


def _debug_waiting(event):
    return event[0] == "warning" and event[1].startswith(("Waiting for reported renderer: ", "Waiting for device: "))


def _debug_attempt(events, number, terminal, interval):
    """Match one script result with its worker exit, in the same attempt."""
    prefix = f"Iteration {number}"
    # A worker may log readiness waits against the previous iteration while idle.
    if not terminal:
        while events and _debug_waiting(events[-1]):
            events.pop()
    if len(events) < 2 or events[0] != ("info", prefix + " started"):
        raise ValueError("debug_missing_start")
    end = events.pop()
    if terminal and terminal[0] == "error" and terminal[1] in _DEBUG_PRE_APP:
        if end != terminal or len(events) != 1:
            raise ValueError("debug_app_work_possible")
        return False

    while events and events[-1] == _DEBUG_WAIT:
        events.pop()
    if len(events) < 2:
        raise ValueError("debug_missing_result")
    result = events.pop()
    # Do not let a subsequent marker hide a prior error, duplicate result,
    # permission refusal, build/license stop or truncated output.
    for level, message in events[1:]:
        if (level not in ("output", "action") or message.endswith("… [truncated]")
                or (message.startswith("QA ") and message != "QA app deadline armed for 360s")):
            raise ValueError("debug_ambiguous_attempt")
    if result == _DEBUG_SUCCESS:
        expected = ("info", prefix + (" finished; run complete" if terminal else f" finished; next in {interval}s"))
    elif result in _DEBUG_RETRY:
        expected = terminal or ("error", prefix + f" failed (retry requested); next attempt in {interval}s")
        if expected[0] != "error":
            raise ValueError("debug_failed_attempt_completed")
    else:
        raise ValueError("debug_unproven_result")
    if end != expected or (terminal and end != terminal):
        raise ValueError("debug_wrong_exit")
    return result == _DEBUG_SUCCESS


def debug_remaining(db, run_id, state, iteration, repeat_count, interval, detail):
    """Return unmet successes, or zero for an eligible unlimited restart.

    The worker consumes one slot per attempt including EX_TEMPFAIL (75).
    A completed final slot alone says nothing about earlier retry requests.
    """
    if (not _debug_counts(iteration, repeat_count) or type(interval) is not int or interval < 0
            or not isinstance(run_id, str) or not run_id):
        raise ValueError("debug_invalid_run")
    if state == "completed" and iteration == repeat_count and detail in ("", None):
        terminal = ("info", f"Iteration {iteration} finished; run complete")
    elif state == "failed" and debug_terminal(detail, iteration, repeat_count):
        terminal = ("error", detail)
    else:
        raise ValueError("debug_not_recoverable")

    # Read the retention marker and ordered evidence in one SQLite snapshot.
    try:
        rows = db.execute("""SELECT r.pruned_through,e.iteration,e.level,e.message
            FROM runs r JOIN events e ON e.run_id=r.id
            WHERE r.id=? ORDER BY e.seq LIMIT 1537""", (run_id,)).fetchall()
    except sqlite3.Error as error:
        raise ValueError("debug_history_unavailable") from error
    if not rows or len(rows) > 1536:
        raise ValueError("debug_history_incomplete")
    pruned = rows[0][0]
    if type(pruned) is not int or pruned < 0 or (repeat_count and pruned):
        raise ValueError("debug_history_pruned")

    expected = 1 if repeat_count else iteration
    successes = 0
    for number, group in groupby(rows, key=lambda row: row[1]):
        if type(number) is not int or not 0 <= number <= iteration:
            raise ValueError("debug_invalid_iteration")
        if not repeat_count and number < iteration and expected == iteration:
            continue
        events = [(level, message) for _, _, level, message in group]
        if any(not isinstance(message, str) or not isinstance(level, str) for level, message in events):
            raise ValueError("debug_invalid_event")
        if number == 0 and expected == 1:
            if events[0] == ("info", "Queued python version 87"):
                events.pop(0)
            if any(not _debug_waiting(event) for event in events):
                raise ValueError("debug_unexpected_preparation")
            continue
        if number != expected:
            raise ValueError("debug_disordered_history")
        successes += _debug_attempt(events, number, terminal if number == iteration else None, interval)
        expected += 1
    if expected != iteration + 1:
        raise ValueError("debug_missing_attempt")
    return repeat_count - successes
