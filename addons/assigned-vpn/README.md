# Assigned VPN application checks

`assigned_vpn.py` is the shared panel script for the APK assigned to each device.
It resolves the package and launcher from that assignment, verifies the exact
installed APK, and checks the application's Android VPN route and visible state.
It runs indefinitely, with a ten-second interval between bounded attempts.
Each script invocation has a hard 300-second budget for setup, app work and
failure cleanup: 270 seconds for app work and up to 30 seconds reserved for
bounded cleanup. Native worker, request and UI-reader teardown, plus scheduling
the next invocation, happen outside this script-side budget and can add time
before the next round starts.
Each attempt permits at most three Connect requests.
Immediately before any Connect dispatch, after the identity and fresh UI reads,
at least 55 seconds must remain in the original app-work budget for verification.
If that reserve is gone, the attempt uses its bounded failure-cleanup path
instead of starting a connection that cannot be checked in time. This reserve
does not extend the round or guarantee that an advertisement or network finishes.
The normal cycle opens the assigned app, requests Connect, processes observed
advertisements and dialogs, and verifies the new connection against Android's
assigned UID route, the same process, and the app's visible state. It then closes
the app through the official SDK without clearing data. The next attempt opens
it again after the panel's ten-second interval; a new successful connection has
no additional idle delay.

An app already showing Connected when an attempt starts can be a residual tunnel
from an interrupted or failed attempt. After verifying the assigned UID route,
same process, exact app home and fresh identity, the script closes that assigned
app once without clearing data. This cleanup is consumed before dispatch and an
uncertain acknowledgement is never replayed or counted as success. The script
then pauses for up to 20 seconds before the panel's next interval and fresh app
cycle. Cleanup is logged separately and does not count as a new Connect/QA cycle.
Normal cycles do not send Home or tap Disconnect. The alternate
foreground-Disconnect and background-preservation modes remain disabled by default.

Recoverable failures request another bounded attempt; assignment mismatches and
license blocks remain explicit stops. Early retryable failures cool down for up
to 20 seconds inside the original deadline. Advertisement and dialog recovery
retain the same ownership, focus, process and one-shot input checks.

A failed or timed-out attempt can close only the verified assigned app, without
clearing its data. A bounded SDK command rechecks user 0, the captured APK
hash/path/UID/version, the process, and the same owned
window before the official Android force-stop. A guest monotonic deadline also
prevents delayed dispatch after the cleanup budget. Unknown close delivery is
consumed without replay; a fresh outer attempt recreates execution state. The
hard deadline does not wait on logging or another SDK call. Timeout logs distinguish
the 270-second app-work limit from the complete 300-second round limit.
The SDK retains responsibility for assigned-archive verification and can cache
that proof. The cleanup hash proves continuity of the installed bytes captured
in this round; it does not claim another authoritative archive verification.

A returned SDK UI-inspection failure before any Connect request has a separate
recovery path before another UI read. Two passive Android observations must agree on the assigned ad activity,
user, process, APK bytes and absence of a VPN. One bounded close then reopens the
app inside the original round budget. Final dispatch rechecks the exact activity,
process and complete network records. Unknown delivery is never replayed and
ends the attempt. When no close was dispatched, an unavailable or non-applicable
guard preserves the original reader wait and initial app-open behavior, without
fabricating a UI snapshot. Successful normal cycles use the same flow as before.

An assigned-app ANR can appear over a known Play Store activity. Its exact ANR
owner, user and assigned process are checked before the same bounded recovery;
the Store underlay does not authorize input to Play Store or another app.

The script recognizes a Continue control in the foreground AdMob header as an
intermediate navigation step. It supports a labelled native button and the
observed layout with a Continue text label beside an unlabelled native button.
It checks the assigned package, focused window, header geometry, target bounds,
and lack of overlapping controls, then repeats the observation before input.
Each WindowManager token permits only one Continue attempt, including an
unconfirmed input result. Continue does not count as a closed advertisement or
a successful application check; the final Close and clear app view must still
be observed. Generic Continue text, consent forms, countdowns and advertisement
call-to-action buttons are not accepted as this header control.

When Android omits the ad hierarchy or finishes reading it too late to use its
buttons, the script waits for the same verified foreground ad for 30 seconds.
It then permits one observed SystemUI
Back action through the native SDK. The SDK rechecks its one-shot navigation
offer before input. A missing, changed or covered Back control is rejected;
uncertain delivery is never replayed. Returning from this action still requires
fresh application and VPN verification before the attempt can succeed.
If the native broker explicitly reports that touch routing or the Back node
changed before sending any input, the script rechecks the assigned APK, a fresh
matching ad window and its exact focus. With at least eight seconds left, it can
make one bounded Android Back request that rechecks user and focus at dispatch.
The original navigation offer stays consumed, including when that key is skipped
or its acknowledgement is unknown. Unclassified responses do not permit this
fallback, and unproven screen coordinates are never used.

A unique, fully verified native Close can also be selected when the same ad
contains additional Close text. All other controls remain in the occlusion
checks. Native Close permits at most two freshly verified attempts per
WindowManager token, independently of prior Back attempts. A consumed native
offer is never replayed, and an unknown result also blocks the same Close target.
Before escalating a 45-second stall, an eligible unused Continue or native Close
gets at most two opportunities to complete its fresh checks. This preserves the
original stall timer; consumed, expired or cooling-down targets do not defer
recovery. There is no new limit across distinct ad windows.
A fixed ad that has not progressed for 45 seconds permits one bounded
Back request for its exact window. Android user and foreground are checked
inside that request immediately before input. If the window survives the
settling period, the script can restart the verified assigned app once within
the original deadline and remaining Connect budget. Further failures request a
new outer attempt instead of sending unlimited input.

Play Store redirects use the same guarded Back path after a stable observation.
The attempt permits at most two Store window tokens and one verified return
from the launcher to the assigned app. A stationary app stage can trigger one
official app restart after 120 seconds, but only with matching app/process/focus
proof and confirmed absence of a VPN. A persistent assigned-app ANR can restart
that exact app once while preserving data, including the observed detached
Android permission underlay. A Play Store ANR is stopped only after a bounded
platform command rechecks its exact user, focused ANR token and process; it
cannot target another package. Every reopened app must establish new connection
proof. Unknown action results are observed without replay.

An unroutable permission activity can cover an ad without owning an input
window. The script verifies the requesting UID and exact permission/Ad/Main
task chain, reads only the current Input Dispatcher section, and uses bounded
Home/refocus or one assigned-app restart. It does not tap an ad through the
permission window or grant the permission.

Real notification requests are tracked by their verified window token. The
script can dismiss up to three distinct owned requests in an attempt, including
a new request after a Store redirect, while never repeating Back on the same
request. These consumed tokens survive app recovery within that attempt.

If Android accepts an app-open request but leaves only an empty stale task and
no app process, the script can request one fresh task for the assigned main.
It requires two explicit process-absence/no-VPN checks, a complete owned-task
observation and the canonical launcher. Android's standard NEW_TASK/CLEAR_TASK
intent flags clear only that verified task; app data and installation are kept.
Unknown launch results are not replayed, and a still-absent process returns to
the bounded outer retry instead of waiting indefinitely for Connect.

Paste this file into the shared-script editor. Saving an enabled shared script
can start it automatically on assigned devices, according to the panel's current
settings. Preserve the current settings when updating an existing installation.
No controller restart or APK reinstallation is required.

For the observed native Data Collection Disclosure sheet, the script can close
its separate top-left X without accepting the terms. The X has no accessibility
label, so it must match the complete sheet layout, its exact title and separate
Agree button, one focused application window, and unobstructed native bounds.
The script repeats the observation and identity checks before input. Each sheet
permits one dismissal attempt; an uncertain result is never replayed.

## Unreadable owned permission requests

A returned UI-reader failure can leave Android's permission activity above the
assigned app. The separate recovery path verifies the requester UID, package,
process, task and result receiver, the exact focused window, APK bytes and
absence of a VPN twice. A bounded guest command repeats those checks before
closing only the assigned requester. This cancels the outstanding request;
it grants no permission, clears no app data and changes no stored permission.
The original app cycle then resumes with fresh connection verification.

Foreign or ambiguous requests are left alone. A changed requester, task,
window or process rejects dispatch, and an unknown result is never replayed.
This path does not bypass a non-returning SDK request or extend the round
deadline. Healthy app flow and the existing advertisement guards are unchanged.

## Targeted stuck-screen cleanup

`stuck_cleanup.py` is a separate one-off helper for devices confirmed stuck by
a fleet scan. Append it to the assigned script with the automatic `main()` call
removed, then call `run_cleanup(device, expected_windows, store_allowed=False)`.
Each expected window records the exact observed WM token and component. Queue
that temporary script only on the matching selected device runtimes, after
their existing script workers have stopped.

The helper rechecks the assigned APK, Android user and exact foreground before
each Back command. The user/focus check also runs inside the bounded Android
command, immediately before input. It never clicks an advertisement CTA, opens
an application, installs a package or clears data. At most three distinct window
tokens can receive Back. An unknown input result stops without replay.

Successful app return requires two fresh home observations. An explicitly
authorized Store cleanup that reaches the Android launcher is reported as
`launcher_returned`, separately from `cleared`. Changed windows and unresolved
screens remain separate outcomes. Saving this helper does not change or enable
the automatic shared-script policy.

The fixture for Continue is a redacted native UI observation. Regression tests
do not open an app or send input to a device.

```sh
python3 -B -m unittest discover -s tests -p 'test_assigned_vpn*.py'
```
