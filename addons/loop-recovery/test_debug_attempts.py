"""Exercise the host event proof offline using the worker's SQLite schema."""
from hashlib import sha256
from pathlib import Path
import sqlite3
import unittest

from debug_attempts import DEBUG_APK_SHA256, DEBUG_WORKFLOW, debug_remaining, debug_terminal


SUCCESS = "QA cycle completed successfully"
DEADLINE = "QA attempt failed: app deadline reached after 360s"
DISCONNECTED = "QA attempt failed: Foxi confirmed disconnection after connection attempts"
READER_WAIT = "Waiting for native ownership before UI reader cleanup"
READBACK = "identity_readback_failed"
LOCATION = "identity_location_epoch_unverified"
READER = "ui_reader_cleanup_unconfirmed"
CLEANUP = "Device request cleanup did not finish before shutdown"


def exhausted(number):
    return f"Iteration {number} failed; configured attempt count exhausted"


class DebugAttempts(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE runs (id TEXT PRIMARY KEY, pruned_through INTEGER NOT NULL);
            CREATE TABLE events (seq INTEGER PRIMARY KEY, run_id, iteration, level, message);
            INSERT INTO runs VALUES ('test',0),('other',0);
        """)

    def event(self, n, level, message, run="test"):
        self.db.execute("INSERT INTO events VALUES (NULL,?,?,?,?)", (run, n, level, message))

    def start(self, n):
        self.event(n, "info", f"Iteration {n} started")

    def success(self, n, *, last=False, interval=0):
        self.start(n)
        self.event(n, "output", "QA app deadline armed for 360s")
        self.event(n, "action", "Read the Android UI hierarchy")
        self.event(n, "output", "Foxi final connection verified for current attempt")
        self.event(n, "output", "Verified Foxi home before cleanup")
        self.event(n, "output", "App closed without clearing data")
        self.event(n, "output", SUCCESS)
        ending = "run complete" if last else f"next in {interval}s"
        self.event(n, "info", f"Iteration {n} finished; {ending}")

    def retry(self, n, message=DEADLINE, *, end=None, interval=0):
        self.start(n)
        self.event(n, "output", message)
        self.event(n, "warning", READER_WAIT)
        self.event(n, "error", end or f"Iteration {n} failed (retry requested); next attempt in {interval}s")

    def remaining(self, n, count, detail="", *, state=None, interval=0):
        state = state or ("failed" if detail else "completed")
        return debug_remaining(self.db, "test", state, n, count, interval, detail)

    def test_pins_match_debug_script(self):
        script = Path(__file__).resolve().parents[1] / "foxi-network/debug-pilot/foxi-debug-vpn.py"
        self.assertEqual(sha256(script.read_bytes()).hexdigest(), DEBUG_WORKFLOW)
        self.assertIn(f'DEBUG_APK_SHA256 = "{DEBUG_APK_SHA256}"', script.read_text())

    def test_transient_adb_failure_owes_one_iteration(self):
        self.retry(1, "QA attempt failed: ADB command failed")
        self.success(2, last=True)
        self.assertEqual(self.remaining(2, 2), 1)

    def test_completed_ten_with_two_gaps_returns_two_only(self):
        self.event(0, "info", "Queued python version 87")
        self.event(0, "warning", "Waiting for reported renderer: initializing")
        for n in range(1, 11):
            self.event(n, "error", "not this run", run="other")
            if n in (3, 7):
                self.retry(n, DISCONNECTED if n == 3 else DEADLINE, interval=10)
                self.event(n, "warning", "Waiting for device: Android sys.boot_completed='0'")
            else:
                self.success(n, last=n == 10, interval=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA query_only=ON")
        self.assertEqual(self.remaining(10, 10, interval=10), 2)
        with self.assertRaises(ValueError):
            self.remaining(10, 10, interval=0)

    def test_completed_quota_needs_no_restart(self):
        self.success(1)
        self.success(2, last=True)
        self.assertEqual(self.remaining(2, 2, None), 0)

    def test_recoverable_exhaustion_preserves_prior_success(self):
        self.retry(1)
        self.success(2)
        self.retry(3, DISCONNECTED, end=exhausted(3))
        self.assertEqual(self.remaining(3, 3, exhausted(3)), 2)
        for args in ((2, 3), (3, 4), (3, 0), (4, 3)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.remaining(*args, exhausted(3))

    def test_known_pre_app_failures_require_only_start_before_failure(self):
        self.success(1)
        self.retry(2)
        self.start(3)
        for detail in (READBACK, LOCATION):
            self.db.execute("DELETE FROM events WHERE iteration=3 AND level='error'")
            self.event(3, "error", detail)
            self.assertEqual(self.remaining(3, 10, detail), 9)
        self.db.execute("DELETE FROM events WHERE iteration=3 AND level='error'")
        self.event(3, "output", "QA app deadline armed for 360s")
        self.event(3, "error", LOCATION)
        with self.assertRaises(ValueError):
            self.remaining(3, 10, LOCATION)

    def test_cleanup_needs_named_failure_even_when_quota_is_unlimited(self):
        for detail in (READER, CLEANUP):
            self.db.execute("DELETE FROM events")
            self.retry(1, end=detail)
            self.assertEqual(self.remaining(1, 4, detail), 4)
            self.assertEqual(self.remaining(1, 0, detail), 0)
            self.db.execute("DELETE FROM events WHERE level='output'")
            with self.assertRaises(ValueError):
                self.remaining(1, 0, detail)

    def test_pruned_run_requires_intact_latest_attempt_and_unlimited_mode(self):
        self.db.execute("UPDATE runs SET pruned_through=91")
        self.event(8, "output", "partial prior attempt")
        self.retry(9, end=CLEANUP)
        self.assertEqual(self.remaining(9, 0, CLEANUP), 0)
        with self.assertRaises(ValueError):
            self.remaining(9, 10, CLEANUP)
        self.db.execute("DELETE FROM events WHERE iteration=9 AND level='info'")
        with self.assertRaises(ValueError):
            self.remaining(9, 0, CLEANUP)

    def test_even_complete_looking_finite_history_rejects_pruning(self):
        self.success(1, last=True)
        self.db.execute("UPDATE runs SET pruned_through=1")
        with self.assertRaises(ValueError):
            self.remaining(1, 1)

    def test_unsafe_retries_block_recovery_even_before_final_success(self):
        for message in (
            "QA attempt failed: Android VPN consent required; requester could not be verified",
            "QA blocked: Google Play license check requires attention",
            "QA stopped before any further attempt. Select Foxi 45 debug on Android user 0",
            "QA attempt failed: RuntimeError during debug QA",
            "QA attempt failed: assigned application identity read unavailable",
            "QA attempt failed: app deadline reached after 300s",
            DEADLINE + " ",
        ):
            with self.subTest(message=message):
                self.db.execute("DELETE FROM events")
                self.retry(1, message)
                self.success(2, last=True)
                with self.assertRaises(ValueError):
                    self.remaining(2, 2)

    def test_malformed_or_contradictory_attempt_cannot_be_replayed(self):
        self.retry(1, end=exhausted(1))
        for mutation in (
            "DELETE FROM events WHERE level='output'",
            "UPDATE events SET message='QA cycle completed successfully' WHERE level='output'",
            "UPDATE events SET message='Iteration 1 exited with status 78 (see script output)' WHERE level='error'",
            "UPDATE events SET message='Script output truncated for this iteration' WHERE level='warning'",
            "UPDATE events SET level='action' WHERE level='output'",
            "UPDATE events SET iteration=2 WHERE level='info'",
            "UPDATE events SET message=NULL WHERE level='output'",
            "UPDATE events SET seq=-seq",
            "INSERT INTO events VALUES (NULL,'test',1,'output','late event')",
        ):
            with self.subTest(sql=mutation):
                self.db.execute("SAVEPOINT broken")
                self.db.execute(mutation)
                with self.assertRaises(ValueError):
                    self.remaining(1, 1, exhausted(1))
                self.db.execute("ROLLBACK TO broken")
                self.db.execute("RELEASE broken")

    def test_earlier_attempts_require_contiguous_ordered_markers(self):
        self.success(1)
        self.success(2)
        self.success(3, last=True)
        for mutation in (
            "DELETE FROM events WHERE iteration=2",
            "DELETE FROM events WHERE iteration=1 AND message='QA cycle completed successfully'",
            "UPDATE events SET message='QA cycle completed successfully' WHERE message='App closed without clearing data'",
            "UPDATE events SET message='QA blocked: Google Play license check requires attention' WHERE level='action'",
            "UPDATE events SET iteration=2 WHERE iteration=1 AND message='Iteration 1 finished; next in 0s'",
            "UPDATE events SET message='Iteration 3 finished; next in 0s' WHERE message LIKE '%run complete'",
        ):
            with self.subTest(sql=mutation):
                self.db.execute("SAVEPOINT broken")
                self.db.execute(mutation)
                with self.assertRaises(ValueError):
                    self.remaining(3, 3)
                self.db.execute("ROLLBACK TO broken")
                self.db.execute("RELEASE broken")

    def test_unknown_stale_or_interrupted_terminal_is_never_retried(self):
        self.start(1)
        self.event(1, "error", LOCATION)
        for detail in ("Previous iteration was interrupted; start a new run to retry",
                       "identity_process_binding_changed", "Script execution timed out",
                       "Iteration 1 exited with status 1 (see script output)", "", None):
            self.assertFalse(debug_terminal(detail, 1, 3))
        for state in ("running", "stopped", "waiting", "queued", "completed"):
            with self.subTest(state=state), self.assertRaises(ValueError):
                self.remaining(1, 3, LOCATION, state=state)
        for args in ((1, 3, READBACK), (True, 1, LOCATION), (1, -1, LOCATION), (0, 0, LOCATION)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.remaining(*args)
        with self.assertRaises(ValueError):
            self.remaining(1, 3, LOCATION, interval=-1)
        self.db.execute("DROP TABLE runs")
        with self.assertRaises(ValueError):
            self.remaining(1, 3, LOCATION)


if __name__ == "__main__":
    unittest.main()
