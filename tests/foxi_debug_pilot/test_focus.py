"""Simulate delayed host reads without touching an Android device."""
import unittest
from unittest.mock import patch

from .test_debug import ConnectionDevice, e

BUSY = "Native ownership wait exceeded its configured timeout"
VERIFY = "Native ownership verification exceeded its configured timeout"


class BusyDevice(ConnectionDevice):
    def __init__(self):
        super().__init__()
        self.failures = {}
        self.focus_limits = []
        self.read_count = 0

    def inspect_window(self, **kw):
        self.read_count += 1
        return super().inspect_window(**kw)

    def adb(self, args, timeout):
        if args == self.focus_command:
            self.focus_limits.append(timeout)
            error = self.failures.get(len(self.focus_limits))
            if error is not None:
                self.sleep(timeout)
                raise error
        return super().adb(args, timeout)


class FocusRecovery(unittest.TestCase):
    def setUp(self):
        self.dev = BusyDevice()
        self.cycle = e["Cycle"](self.dev)
        clock = patch.dict(e, time=self.dev.clock)
        clock.start()
        self.addCleanup(clock.stop)

    def test_incomplete_home_then_busy_focus_starts_a_fresh_read(self):
        read = self.dev.inspect_window

        def initial_transition(**kw):
            w = read(**kw)
            if self.dev.read_count == 1:
                w.update(stable=False, controls=[])
            return w

        self.dev.inspect_window = initial_transition
        self.dev.failures[3] = RuntimeError(BUSY)
        self.cycle.run(360)
        self.assertEqual(self.dev.actions, ["open", "connect", "close"])
        self.assertEqual(self.dev.focus_limits[:4], [6, 6, 6, 10])
        self.assertIn("Home readiness controls=0 clickable=0 web=0 verified=False", self.dev.logs)
        self.assertTrue(any("stage=guard reason=ownership_wait" in s for s in self.dev.logs))
        self.assertTrue(any("Focus read recovered" in s for s in self.dev.logs))
        self.assertEqual(self.cycle.focus_retries, 1)
        self.assertEqual(self.cycle.deadline, 360)
        self.assertEqual(self.dev.logs[-1], "QA cycle completed successfully")

    def test_retry_after_connect_does_not_repeat_input_or_reuse_validation(self):
        self.dev.failures[3] = RuntimeError("ADB shell timed out after 0.502s")
        self.cycle.run(360)
        self.assertEqual(self.dev.actions, ["open", "connect", "close"])
        self.assertEqual(self.cycle.connect_count, 1)
        self.assertEqual(self.dev.focus_limits[2:4], [6, 10])
        self.assertGreaterEqual(self.cycle.check.probes, 2)
        self.assertEqual(self.cycle.focus_retries, 1)
        self.assertEqual(self.dev.logs.count("Foxi final connection verified for current attempt"), 1)

    def test_reject_stale_snapshot_even_on_final_read(self):
        base = self.dev.adb
        failed = []

        def stale(args, timeout):
            if args == self.dev.focus_command and self.dev.reads and not failed:
                failed.append(self.dev.now)
                self.dev.status = "Connecting"
                raise RuntimeError(VERIFY)
            return base(args, timeout)

        self.dev.adb = stale
        with self.assertRaises(e["AttemptExpired"]):
            self.cycle.run(55)
        self.assertEqual(len(failed), 1)
        self.assertEqual(self.dev.actions, ["open", "connect"])
        self.assertEqual(self.cycle.focus_retries, 1)
        self.assertFalse(any("before cleanup" in s and "home" in s for s in self.dev.logs))

    def test_probe_invalidates_route_and_disconnection_evidence(self):
        self.cycle.deadline = 360
        self.cycle.check.previous = (object(), self.dev.now)
        self.cycle.retry_observation = (object(), self.dev.now)
        self.dev.failures[1] = RuntimeError("ADB command deadline expired before sending")
        with self.assertRaises(e["ResumeObservation"]):
            self.cycle.check.poll(360)
        self.assertIsNone(self.cycle.check.previous)
        self.assertIsNone(self.cycle.retry_observation)
        self.assertFalse(self.dev.actions)

    def test_no_retry_for_changed_identity_stop_or_unknown_error(self):
        for message in ("The assigned Android runtime changed during this iteration",
                        "Device script is stopping", "The registered Android container is stopped",
                        "untrusted diagnostic data", BUSY + " with private details"):
            with self.subTest(message=message):
                self.dev.failures[len(self.dev.focus_limits)+1] = RuntimeError(message)
                with self.assertRaises(e["FocusReadFailed"]):
                    self.cycle.run(360)
                self.assertNotIn(message, " ".join(self.dev.logs))
                self.assertEqual(self.cycle.focus_retries, 0)
                self.assertFalse(self.dev.actions)
        for reason in ("runtime_changed", "stopped", "unclassified"):
            self.assertTrue(any("reason=" + reason in s for s in self.dev.logs))

    def test_two_retries_total_then_stop_and_never_renew_round(self):
        self.dev.failures = {1: RuntimeError(BUSY), 2: TimeoutError(), 3: RuntimeError(VERIFY)}
        with self.assertRaises(e["FocusReadFailed"]):
            self.cycle.run(360)
        self.assertEqual(self.cycle.focus_retries, 2)
        self.assertEqual(self.dev.focus_limits, [6, 10, 10])
        self.assertFalse(self.dev.actions)
        self.assertEqual(self.cycle.deadline, 360)

    def test_insufficient_time_does_not_start_a_retry(self):
        self.dev.failures[1] = RuntimeError(BUSY)
        with self.assertRaises(e["FocusReadFailed"]):
            self.cycle.run(15)
        self.assertEqual(self.dev.focus_limits, [6])
        self.assertEqual(self.cycle.focus_retries, 0)

    def test_unknown_input_outcome_is_never_replayed(self):
        tap = self.dev.tap

        def lost_reply(x, y):
            tap(x, y)
            raise RuntimeError(BUSY)

        self.dev.tap = lost_reply
        with self.assertRaisesRegex(RuntimeError, BUSY):
            self.cycle.run(360)
        self.assertEqual(self.dev.actions, ["open", "connect"])
        self.assertEqual(self.cycle.focus_retries, 0)

    def test_the_relaunch_does_not_reset_retry_budget(self):
        self.cycle.focus_retries = 2
        self.cycle.reopen(360)
        self.assertEqual(self.cycle.focus_retries, 2)
        self.dev.failures[1] = RuntimeError(BUSY)
        with self.assertRaises(e["FocusReadFailed"]):
            self.cycle.run(360)
        self.assertEqual(self.dev.actions, ["open"])
