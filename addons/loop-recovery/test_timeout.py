"""Offline tests for terminal failures associated with a timed-out QA attempt."""
from contextlib import ExitStack, nullcontext
import json
import hashlib
from pathlib import Path
import sqlite3
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import host


READBACK = "identity_readback_failed"
CLEANUP = "Device request cleanup did not finish before shutdown"
TIMEOUT = ("output", "QA attempt failed: app deadline reached after 300s")
WAIT = ("warning", "Waiting for native ownership before UI reader cleanup")
RETRY = ("error", "Iteration 7 failed (retry requested); next attempt in 0s")
START = ("info", "Iteration 8 started")


class TimeoutRecovery(unittest.TestCase):
    def setUp(self):
        self.config = dict(run_id="run", shared_app=True, verify_apk=True, repeat_count=0,
                           identity_reservations=True, expected_container_id="a" * 64)
        self.row = ("run", "failed", 8, json.dumps(self.config))
        self.folder = Path("fixture/9")
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE runs (id,state,iteration,config,current);
            CREATE TABLE events (seq INTEGER PRIMARY KEY,run_id,iteration,level,message);
            CREATE TABLE regeneration_receipts (run_id,iteration,operation_key,document);
        """)
        self.db.execute("INSERT INTO runs VALUES (?,?,?,?,1)", self.row)
        self.h, self.identity = Mock(), Mock()
        self.identity.run_folder.return_value = None
        self.identity.observe.return_value = ({"fixture": "stable"}, {"model": "fixture"})
        self.identity.process_binding.return_value = {"pid": 42, "start_ticks": 10}
        self.manager = self.h.trusted_device.return_value
        self.manager.instance_operation_lock.side_effect = lambda **kw: nullcontext()
        self.manager._pending_proxy_restore = None
        self.manager._observe_pending_operations.return_value = dict(regeneration=None, convergence=None)
        self.owned = dict(Id=self.config["expected_container_id"], State=dict(Pid=42, Running=True))
        self.manager._owned_container_record.return_value = (self.owned, None)
        self.profile = Mock(return_value=False)
        patches = ExitStack()
        self.addCleanup(patches.close)
        patches.enter_context(patch.dict(sys.modules, qa_resource_runtime=SimpleNamespace(pending_profile=self.profile)))
        patches.enter_context(patch.object(host.time, "sleep"))
        self.scan = patches.enter_context(patch.object(host, "check_readers"))

    def events(self, iteration, *pairs):
        self.db.executemany("INSERT INTO events VALUES (NULL,'run',?,?,?)",
                            [(iteration, level, message) for level, message in pairs])

    def history(self, detail):
        if detail == READBACK:
            self.events(7, TIMEOUT, WAIT, WAIT, RETRY)
            self.events(8, START, ("error", detail))
        else:
            self.events(8, START, TIMEOUT, ("error", detail))

    def preflight(self, detail):
        self.db.execute("PRAGMA query_only=ON")
        return host.prove_idle(self.h, self.identity, self.db, self.folder, 9,
                               self.row, self.config, detail)

    def eligible(self, detail):
        self.history(detail)
        self.assertEqual(self.preflight(detail), "eligible")
        self.manager.instance_operation_lock.assert_called_once()
        self.assertEqual(self.identity._terminal_worker.call_args_list, [call(self.folder)] * 2)
        self.assertEqual(self.scan.call_args_list, [call(self.manager, self.owned)] * 2)
        self.assertEqual(self.identity.observe.call_args_list, [call(self.manager)] * 2)
        self.manager.soft_reboot.assert_not_called()
        self.identity.publish_observation.assert_not_called()

    def test_readback_after_previous_timeout_and_repeated_cleanup_waits(self):
        self.eligible(READBACK)

    def test_cleanup_after_current_timeout(self):
        self.eligible(CLEANUP)

    def test_readback_accepts_no_cleanup_waits(self):
        self.events(7, TIMEOUT, RETRY)
        self.events(8, START, ("error", READBACK))
        host.check_event(self.db, self.row, READBACK)

    def test_readback_requires_exact_previous_timeout_and_retry(self):
        self.events(8, START, ("error", READBACK))
        for previous in ((), (RETRY,), (TIMEOUT,), (TIMEOUT, ("output", WAIT[1]), RETRY),
                         (TIMEOUT, ("warning", "Another warning"), RETRY),
                         (TIMEOUT, ("error", RETRY[1].replace("0s", "5s"))),
                         (TIMEOUT, RETRY, WAIT)):
            with self.subTest(previous=previous):
                self.db.execute("DELETE FROM events WHERE iteration=7")
                self.events(7, *previous)
                with self.assertRaises(host.Blocked):
                    host.check_event(self.db, self.row, READBACK)

    def test_other_run_or_older_timeout_cannot_qualify(self):
        self.events(6, TIMEOUT, RETRY)
        self.events(7, TIMEOUT)
        self.db.execute("UPDATE events SET run_id='other' WHERE iteration=7")
        self.events(7, RETRY)
        self.events(8, START, ("error", READBACK))
        with self.assertRaises(host.Blocked):
            host.check_event(self.db, self.row, READBACK)

    def test_readback_with_current_app_work_is_rejected(self):
        self.events(7, TIMEOUT, RETRY)
        self.events(8, START, ("output", "App opened"), ("error", READBACK))
        with self.assertRaises(host.Blocked):
            host.check_event(self.db, self.row, READBACK)

    def test_cleanup_requires_current_timeout_before_failure(self):
        self.events(7, TIMEOUT, RETRY)
        for events in ((), (("error", TIMEOUT[1]),), (("output", TIMEOUT[1].replace("300s", "30s")),),
                       (TIMEOUT, ("output", "App opened"))):
            with self.subTest(events=events):
                self.db.execute("DELETE FROM events WHERE iteration=8")
                self.events(8, START, *events, ("error", CLEANUP))
                with self.assertRaises(host.Blocked):
                    host.check_event(self.db, self.row, CLEANUP)

    def test_unrecognized_failure_suffix_is_rejected(self):
        for detail in (READBACK, CLEANUP):
            with self.subTest(detail=detail):
                self.db.execute("DELETE FROM events")
                self.history(detail)
                self.db.execute("UPDATE events SET message=message||' changed' WHERE message=?", (detail,))
                with self.assertRaises(host.Blocked):
                    host.check_event(self.db, self.row, detail + " changed")

    def test_license_or_explicit_block_is_not_hidden_by_cleanup_failure(self):
        for marker in ("QA blocked: Google Play license check requires attention",
                       "Iteration 7 exited with status 78 (see script output)"):
            with self.subTest(marker=marker):
                self.db.execute("DELETE FROM events")
                self.events(7, ("output", marker))
                self.history(CLEANUP)
                with self.assertRaisesRegex(host.Blocked, "nonretryable_exit"):
                    host.check_event(self.db, self.row, CLEANUP)

    def test_reader_reappears_on_second_scan(self):
        for detail in (READBACK, CLEANUP):
            with self.subTest(detail=detail):
                self.db.execute("PRAGMA query_only=OFF")
                self.db.execute("DELETE FROM events")
                self.history(detail)
                self.scan.side_effect = [None, host.Blocked("reader_live")]
                with self.assertRaisesRegex(host.Blocked, "reader_live"):
                    self.preflight(detail)

    def test_pending_receipt_in_an_earlier_run(self):
        self.history(CLEANUP)
        self.db.execute("INSERT INTO regeneration_receipts VALUES ('old',1,'op',?)",
                        (json.dumps({"status": "pending"}),))
        with self.assertRaisesRegex(host.Blocked, "receipt_pending"):
            self.preflight(CLEANUP)
        self.identity.observe.assert_not_called()

    def test_native_operation_appears_during_preflight(self):
        self.history(READBACK)
        self.manager._observe_pending_operations.side_effect = [
            dict(regeneration=None, convergence=None), dict(regeneration=None, convergence="pending")]
        with self.assertRaisesRegex(host.Blocked, "native_pending"):
            self.preflight(READBACK)

    def test_readback_must_be_stable(self):
        self.history(READBACK)
        self.identity.observe.side_effect = [("a", "fixture"), ("b", "fixture")]
        with self.assertRaisesRegex(host.Blocked, "unstable_readback"):
            self.preflight(READBACK)

    def test_worker_reappears_after_probes(self):
        self.history(CLEANUP)
        self.identity._terminal_worker.side_effect = [None, RuntimeError("identity_terminal_worker_active")]
        with self.assertRaisesRegex(RuntimeError, "identity_terminal_worker_active"):
            self.preflight(CLEANUP)

    def test_terminal_history_is_rechecked_after_worker_exit(self):
        self.history(CLEANUP)
        def late_exit():
            self.db.execute('PRAGMA query_only=OFF')
            self.events(8, ('output', 'QA blocked: Google Play license check requires attention'))
            self.db.execute('PRAGMA query_only=ON')
        calls = 0
        def worker(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                late_exit()
        self.identity._terminal_worker.side_effect = worker
        with self.assertRaisesRegex(host.Blocked, 'nonretryable_exit'):
            self.preflight(CLEANUP)

    def test_assigned_optional_property_presence_must_match_both_live_reads(self):
        source = 'reviewed assigned fixture'
        self.config.update(source=source, interval=10)
        self.row = ('run', 'failed', 8, json.dumps(self.config))
        self.db.execute('UPDATE runs SET config=?', (self.row[3],))
        self.events(8, host.ASSIGNED_READ_FAILURES[0], host.ASSIGNED_RETRY_COOLDOWN,
                    ('error', host.READER))
        actual = ({'serial': '', 'hostname': ''}, {'model': 'fixture'})
        with patch.dict(host.ASSIGNED_WORKFLOWS, {hashlib.sha256(source.encode()).hexdigest(): 'previous'}, clear=True), \
                patch.object(host, 'observe_assigned_reader', side_effect=[
                    (*actual, {'serial': False, 'hostname': False}),
                    (*actual, {'serial': True, 'hostname': False})]), \
                self.assertRaisesRegex(host.Blocked, 'unstable_readback'):
            host.prove_idle(self.h, self.identity, self.db, self.folder, 9,
                            self.row, self.config, host.READER, official_helpers=True)
        self.identity.observe.assert_not_called()

    def test_forward_repair_needs_explicit_mode_and_does_not_replace_identity_proof(self):
        source = 'reviewed assigned fixture'
        self.config.update(source=source, interval=10)
        self.row = ('run', 'failed', 8, json.dumps(self.config))
        self.db.execute('UPDATE runs SET config=?', (self.row[3],))
        self.events(8, host.ASSIGNED_READ_FAILURES[0], host.ASSIGNED_RETRY_COOLDOWN, ('error', host.READER))
        with patch.dict(host.ASSIGNED_WORKFLOWS, {hashlib.sha256(source.encode()).hexdigest(): 'previous'}, clear=True), \
                patch.object(host, 'restore_missing_forward') as forward, \
                patch.object(host, 'observe_assigned_reader', return_value=({'serial': ''}, {}, {'serial': False})) as observe:
            host.prove_idle(self.h, self.identity, self.db, self.folder, 9,
                            self.row, self.config, host.READER, official_helpers=True)
            forward.assert_not_called()
            observe.side_effect = host.Blocked('identity_location_epoch_unverified')
            with self.assertRaisesRegex(host.Blocked, 'identity_location_epoch_unverified'):
                host.prove_idle(self.h, self.identity, self.db, self.folder, 9,
                                self.row, self.config, host.READER, official_helpers=True, repair_forward=True)
            forward.assert_called_once()


if __name__ == "__main__":
    unittest.main()
