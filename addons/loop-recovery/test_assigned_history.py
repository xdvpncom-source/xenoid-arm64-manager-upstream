"""Assigned-workflow terminal recovery uses exact retry evidence, never success guesses."""
import hashlib
import json
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch

import compatibility
import host


class AssignedHistory(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE events(seq INTEGER PRIMARY KEY,run_id,iteration,level,message)")
        self.source = "reviewed assigned-workflow fixture"
        self.pin = hashlib.sha256(self.source.encode()).hexdigest()
        self.config = {"source": self.source, "interval": 10}
        self.original_profiles = dict(host.ASSIGNED_WORKFLOWS)
        override = patch.dict(host.ASSIGNED_WORKFLOWS, {self.pin: "previous"}, clear=True)
        override.start()
        self.addCleanup(override.stop)

    def row(self):
        return ("run", "failed", 8, json.dumps(self.config))

    def events(self, *values, iteration=8):
        self.db.executemany("INSERT INTO events VALUES(NULL,'run',?,?,?)",
                            [(iteration, level, message) for level, message in values])

    def terminal(self, detail=host.READER, failure=None):
        self.events(failure or host.ASSIGNED_READ_FAILURES[0], host.ASSIGNED_RETRY_COOLDOWN,
                    ("error", detail))

    def test_exact_v105_read_failure_tail_is_retryable(self):
        for detail in (host.READER, host.REQUEST_CLEANUP):
            for failure in host.ASSIGNED_READ_FAILURES:
                with self.subTest(detail=detail, failure=failure):
                    self.db.execute("DELETE FROM events")
                    self.terminal(detail, failure)
                    host.check_event(self.db, self.row(), detail)

    def test_source_pins_match_the_controller_admission(self):
        self.assertEqual(host.ASSIGNED_PREVIOUS_WORKFLOW, compatibility.ASSIGNED_PREVIOUS_WORKFLOW)
        self.assertIn(host.ASSIGNED_PREVIOUS_WORKFLOW, compatibility.WORKFLOWS)
        self.assertEqual(host.ASSIGNED_WORKFLOW, compatibility.ASSIGNED_WORKFLOW)
        self.assertIn(host.ASSIGNED_WORKFLOW, compatibility.WORKFLOWS)
        self.assertEqual(host.ASSIGNED_WORKFLOW, 'fd45292b7012e15063593aaf59aa887ca9876c7f1311a5012b92a8ecd7158b02')
        self.assertEqual(host.ASSIGNED_PERMISSION_WORKFLOW, compatibility.ASSIGNED_PERMISSION_WORKFLOW)
        self.assertIn(host.ASSIGNED_PERMISSION_WORKFLOW, compatibility.WORKFLOWS)
        self.assertEqual(host.ASSIGNED_PERMISSION_WORKFLOW, '27b08361c098a227d6abe2339aade5c9121dd2456869c35b5103c62e66a137cd')
        self.assertEqual(host.ASSIGNED_BOUNDED_PREVIOUS_WORKFLOW, compatibility.ASSIGNED_BOUNDED_PREVIOUS_WORKFLOW)
        self.assertIn(host.ASSIGNED_BOUNDED_PREVIOUS_WORKFLOW, compatibility.WORKFLOWS)
        self.assertEqual(self.original_profiles[host.ASSIGNED_BOUNDED_PREVIOUS_WORKFLOW], 'bounded300')
        self.assertEqual(self.original_profiles[host.ASSIGNED_WORKFLOW], 'bounded300')
        self.assertEqual(host.ASSIGNED_READER_PREVIOUS_WORKFLOW, compatibility.ASSIGNED_READER_PREVIOUS_WORKFLOW)
        self.assertIn(host.ASSIGNED_READER_PREVIOUS_WORKFLOW, compatibility.WORKFLOWS)
        self.assertEqual(host.ASSIGNED_PRECONNECT_PREVIOUS_WORKFLOW, compatibility.ASSIGNED_PRECONNECT_PREVIOUS_WORKFLOW)
        self.assertIn(host.ASSIGNED_PRECONNECT_PREVIOUS_WORKFLOW, compatibility.WORKFLOWS)
        self.assertEqual(host.ASSIGNED_INITIAL_READER_PREVIOUS_WORKFLOW, compatibility.ASSIGNED_INITIAL_READER_PREVIOUS_WORKFLOW)
        self.assertIn(host.ASSIGNED_INITIAL_READER_PREVIOUS_WORKFLOW, compatibility.WORKFLOWS)
        self.assertEqual(host.ASSIGNED_CONNECT_PREVIOUS_WORKFLOW, compatibility.ASSIGNED_CONNECT_PREVIOUS_WORKFLOW)
        self.assertIn(host.ASSIGNED_CONNECT_PREVIOUS_WORKFLOW, compatibility.WORKFLOWS)
        self.assertEqual(self.original_profiles, {
            host.ASSIGNED_PREVIOUS_WORKFLOW: 'previous',
            host.ASSIGNED_BOUNDED_PREVIOUS_WORKFLOW: 'bounded300',
            host.ASSIGNED_READER_PREVIOUS_WORKFLOW: 'bounded300',
            host.ASSIGNED_PRECONNECT_PREVIOUS_WORKFLOW: 'bounded300',
            host.ASSIGNED_INITIAL_READER_PREVIOUS_WORKFLOW: 'bounded300',
            host.ASSIGNED_CONNECT_PREVIOUS_WORKFLOW: 'bounded300',
            host.ASSIGNED_WORKFLOW: 'bounded300',
            host.ASSIGNED_PERMISSION_WORKFLOW: 'bounded300'})
        source = (Path(__file__).parents[1] / 'assigned-vpn' / 'assigned_vpn.py').read_bytes()
        self.assertEqual(hashlib.sha256(source).hexdigest(), host.ASSIGNED_PERMISSION_WORKFLOW)

    def test_permission_source_requires_exact_bytes_and_bounded_handoff(self):
        source = (Path(__file__).parents[1] / 'assigned-vpn' / 'assigned_vpn.py').read_text()
        with patch.dict(host.ASSIGNED_WORKFLOWS, self.original_profiles, clear=True):
            self.config['source'] = source
            self.assertEqual(host.workflow_mode(self.config), 'bounded300')
            self.events(host.ASSIGNED_CLEANUP_STATUS[0], host.ASSIGNED_RETRY_READY, ('error', host.READER))
            host.check_event(self.db, self.row(), host.READER)
            self.config['source'] += '\n'
            self.assertIsNone(host.workflow_mode(self.config))
            with self.assertRaisesRegex(host.Blocked, 'not_retry_exit'):
                host.check_event(self.db, self.row(), host.READER)

    def test_returned_reader_error_messages_do_not_replace_terminal_handoff(self):
        messages = ('UI inspection failed; checking the assigned advertisement without a hierarchy',
                    'Unreadable advertisement recovery not confirmed; no close replay',
                    'Unreadable assigned advertisement closed without clearing data',
                    'Assigned app reopened after returned UI inspection failure',
                    'Fresh verified ad exit prioritized before stalled recovery (1/2)',
                    'Fresh verified ad exit prioritized before stalled recovery (2/2)',
                    'UI reader unavailable on permission request; verifying the assigned requester',
                    'Assigned permission requester closed without clearing data; no permission granted',
                    'Assigned app reopened after unreadable permission request',
                    'Permission requester recovery not confirmed; no close replay')
        with patch.dict(host.ASSIGNED_WORKFLOWS, {self.pin: 'bounded300'}, clear=True):
            for message in messages:
                with self.subTest(message=message):
                    self.db.execute('DELETE FROM events')
                    self.events(('output', message), ('error', host.READER))
                    with self.assertRaisesRegex(host.Blocked, 'not_retry_exit'):
                        host.check_event(self.db, self.row(), host.READER)

    def test_changed_source_does_not_inherit_v105_retry_rules(self):
        self.terminal()
        self.config['source'] += "\n"
        with self.assertRaisesRegex(host.Blocked, "not_retry_exit"):
            host.check_event(self.db, self.row(), host.READER)

    def test_missing_unknown_or_interleaved_retry_evidence_is_blocked(self):
        batches = [(), (host.ASSIGNED_RETRY_COOLDOWN,),
                   (("output", "QA attempt failed: unknown failure"), host.ASSIGNED_RETRY_COOLDOWN),
                   (host.ASSIGNED_READ_FAILURES[0], ("action", "input sent"), host.ASSIGNED_RETRY_COOLDOWN)]
        for events in batches:
            with self.subTest(events=events):
                self.db.execute("DELETE FROM events")
                self.events(*events, ("error", host.READER))
                with self.assertRaises(host.Blocked):
                    host.check_event(self.db, self.row(), host.READER)

    def test_timeout_message_is_specific_to_v105_source(self):
        self.events(host.ASSIGNED_PREVIOUS_DEADLINE, ("error", host.READER))
        host.check_event(self.db, self.row(), host.READER)
        self.db.execute("DELETE FROM events")
        self.events(host.APP_DEADLINE, ("error", host.READER))
        with self.assertRaises(host.Blocked):
            host.check_event(self.db, self.row(), host.READER)

    def test_only_exact_native_ownership_waits_can_intervene(self):
        self.events(host.ASSIGNED_READ_FAILURES[0], host.ASSIGNED_RETRY_COOLDOWN,
                    host.READER_WAIT, host.READER_WAIT, ("error", host.READER))
        host.check_event(self.db, self.row(), host.READER)
        self.db.execute("UPDATE events SET message=message||' changed' WHERE level='warning'")
        with self.assertRaises(host.Blocked):
            host.check_event(self.db, self.row(), host.READER)

    def test_following_preapp_readback_uses_exact_configured_retry_interval(self):
        self.events(host.ASSIGNED_READ_FAILURES[0], host.ASSIGNED_RETRY_COOLDOWN,
                    ("error", "Iteration 7 failed (retry requested); next attempt in 10s"), iteration=7)
        self.events(("info", "Iteration 8 started"), ("error", host.READBACK))
        host.check_event(self.db, self.row(), host.READBACK)
        self.config['interval'] = 0
        with self.assertRaises(host.Blocked):
            host.check_event(self.db, self.row(), host.READBACK)

    def test_license_block_remains_terminal_when_cleanup_masks_its_exit(self):
        self.events(("output", "QA blocked: Google Play license check requires attention"), iteration=7)
        self.terminal()
        with self.assertRaisesRegex(host.Blocked, "nonretryable_exit"):
            host.check_event(self.db, self.row(), host.READER)

    def test_bounded_workflow_requires_its_terminal_handoff(self):
        with patch.dict(host.ASSIGNED_WORKFLOWS, {self.pin: 'bounded300'}, clear=True):
            for status in host.ASSIGNED_CLEANUP_STATUS:
                with self.subTest(status=status):
                    self.db.execute('DELETE FROM events')
                    self.events(status, host.ASSIGNED_RETRY_READY, host.READER_WAIT, ('error', host.READER))
                    host.check_event(self.db, self.row(), host.READER)
            self.db.execute('DELETE FROM events')
            self.events(host.ASSIGNED_COMPLETED, ('error', host.READER))
            host.check_event(self.db, self.row(), host.READER)

    def test_bounded_timeout_or_incomplete_handoff_alone_is_not_retry_permission(self):
        tails = [(), (host.ASSIGNED_RETRY_READY,),
                 (('output', 'QA retry cleanup status: changed'), host.ASSIGNED_RETRY_READY),
                 (('output', 'QA attempt failed: hard round deadline reached after 300s'),),
                 (('output', 'QA attempt failed: app work deadline reached after 270s (300s round limit)'),),
                 (host.ASSIGNED_CLEANUP_STATUS[0], host.ASSIGNED_RETRY_READY, ('action', 'late input'))]
        with patch.dict(host.ASSIGNED_WORKFLOWS, {self.pin: 'bounded300'}, clear=True):
            for tail in tails:
                with self.subTest(tail=tail):
                    self.db.execute('DELETE FROM events')
                    self.events(*tail, ('error', host.READER))
                    with self.assertRaises(host.Blocked):
                        host.check_event(self.db, self.row(), host.READER)


if __name__ == '__main__':
    unittest.main()
