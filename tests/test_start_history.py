"""Offline checks for exit history used during an assigned container restart."""
from copy import deepcopy
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
adapter = runpy.run_path(str(ROOT / 'control/official_start.py'))
boot_records = adapter['_boot_records']
START = '2026-12-24T14:16:55.889102398Z'
STORE = 'com.android.vending'
OLD = '2026-12-23 22:51:59'


def record(timestamp=OLD, reason=0, package=STORE):
    return dict(package=package, reasonCode=reason, timestamp=timestamp)


def dump(*records):
    labels = {0: 'UNKNOWN', 4: 'CRASH', 6: 'ANR'}
    lines = []
    package = None
    for index, item in enumerate(records):
        if item['package'] != package:
            package = item['package']
            lines.append(f'package: {package}')
        reason = item['reasonCode']
        lines.extend([f'    ApplicationExitInfo #{index}:',
                      f'      timestamp={item["timestamp"]}.706 pid={1474 + index} realUid=10042',
                      f'      process={package} reason={reason} ({labels[reason]})'])
    return '\n'.join(lines) + '\n'


class StartHistoryTests(unittest.TestCase):
    def assert_preserved(self, payload, records, started_at=START):
        original = deepcopy(records)
        self.assertEqual(boot_records(payload, records, started_at), original)
        self.assertEqual(records, original)

    def test_only_corroborated_old_unknown_store_exit_is_excluded(self):
        records = [record('2026-12-23 22:52:01', 6), record(),
                   record('2026-12-23 22:51:58', 4), record(reason=6, package='com.google.android.gms')]
        original = deepcopy(records)
        filtered = boot_records(dump(*records), records, START)
        self.assertEqual(filtered, [original[0], original[2], original[3]])
        self.assertEqual(records, original)

    def test_single_confirmed_exit_can_leave_empty_history(self):
        records = [record()]
        self.assertEqual(boot_records(dump(*records), records, START), [])
        self.assertEqual(records, [record()])

    def test_allow_for_utc_minus_twelve_and_a_full_minute_of_clock_slack(self):
        # 02:15:56 in UTC-12 is 14:15:56 UTC, less than a minute before this boot.
        for timestamp in ('2026-12-24 02:15:56', '2026-12-24 02:16:55',
                          '2026-12-24 14:16:56', '2026-12-25 01:00:00'):
            with self.subTest(timestamp=timestamp):
                item = record(timestamp)
                self.assert_preserved(dump(item), [item])
        older = record('2026-12-24 02:15:53')
        self.assertEqual(boot_records(dump(older), [older], START), [])

    def test_missing_or_conflicting_raw_evidence_preserves_record(self):
        raw = dump(record())
        for payload in ('', raw.split('process=')[0], raw.replace('pid=1474', 'pid=bad'),
                        raw.replace('process=' + STORE, 'process=com.google.android.gms'),
                        raw.replace('package: ' + STORE, 'package: com.google.android.gms'),
                        dump(record('2026-12-23 22:51:58')), dump(record(reason=4))):
            with self.subTest(payload=payload):
                self.assert_preserved(payload, [record()])

    def test_duplicate_matches_are_ambiguous_on_either_side(self):
        item = record()
        self.assert_preserved(dump(item, item), [item])
        self.assert_preserved(dump(item), [item, item.copy()])
        self.assert_preserved(dump(item, item), [item, item.copy()])

    def test_other_package_or_multiple_unknown_exits_remain_untouched(self):
        other = record(package='com.google.android.gms')
        self.assert_preserved(dump(other), [other])
        self.assert_preserved(dump(record(), other), [record(), other])

    def test_unavailable_or_malformed_native_history_is_not_rewritten(self):
        raw = dump(record())
        for records in (None, [], [None], [{}], [dict(record(), reasonCode='0')],
                        [record(), None], [record(), {}]):
            with self.subTest(records=records):
                self.assert_preserved(raw, records)

    def test_invalid_clock_evidence_preserves_history(self):
        raw = dump(record())
        for started_at in (None, '', 'not-a-time', '2026-02-30T14:16:55.889102398Z'):
            with self.subTest(started_at=started_at):
                self.assert_preserved(raw, [record()], started_at)
        invalid = record('2026-02-30 20:00:00')
        self.assert_preserved(dump(invalid), [invalid])

    def test_oversized_history_cannot_be_partially_filtered(self):
        records = [record()] + [record(f'2026-12-23 21:00:{n:02d}', 4) for n in range(32)]
        self.assert_preserved(dump(*records), records)


class NativeHistory:
    """Simulate the native call into its parser without reading device history."""
    def _microg_exit_history(self, packages, deadline):
        return self._parse_exit_info(self.payload, packages)

    def _parse_exit_info(self, payload, packages):
        return self.records


class Runtime(adapter['_BootHistory'], NativeHistory):
    pass


class BootHistoryTests(unittest.TestCase):
    NOW = 1798121875

    def setUp(self):
        self.runtime = Runtime()
        self.runtime.records = [record()]
        self.runtime.payload = dump(*self.runtime.records)
        self.runtime._manual_boot = ('a' * 64, 101, START)
        self.container = dict(Id='a' * 64, State=dict(Running=True, Pid=101, StartedAt=START))

    def observe(self, *, before=None, after=None, servers=('201', '201'), clocks=None):
        runtime = self.runtime
        runtime._owned_container_record = Mock(side_effect=AssertionError("cached observation"))
        runtime._inspect_boot = Mock(side_effect=[
            (before or self.container, None), (after or self.container, None)])
        replies = {('pidof', 'system_server'): iter(servers),
                   ('date', '+%s'): iter(clocks or [str(self.NOW)] * 2)}
        runtime._adb_shell_text = lambda args, timeout: next(replies[tuple(args)])
        with patch('time.time', return_value=self.NOW):
            return runtime._microg_exit_history({STORE}, deadline=100)

    def test_stable_boot_can_filter_only_during_native_history_read(self):
        self.assertEqual(self.observe(), [])
        self.assertEqual(self.runtime._parse_exit_info(self.runtime.payload, {STORE}), [record()])

    def test_parser_exception_cannot_leave_filter_enabled(self):
        with patch.object(NativeHistory, '_parse_exit_info', side_effect=RuntimeError('parse failed')):
            with self.assertRaisesRegex(RuntimeError, 'parse failed'):
                self.observe()
        self.assertEqual(self.runtime._parse_exit_info(self.runtime.payload, {STORE}), [record()])

    def test_different_container_or_boot_at_entry_is_ineligible(self):
        other = dict(self.container, Id='b' * 64)
        self.assertEqual(self.observe(before=other, after=other), [record()])
        restarted = dict(self.container, State=dict(self.container['State'], Pid=303))
        self.assertEqual(self.observe(before=restarted, after=restarted), [record()])

    def test_container_change_during_parse_preserves_history(self):
        for after in (dict(self.container, Id='b' * 64),
                      dict(self.container, State=dict(self.container['State'], Running=False)),
                      dict(self.container, State=dict(self.container['State'], StartedAt='another boot'))):
            with self.subTest(after=after):
                self.assertEqual(self.observe(after=after), [record()])

    def test_system_server_identity_must_be_single_and_stable(self):
        for servers in (('201', '202'), ('201 202', '201 202'), ('', ''), ('201', '')):
            with self.subTest(servers=servers):
                self.assertEqual(self.observe(servers=servers), [record()])

    def test_bad_device_clock_before_or_after_parse_preserves_history(self):
        now = str(self.NOW)
        for clocks in (('bad', now), (now, ''), (str(self.NOW - 11), now), (now, str(self.NOW + 11))):
            with self.subTest(clocks=clocks):
                self.assertEqual(self.observe(clocks=clocks), [record()])


if __name__ == '__main__':
    unittest.main()
