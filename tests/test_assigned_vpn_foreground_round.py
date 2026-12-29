"""Foreground rounds must disconnect and prove no VPN before a new Connect."""
import copy
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_assigned_vpn_connection as support
from test_assigned_vpn_continuous import physical_network, view

m = support.vpn
DEFAULT_FOREGROUND = m.FOREGROUND_REPEAT_ROUNDS
DEFAULT_BACKGROUND = m.BACKGROUND_VERIFIED_CONNECTIONS
CAPTURE = json.loads((Path(__file__).parent / 'fixtures/foreground_windows/'
                      'connected-disconnect.json').read_text())
CONFIRMATION = json.loads((Path(__file__).parent / 'fixtures/foreground_windows/'
                           'disconnect-confirmation.json').read_text())


def round_view(connected):
    w = view('Connected' if connected else 'Disconnected', 'Disconnect' if connected else 'Connect')
    label = w['controls'][1]
    label.update(text='', content_desc='Disconnect' if connected else 'Connect',
                 clickable=False, bounds=[100, 600, 980, 1100])
    button = dict(label, content_desc='', clickable=True, bounds=[290, 600, 790, 1100])
    w['controls'].append(button)
    return w


class RoundAndroid(support.Android):
    def __init__(self, *, connected=True):
        super().__init__()
        self.connected = connected
        self.pid = '2417'
        self.focus_token = 'a22f'
        self.route_override = None
        self.disconnect_commands = []
        self.disconnect_inputs = []
        self.disconnect_reply = 'ROUND_DISCONNECT_SENT'
        self.deliver_disconnect = True
        self.ad_pending = False
        self.ad_after_disconnect = False
        self.home_calls = 0

    def inspect_window(self, **kwargs):
        w = round_view(self.connected)
        if self.ad_pending:
            w['component'] = support.PACKAGE + '/com.google.android.gms.ads.AdActivity'
            w['focus_observation']['component'] = w['component']
        return w

    def tap(self, x, y):
        if self.connected or self.ad_pending or (x, y) != (540, 850):
            raise AssertionError('Connect sent before verified disconnected home')
        self.taps.append((x, y))
        self.connected = True

    def keyevent(self, key):
        self.home_calls += 1
        raise AssertionError('Foreground rounds must not send Home')

    def adb(self, args, timeout=None):
        if args == m.CRASH_FOCUS_COMMAND:
            component = (support.PACKAGE + '/com.google.android.gms.ads.AdActivity'
                         if self.ad_pending else support.MAIN)
            return f'mCurrentFocus=Window{{{self.focus_token} u0 {component}}}'
        if args == ['shell', 'pidof', support.PACKAGE]:
            return self.pid
        if args == ['shell', 'dumpsys', 'connectivity']:
            value = self.route_override if self.route_override is not None else (
                support.networks() if self.connected else physical_network())
            self.reads.append(value)
            return value
        if args[:1] == ['shell'] and len(args) == 2 and 'xenoid-round-disconnect' in args[1]:
            self.disconnect_commands.append(args[1])
            command = shlex.split(args[1])
            current = f'Window{{{self.focus_token} u0 {support.MAIN}}}'
            if command[8] != current or command[9] != self.pid:
                return 'ROUND_DISCONNECT_SKIPPED'
            if self.deliver_disconnect:
                self.disconnect_inputs.append(args[1])
                self.connected = False
                self.ad_pending = self.ad_after_disconnect
            if isinstance(self.disconnect_reply, Exception):
                raise self.disconnect_reply
            return self.disconnect_reply
        return super().adb(args, timeout)


def confirmation_window():
    w = copy.deepcopy(CONFIRMATION)
    owner = w['package']
    w.update(package=support.PACKAGE, component=support.MAIN)
    w['focus_observation'].update(package=support.PACKAGE, component=support.MAIN,
                                  token='a22f', elapsed_seconds=0.1)
    for node in [*w['controls'], *w['windows']]:
        if node.get('package') == owner:node['package'] = support.PACKAGE
        if node.get('root_package') == owner:node['root_package'] = support.PACKAGE
    return w


class ConfirmationAndroid(RoundAndroid):
    def __init__(self, *, sheet_open=False):
        super().__init__()
        self.sheet_open = sheet_open
        self.sheet = confirmation_window()
        self.confirmation_commands = []
        self.confirmation_inputs = []
        self.confirmation_reply = 'ROUND_DISCONNECT_SENT'
        self.deliver_confirmation = True

    def inspect_window(self, **kwargs):
        return copy.deepcopy(self.sheet) if self.sheet_open else super().inspect_window(**kwargs)

    def adb(self, args, timeout=None):
        if args[:1] == ['shell'] and len(args) == 2 and 'xenoid-round-disconnect-confirm' in args[1]:
            self.confirmation_commands.append(args[1])
            command = shlex.split(args[1])
            current = f'Window{{{self.focus_token} u0 {support.MAIN}}}'
            if command[8] != current or command[9] != self.pid:
                return 'ROUND_DISCONNECT_SKIPPED'
            if self.deliver_confirmation:
                self.confirmation_inputs.append(args[1])
                self.sheet_open = False
                self.connected = False
            if isinstance(self.confirmation_reply, Exception):
                raise self.confirmation_reply
            return self.confirmation_reply
        if args[:1] == ['shell'] and len(args) == 2 and 'xenoid-round-disconnect' in args[1]:
            self.disconnect_commands.append(args[1])
            self.sheet_open = True
            return self.disconnect_reply
        return super().adb(args, timeout)


class ForegroundRoundTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock()
        self.enterContext(patch.object(m, 'time', self.clock))
        self.enterContext(patch.object(m, 'FOREGROUND_REPEAT_ROUNDS', True))
        self.enterContext(patch.object(m, 'BACKGROUND_VERIFIED_CONNECTIONS', False))
        self.device = RoundAndroid()
        self.cycle = m.Cycle(self.device)
        self.cycle.deadline = 300

    def start_disconnect(self):
        return self.cycle.begin_round_disconnect(self.device.inspect_window(), 300,
                                                  '2417', self.cycle.check._read())

    def test_foreground_rounds_and_background_parking_are_opt_in(self):
        self.assertFalse(DEFAULT_FOREGROUND)
        self.assertFalse(DEFAULT_BACKGROUND)

    def test_foreground_start_ignores_false_or_slow_legacy_health_poll(self):
        for delay in (0, 10):
            with self.subTest(delay=delay):
                self.clock.now = 0
                self.device = RoundAndroid()
                self.cycle = m.Cycle(self.device)
                def legacy_poll(*args, **kwargs):
                    self.clock.now += delay
                    return False
                with patch.object(self.cycle.check, 'poll', side_effect=legacy_poll) as poll:
                    self.assertFalse(self.cycle.existing_connection_ready(self.device.inspect_window(), 300))
                poll.assert_not_called()
                self.assertEqual(self.clock.now, 0)
                self.assertEqual(len(self.device.disconnect_inputs), 1)
                self.assertTrue(self.cycle.round_disconnect_sent)
                self.assertNotIn('Existing connection check completed successfully', self.device.logs)
                self.assertNotIn('QA cycle completed successfully', self.device.logs)

    def test_foreground_start_rechecks_late_route_pid_identity_and_focus(self):
        for change in ('route', 'pid', 'identity', 'focus'):
            with self.subTest(change=change):
                self.device = RoundAndroid()
                self.cycle = m.Cycle(self.device)
                begin = self.cycle.begin_round_disconnect
                def changed(*args):
                    if change == 'route':
                        self.device.route_override = support.networks(owner=support.UID + 1)
                    elif change == 'pid':
                        self.device.pid = '9999'
                    elif change == 'focus':
                        self.device.focus_token = 'bbbb'
                    else:
                        self.cycle.check._identity = lambda: ('/changed.apk', support.UID, '732')
                    return begin(*args)
                with patch.object(self.cycle, 'begin_round_disconnect', side_effect=changed):
                    if change == 'identity':
                        with self.assertRaises(m.AssignedAppRequired):
                            self.cycle.existing_connection_ready(self.device.inspect_window(), 300)
                    else:
                        self.assertFalse(self.cycle.existing_connection_ready(self.device.inspect_window(), 300))
                self.assertEqual(self.device.disconnect_inputs, [])
                self.assertNotIn('Existing connection check completed successfully', self.device.logs)

    def test_foreground_start_keeps_disconnect_reserve_and_no_replay(self):
        self.assertFalse(self.cycle.existing_connection_ready(self.device.inspect_window(), 155))
        self.assertEqual(self.device.disconnect_commands, [])
        self.device.deliver_disconnect = False
        self.device.disconnect_reply = RuntimeError('reply unknown')
        for _ in range(2):
            self.assertFalse(self.cycle.existing_connection_ready(self.device.inspect_window(), 300))
        self.assertEqual(len(self.device.disconnect_commands), 1)
        self.assertEqual(self.device.disconnect_inputs, [])

    def test_two_rounds_each_disconnect_then_connect_and_stay_inside_app(self):
        for _ in range(2):
            cycle = m.Cycle(self.device)
            self.assertEqual(cycle.run(self.clock.now + 300), 'connected')
        self.assertEqual(len(self.device.disconnect_commands), 2)
        self.assertEqual(len(self.device.taps), 2)
        self.assertEqual((self.device.home_calls, self.device.closed, self.device.opened), (0, 0, 0))
        self.assertTrue(self.device.connected)
        self.assertEqual(self.device.logs.count('QA cycle completed successfully'), 2)
        self.assertEqual(self.device.logs.count('Foreground round: Disconnected and no VPN confirmed (2/2); ready for Connect'), 2)
        self.assertNotIn('Existing connection check completed successfully', self.device.logs)
        self.assertNotIn('Background connection check completed successfully', self.device.logs)

    def test_initially_disconnected_still_requires_two_off_proofs(self):
        self.device = RoundAndroid(connected=False)
        self.cycle = m.Cycle(self.device)
        w = self.device.inspect_window()
        self.cycle.prepare_foreground_round(w, 300)
        self.cycle.maybe_connect(w, 300, None)
        self.assertEqual(self.device.taps, [])
        self.clock.now += m.RETRY_QUIET
        self.cycle.prepare_foreground_round(w, 300)
        self.cycle.maybe_connect(w, 300, None)
        self.assertEqual(len(self.device.taps), 1)
        self.assertEqual(self.device.disconnect_commands, [])

    def test_unknown_disconnect_ack_is_consumed_and_observed_without_replay(self):
        self.device.disconnect_reply = RuntimeError('reply lost after input')
        self.assertEqual(self.cycle.run(300), 'connected')
        self.assertEqual(len(self.device.disconnect_commands), 1)
        self.assertEqual(len(self.device.taps), 1)
        self.assertIn('Foreground round: Disconnect result unconfirmed; observing without replay', self.device.logs)

    def test_undelivered_disconnect_times_out_without_replay_or_connect(self):
        self.device.deliver_disconnect = False
        self.device.disconnect_reply = RuntimeError('unknown result')
        with self.assertRaisesRegex(RuntimeError, 'Foreground round Disconnect did not settle'):
            self.cycle.run(300)
        self.assertEqual(len(self.device.disconnect_commands), 1)
        self.assertEqual(self.device.taps, [])

    def test_ambiguous_disabled_or_occluded_disconnect_is_never_sent(self):
        for change in ('ambiguous', 'disabled', 'occluded'):
            with self.subTest(change=change):
                w = self.device.inspect_window()
                if change == 'ambiguous':
                    w['controls'].append(dict(w['controls'][1]))
                elif change == 'disabled':
                    w['controls'][-1]['enabled'] = False
                else:
                    w['windows'].append(dict(w['windows'][0], window_id=99, window_layer=5))
                self.assertIsNone(self.cycle.visible_action(w, action='disconnect'))
        self.assertEqual(self.device.disconnect_commands, [])

    def test_changed_pid_or_route_blocks_disconnect(self):
        for change in ('pid', 'route'):
            with self.subTest(change=change):
                self.device = RoundAndroid()
                self.cycle = m.Cycle(self.device)
                w = self.device.inspect_window()
                record = self.cycle.check._read()
                if change == 'pid':
                    self.device.pid = '9999'
                else:
                    self.device.route_override = support.networks(owner=support.UID + 1)
                self.assertFalse(self.cycle.begin_round_disconnect(w, 300, '2417', record))
                self.assertEqual(self.device.disconnect_commands, [])

    def test_initial_disconnect_uses_atomic_focus_guard_without_replay(self):
        w = self.device.inspect_window()
        record = self.cycle.check._read()
        self.device.focus_token = 'bbbb'
        self.assertTrue(self.cycle.begin_round_disconnect(w, 300, '2417', record))
        self.assertEqual(self.device.disconnect_inputs, [])
        self.assertFalse(self.cycle.begin_round_disconnect(w, 300, '2417', record))
        self.assertEqual(len(self.device.disconnect_commands), 1)

    def test_fresh_initial_ui_does_not_spend_lease_on_external_focus_roundtrip(self):
        w = self.device.inspect_window()
        record = self.cycle.check._read()
        observe = self.cycle.observe
        def delayed_window():
            self.clock.now += 4.5
            fresh = observe()
            fresh['focus_observation']['elapsed_seconds'] = 4.5
            return fresh
        with patch.object(self.cycle, 'observe', side_effect=delayed_window), \
                patch.object(self.cycle, 'has_focus', side_effect=AssertionError('Use the atomic dispatch guard')):
            self.assertTrue(self.cycle.begin_round_disconnect(w, 300, '2417', record))
        self.assertEqual(len(self.device.disconnect_inputs), 1)

    def test_changed_pid_after_disconnect_cannot_authorize_connect(self):
        self.assertTrue(self.start_disconnect())
        self.device.pid = '9999'
        with self.assertRaisesRegex(RuntimeError, 'Foreground round process changed'):
            self.cycle.prepare_foreground_round(self.device.inspect_window(), 300)
        self.assertEqual(self.device.taps, [])

    def test_missing_foreign_or_still_live_vpn_blocks_off_confirmation(self):
        self.assertTrue(self.start_disconnect())
        for route in ('', support.networks(), support.networks(owner=support.UID + 1)):
            with self.subTest(route=route):
                self.device.route_override = route
                self.cycle.prepare_foreground_round(self.device.inspect_window(), 300)
                self.clock.now += m.RETRY_QUIET
                self.cycle.prepare_foreground_round(self.device.inspect_window(), 300)
                self.cycle.maybe_connect(self.device.inspect_window(), 300, None)
                self.assertFalse(self.cycle.round_ready)
                self.assertEqual(self.device.taps, [])

    def test_route_or_pid_change_after_off_proof_blocks_first_connect(self):
        for change in ('route', 'pid'):
            with self.subTest(change=change):
                self.device = RoundAndroid(connected=False)
                self.cycle = m.Cycle(self.device)
                w = self.device.inspect_window()
                self.cycle.prepare_foreground_round(w, 300)
                self.clock.now += m.RETRY_QUIET
                self.cycle.prepare_foreground_round(w, 300)
                if change == 'route':
                    self.device.route_override = support.networks()
                    self.cycle.maybe_connect(w, 300, None)
                else:
                    self.device.pid = '9999'
                    with self.assertRaisesRegex(RuntimeError, 'Foreground round process changed before Connect'):
                        self.cycle.maybe_connect(w, 300, None)
                self.assertEqual(self.device.taps, [])

    def test_original_deadline_and_three_connect_limit_are_preserved(self):
        record = self.cycle.check._read()
        self.assertFalse(self.cycle.begin_round_disconnect(self.device.inspect_window(), 100, '2417', record))
        self.assertEqual(self.device.disconnect_commands, [])
        self.cycle.round_ready = True
        self.cycle.connect_count = m.MAX_CONNECTS
        self.device.connected = False
        with self.assertRaisesRegex(RuntimeError, 'after connection attempts'):
            self.cycle.maybe_connect(self.device.inspect_window(), 300, None)
        self.assertEqual(self.device.taps, [])

    def test_slow_off_proof_cannot_finish_after_disconnect_phase_deadline(self):
        self.start_disconnect()
        self.cycle.round_disconnect_until = 5
        def late_identity(*args):
            self.clock.now = 6
        with patch.object(self.cycle, 'verify_action_identity', side_effect=late_identity):
            with self.assertRaisesRegex(RuntimeError, 'Foreground round Disconnect did not settle'):
                self.cycle.prepare_foreground_round(self.device.inspect_window(), 300)
        self.assertFalse(self.cycle.round_ready)
        self.assertEqual(self.device.taps, [])

    def test_route_race_during_retry_does_not_disable_future_bounded_retries(self):
        self.device.connected = False
        self.cycle.round_ready = True
        self.cycle.sent = True
        self.cycle.connect_count = 1
        self.cycle.check.permission_logged = True
        self.clock.now = 10
        w = self.device.inspect_window()
        prior = (self.cycle.visible_action(w, retry=True)[0], 0)
        with patch.object(m, 'no_vpn', side_effect=[True, False]):
            self.cycle.maybe_connect(w, 300, prior)
        self.assertTrue(self.cycle.round_ready)
        self.assertEqual(self.device.taps, [])
        self.cycle.maybe_connect(w, 300, prior)
        self.assertEqual(len(self.device.taps), 1)
        self.assertEqual(self.cycle.connect_count, 2)

    def test_recovery_keeps_consumed_disconnect_and_original_budgets(self):
        self.start_disconnect()
        self.cycle.connect_count = 2
        until = self.cycle.round_disconnect_until
        self.cycle.reopen(300)
        self.assertTrue(self.cycle.round_disconnect_sent)
        self.assertEqual(self.cycle.round_disconnect_until, until)
        self.assertEqual(self.cycle.connect_count, 2)
        self.assertEqual(self.cycle.deadline, 300)
        self.assertFalse(self.cycle.begin_round_disconnect(round_view(True), 300, '2417', support.networks()))
        self.assertEqual(len(self.device.disconnect_commands), 1)

    def test_known_reopen_requires_new_process_off_proofs_without_replaying_disconnect(self):
        self.start_disconnect()
        self.cycle.prepare_foreground_round(self.device.inspect_window(), 300)
        self.clock.now += m.RETRY_QUIET
        self.cycle.prepare_foreground_round(self.device.inspect_window(), 300)
        self.assertTrue(self.cycle.round_ready)
        self.cycle.reopen(300)
        self.device.pid = '9999'
        self.assertFalse(self.cycle.round_ready)
        self.assertIsNone(self.cycle.round_off_observation)
        self.cycle.maybe_connect(self.device.inspect_window(), 300, None)
        self.assertEqual(self.device.taps, [])
        self.cycle.prepare_foreground_round(self.device.inspect_window(), 300)
        self.clock.now += m.RETRY_QUIET
        self.cycle.prepare_foreground_round(self.device.inspect_window(), 300)
        self.cycle.maybe_connect(self.device.inspect_window(), 300, None)
        self.assertEqual(len(self.device.taps), 1)
        self.assertEqual(len(self.device.disconnect_commands), 1)
        self.assertEqual(self.cycle.deadline, 300)

    def test_ads_during_disconnect_settle_use_existing_handler_before_connect(self):
        self.device.ad_after_disconnect = True
        def dismiss(cycle, window, deadline):
            self.assertEqual(self.device.taps, [])
            self.assertFalse(cycle.round_ready)
            self.device.ad_pending = False
        with patch.object(m.Cycle, 'dismiss_overlay', dismiss):
            self.assertEqual(self.cycle.run(300), 'connected')
        self.assertEqual(len(self.device.taps), 1)

    def test_disconnect_ad_has_time_for_bounded_back_settle_and_off_proofs(self):
        self.device.ad_after_disconnect = True
        def late_dismiss(cycle, window, deadline):
            self.clock.now += m.AD_STALL_SECONDS + m.RECOVERY_SETTLE_SECONDS
            self.assertGreater(self.clock.now, 45)
            self.assertLess(self.clock.now, cycle.round_disconnect_until)
            self.device.ad_pending = False
        with patch.object(m.Cycle, 'dismiss_overlay', late_dismiss):
            self.assertEqual(self.cycle.run(300), 'connected')
        self.assertEqual(len(self.device.disconnect_commands), 1)
        self.assertEqual(len(self.device.taps), 1)
        self.assertIn('Foreground round: Disconnected and no VPN confirmed (2/2); ready for Connect', self.device.logs)
        self.assertLess(self.clock.now, self.cycle.deadline)

    def test_actual_flutter_disconnect_shape_selects_observed_inner_circle(self):
        cycle = object.__new__(m.Cycle)
        cycle.package = CAPTURE['package']
        cycle.main = CAPTURE['component']
        cycle.user = 'current'
        cycle.sent = False
        self.assertIsNone(cycle.visible_action(copy.deepcopy(CAPTURE), action='disconnect'))
        fresh = copy.deepcopy(CAPTURE)
        fresh['focus_observation']['elapsed_seconds'] = 0.5
        selected = cycle.visible_action(fresh, action='disconnect')
        self.assertIsNotNone(selected)
        self.assertEqual(selected[1]['bounds'], [339, 641, 1102, 1404])
        for scale in (0.5, 2):
            w = copy.deepcopy(fresh)
            for node in [*w['controls'], *w['windows']]:
                for key in ('bounds', 'window_bounds'):
                    if key in node:node[key] = [round(v * scale) for v in node[key]]
            self.assertIsNotNone(cycle.visible_action(w, action='disconnect'))

    def test_dispatch_time_android_guard_rejects_identity_pid_focus_and_geometry_changes(self):
        self.start_disconnect()
        command = shlex.split(self.device.disconnect_commands[0])
        body, args = command[6], command[7:]
        baseline = {'TEST_USER': '0', 'TEST_PATH': 'package:' + self.cycle.check.identity[0],
                    'TEST_ROW': f'package:{support.PACKAGE} versionCode:732 uid:{support.UID}',
                    'TEST_PID': '2417', 'TEST_FOCUS': f'mCurrentFocus=Window{{a22f u0 {support.MAIN}}}',
                    'TEST_FRAME': 'DisplayFrames w=1080 h=2400 r=0'}
        program = '''#!/bin/sh
case "${0##*/}" in
 am) printf '%s\\n' "$TEST_USER";;
 cmd) if [ "$2" = path ]; then printf '%s\\n' "$TEST_PATH"; else printf '%s\\n' "$TEST_ROW"; [ "${TEST_LIST_FAIL:-0}" = 0 ] || exit 1; fi;;
 pidof) if [ -f "$TEST_DUMP_MARK" ] && [ -n "$TEST_LATE_PID" ]; then printf '%s\\n' "$TEST_LATE_PID"; else printf '%s\\n' "$TEST_PID"; fi;;
 dumpsys) touch "$TEST_DUMP_MARK"; printf '%s\\n%s\\n' "$TEST_FOCUS" "$TEST_FRAME";;
 input) printf '%s\\n' "$*" >> "$TEST_INPUT";;
esac
'''
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ('am', 'cmd', 'pidof', 'dumpsys', 'input'):
                p = root / name;p.write_text(program);p.chmod(0o700)
            variants = ({}, {'TEST_USER': '10'}, {'TEST_PATH': 'package:/other.apk'},
                        {'TEST_ROW': 'package:org.foreign versionCode:732 uid:10123'},
                        {'TEST_PID': '2417 9999'}, {'TEST_PID': '9999'},
                        {'TEST_LIST_FAIL': '1'}, {'TEST_LATE_PID': '9999'},
                        {'TEST_FOCUS': 'mCurrentFocus=Window{bbbb u0 org.foreign/.Home}'},
                        {'TEST_FOCUS': baseline['TEST_FOCUS'] + '\n' + baseline['TEST_FOCUS']},
                        {'TEST_FRAME': 'DisplayFrames w=2400 h=1080 r=1'})
            for changed in variants:
                with self.subTest(changed=changed):
                    mark = root / 'input-log';mark.unlink(missing_ok=True)
                    dumped = root / 'dumped';dumped.unlink(missing_ok=True)
                    env = {**os.environ, **baseline, **changed, 'TEST_INPUT': str(mark),
                           'TEST_DUMP_MARK': str(dumped),
                           'PATH': str(root) + os.pathsep + os.environ['PATH']}
                    result = subprocess.run(['/bin/sh', '-c', body, *args], env=env,
                                            capture_output=True, text=True, timeout=3, check=True)
                    self.assertEqual(result.stdout.strip(), 'ROUND_DISCONNECT_SKIPPED' if changed else 'ROUND_DISCONNECT_SENT')
                    self.assertEqual(mark.exists(), not bool(changed))

    def test_short_component_spelling_remains_bound_to_the_resolved_main(self):
        self.cycle.main = support.PACKAGE + '/' + support.PACKAGE + '.Start'
        w = round_view(True)
        w['component'] = support.PACKAGE + '/.Start'
        w['focus_observation']['component'] = w['component']
        selected = self.cycle.visible_action(w, action='disconnect')
        self.assertIsNotNone(selected)
        self.cycle.guarded_round_disconnect(w, selected[1], '2417')
        command = shlex.split(self.device.disconnect_commands[-1])
        self.assertEqual(command[8], 'Window{a22f u0 ' + support.PACKAGE + '/.Start}')


class DisconnectConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock()
        self.enterContext(patch.object(m, 'time', self.clock))
        self.enterContext(patch.object(m, 'FOREGROUND_REPEAT_ROUNDS', True))
        self.device = ConfirmationAndroid(sheet_open=True)
        self.cycle = m.Cycle(self.device)
        self.cycle.deadline = 300

    def test_actual_stale_sheet_is_rejected_and_fresh_layout_is_exact(self):
        raw = copy.deepcopy(CONFIRMATION)
        cycle = object.__new__(m.Cycle)
        cycle.package, cycle.main, cycle.user = raw['package'], raw['component'], 'current'
        self.assertIsNone(cycle.round_disconnect_confirmation_target(raw))
        raw['focus_observation']['elapsed_seconds'] = 0.1
        target = cycle.round_disconnect_confirmation_target(raw)
        self.assertEqual(target[1]['bounds'], [70, 2637, 703, 2805])
        self.assertEqual(target[0][0], 'disconnect-confirmation')
        self.assertEqual(target[0][4], 25931)

    def test_confirmation_then_off_proofs_and_new_connect_completes_two_rounds(self):
        self.device.sheet_open = False
        for _ in range(2):
            self.assertEqual(m.Cycle(self.device).run(self.clock.now + 300), 'connected')
        self.assertEqual(len(self.device.disconnect_commands), 2)
        self.assertEqual(len(self.device.confirmation_commands), 2)
        self.assertEqual(len(self.device.taps), 2)
        self.assertEqual((self.device.home_calls, self.device.closed, self.device.opened), (0, 0, 0))

    def test_existing_owned_sheet_is_adopted_without_another_power_button_tap(self):
        self.assertEqual(self.cycle.run(300), 'connected')
        self.assertEqual(self.device.disconnect_commands, [])
        self.assertEqual(len(self.device.confirmation_commands), 1)
        self.assertEqual(len(self.device.taps), 1)
        self.assertEqual(self.device.opened, 0)
        self.assertIn('Foreground round: Resuming verified Disconnect confirmation', self.device.logs)

    def test_unknown_confirmation_reply_never_replays_even_after_reopen(self):
        self.device.confirmation_reply = RuntimeError('reply lost after dispatch')
        self.assertEqual(self.cycle.run(300), 'connected')
        self.assertEqual(len(self.device.confirmation_commands), 1)
        self.cycle.reopen(300)
        self.device.sheet_open = True
        self.cycle.confirm_round_disconnect(self.device.inspect_window(), 300)
        self.assertEqual(len(self.device.confirmation_commands), 1)

    def test_confirmation_without_delivery_times_out_once(self):
        self.device.deliver_confirmation = False
        self.device.confirmation_reply = RuntimeError('unconfirmed')
        with self.assertRaisesRegex(RuntimeError, 'Foreground round Disconnect did not settle'):
            self.cycle.run(300)
        self.assertEqual(len(self.device.confirmation_commands), 1)
        self.assertEqual(self.device.taps, [])

    def test_confirmation_target_follows_labels_when_buttons_are_mirrored(self):
        w = self.device.inspect_window()
        width = w['focus_observation']['geometry'][0]
        for c in w['controls']:
            l, t, r, b = c['bounds'];c['bounds'] = [width-r, t, width-l, b]
        selected = self.cycle.round_disconnect_confirmation_target(w)
        self.assertIsNotNone(selected)
        self.assertEqual(selected[1]['content_desc'], 'Disconnect')
        self.assertGreater(selected[1]['bounds'][0], width/2)

    def test_foreign_webview_ambiguous_disabled_and_occluded_sheets_are_rejected(self):
        for change in ('foreign', 'web', 'duplicate', 'disabled', 'overlay', 'wrong-title', 'display', 'window-id', 'root-control-id'):
            with self.subTest(change=change):
                w = self.device.inspect_window()
                button = next(c for c in w['controls'] if c.get('content_desc') == 'Disconnect'
                              and c['clickable'])
                if change == 'foreign':w['package'] = 'org.foreign'
                elif change == 'web':w['controls'].append(dict(button, class_name='android.webkit.WebView'))
                elif change == 'duplicate':w['controls'].append(dict(button))
                elif change == 'disabled':button['enabled'] = False
                elif change == 'overlay':w['windows'].append(dict(w['windows'][-1], window_layer=9))
                elif change == 'root-control-id':button['window_id'] = 99999
                elif change == 'wrong-title':
                    next(c for c in w['controls'] if c.get('content_desc') == 'Disconnect'
                         and not c['clickable'])['content_desc'] = 'Delete account'
                else:
                    for c in [*w['controls'], *w['windows']]:
                        if c.get('window_id') == 25931:
                            c['display_id' if change == 'display' else 'window_id'] = 1 if change == 'display' else -1
                self.assertIsNone(self.cycle.round_disconnect_confirmation_target(w))

    def test_changed_pid_or_route_before_confirmation_blocks_input(self):
        for change in ('pid', 'route'):
            with self.subTest(change=change):
                self.device = ConfirmationAndroid(sheet_open=True)
                self.cycle = m.Cycle(self.device)
                first = self.device.inspect_window()
                if change == 'pid':self.cycle.round_disconnect_pid = '9999'
                else:self.device.route_override = support.networks(owner=support.UID + 1)
                self.assertFalse(self.cycle.confirm_round_disconnect(first, 300))
                self.assertEqual(self.device.confirmation_commands, [])

    def test_connection_local_window_id_change_keeps_semantic_binding(self):
        first = self.device.inspect_window()
        for c in [*self.device.sheet['controls'], *self.device.sheet['windows']]:
            if c.get('window_id') == 25931:c['window_id'] = 99999
        self.assertTrue(self.cycle.confirm_round_disconnect(first, 300))
        self.assertEqual(len(self.device.confirmation_commands), 1)
        self.assertEqual(self.cycle.round_disconnect_confirm_key[4], 99999)

    def test_confirmation_cannot_inject_after_deadline_or_under_wrong_focus(self):
        w = self.device.inspect_window()
        self.clock.now = 290
        self.assertFalse(self.cycle.confirm_round_disconnect(w, 300))
        self.clock.now = 0
        self.device.focus_token = 'bbbb'
        self.assertTrue(self.cycle.confirm_round_disconnect(w, 300))
        self.assertEqual(len(self.device.confirmation_commands), 1)
        self.assertEqual(self.device.confirmation_inputs, [])
        self.assertTrue(self.cycle.round_disconnect_confirm_sent)

    def test_atomic_guard_rejects_pid_change_after_final_ui_without_replay(self):
        observe = self.cycle.observe
        def changed_pid():
            w = observe()
            self.device.pid = '9999'
            return w
        with patch.object(self.cycle, 'observe', side_effect=changed_pid):
            self.assertTrue(self.cycle.confirm_round_disconnect(self.device.inspect_window(), 300))
        self.assertEqual(self.device.confirmation_inputs, [])
        self.cycle.confirm_round_disconnect(self.device.inspect_window(), 300)
        self.assertEqual(len(self.device.confirmation_commands), 1)

    def test_confirmation_requires_two_full_route_proofs_before_fresh_sheet(self):
        record = self.cycle.check._read()
        with patch.object(self.cycle.check, '_read', side_effect=[record, None]):
            self.assertFalse(self.cycle.confirm_round_disconnect(self.device.inspect_window(), 300))
        self.assertEqual(self.device.confirmation_commands, [])
        self.assertFalse(self.cycle.round_disconnect_confirm_sent)

    def test_slow_full_proofs_do_not_consume_the_final_ui_lease(self):
        read = self.cycle.check._read
        observe = self.cycle.observe
        def slow_read():
            self.clock.now += 2
            return read()
        def timed_window():
            self.clock.now += 4.4
            w = observe()
            w['focus_observation']['elapsed_seconds'] = 4.4
            return w
        with patch.object(self.cycle.check, '_read', side_effect=slow_read) as reads, \
                patch.object(self.cycle, 'observe', side_effect=timed_window):
            self.assertTrue(self.cycle.confirm_round_disconnect(self.device.inspect_window(), 300))
        self.assertEqual(reads.call_count, 2)
        self.assertEqual(len(self.device.confirmation_commands), 1)

    def test_route_lost_after_final_ui_still_blocks_confirmation(self):
        observe = self.cycle.observe
        def changed_route():
            w = observe()
            self.device.route_override = support.networks(owner=support.UID + 1)
            return w
        with patch.object(self.cycle, 'observe', side_effect=changed_route):
            self.assertFalse(self.cycle.confirm_round_disconnect(self.device.inspect_window(), 300))
        self.assertEqual(self.device.confirmation_commands, [])
        self.assertFalse(self.cycle.round_disconnect_confirm_sent)

    def test_ticking_duration_does_not_change_confirmation_fingerprint(self):
        first = self.device.inspect_window()
        old = self.cycle.round_disconnect_confirmation_target(first)
        timer = next(c for c in self.device.sheet['controls'] if c.get('content_desc') == '00:42:00')
        timer['content_desc'] = '00:42:01'
        fresh = self.cycle.round_disconnect_confirmation_target(self.device.inspect_window())
        self.assertEqual(old[0], fresh[0])
        self.assertTrue(self.cycle.confirm_round_disconnect(first, 300))
        self.assertEqual(len(self.device.confirmation_commands), 1)

    def test_slow_confirmation_read_cannot_cross_original_phase_deadline(self):
        self.cycle.round_disconnect_sent = True
        self.cycle.round_disconnect_pid = '2417'
        self.cycle.round_disconnect_until = 10
        record = self.cycle.check._read()
        def delayed_route():
            self.clock.now = 11
            return record
        with patch.object(self.cycle.check, '_read', side_effect=delayed_route):
            with self.assertRaisesRegex(RuntimeError, 'Foreground round Disconnect did not settle'):
                self.cycle.confirm_round_disconnect(self.device.inspect_window(), 300)
        self.assertFalse(self.cycle.round_disconnect_confirm_sent)
        self.assertEqual(self.device.confirmation_commands, [])


if __name__ == '__main__':
    unittest.main()
