"""Recover the observed unroutable permission task without touching the ad behind it."""
import copy
import json
from pathlib import Path
import re
import types
import unittest

import test_assigned_vpn_continue as support

m = support.m
FILES = sorted((Path(__file__).parent / 'fixtures/permission_windows').glob('detached-permission-over-ad*.json'))
FIXTURE = json.loads(FILES[0].read_text())


def match(v):
    return m.detached_notice(v['focus'], v['inputs'], v['activities'], v['uid'], v['package'], v['main'])


class DetachedParserTests(unittest.TestCase):
    def test_three_real_permission_over_ad_captures_match(self):
        self.assertEqual(len(FILES), 3)
        for path in FILES:
            v = json.loads(path.read_text())
            with self.subTest(path=path.name):
                result = match(v)
                self.assertIsNotNone(result)
                self.assertIn('/com.google.android.gms.ads.AdActivity ', result[3])
                self.assertEqual(v['window']['controls'], [])
                self.assertEqual(v['window']['focus_observation']['hierarchy_state'], 'partial_application_window_missing')

    def test_existing_direct_main_parent_remains_supported(self):
        v = copy.deepcopy(FIXTURE)
        v['activities'] = re.sub(r'(?ms)^    \* Hist  #1:.*?(?=^    \* Hist  #0:)', '', v['activities'])
        result = match(v)
        self.assertIsNotNone(result)
        self.assertIsNone(result[3])

    def test_foreign_requester_or_foreign_intermediate_ad_is_rejected(self):
        for occurrence in (1, 2):
            v = copy.deepcopy(FIXTURE)
            target = f"launchedFromUid={v['uid']} launchedFromPackage={v['package']}"
            hit = list(re.finditer(re.escape(target), v['activities']))[occurrence - 1]
            v['activities'] = (v['activities'][:hit.start()] + target.replace(v['package'], 'org.other')
                               + v['activities'][hit.end():])
            self.assertIsNone(match(v))

    def test_result_receiver_must_be_present_same_task_main(self):
        for mutation in ('wrong-task', 'missing-main', 'wrong-user'):
            v = copy.deepcopy(FIXTURE)
            if mutation == 'wrong-task':
                v['activities'] = re.sub(r'(resultTo=ActivityRecord\{[^\n]* )t\d+}', r'\1t9999}', v['activities'])
            elif mutation == 'missing-main':
                v['activities'] = re.sub(r'(?ms)^    \* Hist  #0:.*', '', v['activities'])
            else:
                v['activities'] = re.sub(r'(resultTo=ActivityRecord\{[a-f0-9]+ )u0 ', r'\1u10 ', v['activities'])
            self.assertIsNone(match(v), mutation)

    def test_unknown_activity_between_permission_and_main_is_rejected(self):
        v = copy.deepcopy(FIXTURE)
        v['activities'] = v['activities'].replace('com.google.android.gms.ads.AdActivity', 'org.other.UnrelatedActivity')
        self.assertIsNone(match(v))

    def test_real_input_window_or_wrong_focused_request_is_not_a_phantom(self):
        for mutation in ('routable', 'token', 'user', 'action'):
            v = copy.deepcopy(FIXTURE)
            if mutation == 'routable':
                v['inputs'] = v['inputs'].replace('FocusedWindows: <none>', 'FocusedWindows: displayId=0, name=permission')
            elif mutation == 'token':
                v['inputs'] = v['inputs'].replace(match(v)[0], 'deadbeef')
            elif mutation == 'user':
                v['focus'] = v['focus'].replace(' u0 ', ' u10 ')
            else:
                v['activities'] = v['activities'].replace('action.REQUEST_PERMISSIONS', 'action.VIEW')
            self.assertIsNone(match(v), mutation)

    def test_only_live_dispatcher_is_used_when_historical_anr_is_appended(self):
        v = json.loads((FILES[0].parent / 'detached-permission-over-ad.json').read_text())
        self.assertIn('Input Dispatcher State at time of last ANR:', v['inputs'])
        self.assertIsNotNone(match(v))
        history = v['inputs'].partition('Input Dispatcher State at time of last ANR:')[2]
        v['inputs'] = 'Input Dispatcher State at time of last ANR:' + history
        self.assertIsNone(match(v))

    def test_ambiguous_disabled_or_frozen_live_dispatcher_is_rejected(self):
        for mutation in ('duplicate', 'disabled', 'frozen', 'display'):
            v = copy.deepcopy(FIXTURE)
            if mutation == 'duplicate':
                v['inputs'] += '\nInput Dispatcher State:\n' + v['inputs']
            elif mutation == 'disabled':
                v['inputs'] = v['inputs'].replace('DispatchEnabled: true', 'DispatchEnabled: false')
            elif mutation == 'frozen':
                v['inputs'] = v['inputs'].replace('DispatchFrozen: false', 'DispatchFrozen: true')
            else:
                v['inputs'] = v['inputs'].replace('FocusedDisplayId: 0', 'FocusedDisplayId: 1')
            self.assertIsNone(match(v), mutation)


class Device:
    def __init__(self):
        self.closed = self.opened = 0
        self.close_error = None
        self.logs = []

    def log(self, message):
        self.logs.append(message)

    def app_close(self):
        self.closed += 1
        if self.close_error:
            raise self.close_error
        return True

    def app_open(self):
        self.opened += 1

    def back(self):
        raise AssertionError('No Back may be routed to a phantom permission window')

    def tap(self, *args):
        raise AssertionError('No ad or permission coordinates may be guessed')


class DetachedRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock()
        self.enterContext(support.patch.object(m, 'time', self.clock))
        self.v = copy.deepcopy(FIXTURE)
        self.device = Device()
        self.cycle = object.__new__(m.Cycle)
        for key, value in dict(device=self.device, package=self.v['package'], main=self.v['main'],
                               vpn_setup=True, notice_refreshed=False, notice_home_at=float('-inf'),
                               notice_missing=None, reopened=False, sent=True, connect_count=1,
                               vpn_pending=False, vpn_consent_focus=None, notice_back_sent=set(),
                               retry_observation=None, pending_return=None, last_action=float('-inf'),
                               hint=None).items():
            setattr(self.cycle, key, value)
        identity = (0, self.v['uid'], 45)
        self.cycle.check = types.SimpleNamespace(identity=identity, _identity=lambda: identity,
                                                _shell=self.shell, previous=None)
        self.pids = []
        self.shell_calls = []
        self.focus_ok = True
        self.cycle.read_focus = lambda *a: self.v['focus']
        self.cycle.has_focus = lambda *a, **k: self.focus_ok
        self.cycle.verify_action_identity = lambda *a: None
        self.cycle.observe = lambda: copy.deepcopy(self.v['window'])
        self.cycle.launcher_token = lambda w: None
        self.reopens = []
        self.cycle.reopen = lambda deadline: self.reopens.append(deadline)

    def shell(self, *args):
        self.shell_calls.append(args)
        if args == ('dumpsys', 'activity', '-a', 'activities'):
            return self.v['activities']
        if args == ('dumpsys', 'input'):
            return self.v['inputs']
        if args == ('pidof', self.v['package']):
            return self.pids.pop(0) if self.pids else '1234'
        if args == ('dumpsys', 'connectivity'):
            return 'network snapshot'
        if args[:3] == ('cmd', 'package', 'resolve-activity'):
            return m.LAUNCHER
        if args[:2] == ('am', 'start'):
            return 'ok'
        raise AssertionError(args)

    def prime(self):
        self.assertTrue(self.cycle.refresh_detached_notice(self.v['window'], 200))
        self.assertEqual(self.device.closed, 0)
        self.clock.now = 21

    def test_stable_phantom_with_owned_ad_restarts_only_assigned_app(self):
        self.prime()
        with self.assertRaises(m.ResumeObservation):
            self.cycle.refresh_detached_notice(self.v['window'], 200)
        self.assertEqual((self.device.closed, self.reopens), (1, [200]))
        self.assertTrue(self.cycle.reopened)
        self.assertEqual(self.cycle.connect_count, 1)

    def test_real_permission_or_foreign_request_is_not_restarted(self):
        for variant in ('routable', 'foreign'):
            self.cycle.notice_missing = None
            old = copy.deepcopy(self.v)
            if variant == 'routable':
                self.v['inputs'] = self.v['inputs'].replace('FocusedWindows: <none>', 'FocusedWindows: permission')
            else:
                self.v['activities'] = self.v['activities'].replace('launchedFromPackage=org.example.vpn', 'launchedFromPackage=org.other')
            self.assertFalse(self.cycle.refresh_detached_notice(self.v['window'], 200))
            self.assertEqual(self.device.closed, 0)
            self.v = old

    def test_unknown_close_outcome_is_not_replayed(self):
        self.prime()
        self.device.close_error = RuntimeError('close acknowledgement lost')
        with self.assertRaisesRegex(RuntimeError, 'acknowledgement lost'):
            self.cycle.refresh_detached_notice(self.v['window'], 200)
        self.device.close_error = None
        with self.assertRaisesRegex(RuntimeError, 'remained after app recovery'):
            self.cycle.refresh_detached_notice(self.v['window'], 200)
        self.assertEqual(self.device.closed, 1)
        self.assertFalse(self.reopens)

    def test_unknown_reopen_outcome_is_not_replayed(self):
        self.prime()
        def reopen(deadline):
            self.reopens.append(deadline)
            raise RuntimeError('open acknowledgement lost')
        self.cycle.reopen = reopen
        with self.assertRaisesRegex(RuntimeError, 'open acknowledgement lost'):
            self.cycle.refresh_detached_notice(self.v['window'], 200)
        with self.assertRaisesRegex(RuntimeError, 'remained after app recovery'):
            self.cycle.refresh_detached_notice(self.v['window'], 200)
        self.assertEqual(self.device.closed, 1)
        self.assertEqual(self.reopens, [200])

    def test_pid_identity_or_focus_change_prevents_close(self):
        for variant in ('pid', 'identity', 'focus'):
            self.prime()
            if variant == 'pid':
                self.pids = ['1234', '5678']
            elif variant == 'identity':
                self.cycle.check._identity = lambda: (0, 99999, 45)
            else:
                self.focus_ok = False
            self.assertTrue(self.cycle.refresh_detached_notice(self.v['window'], 200))
            self.assertEqual(self.device.closed, 0)
            self.cycle.notice_missing = None
            self.clock.now = 0
            self.cycle.check._identity = lambda: self.cycle.check.identity
            self.focus_ok = True

    def test_no_headroom_or_connection_budget_prevents_restart(self):
        self.prime()
        self.cycle.connect_count = m.MAX_CONNECTS
        self.assertTrue(self.cycle.refresh_detached_notice(self.v['window'], 200))
        self.cycle.connect_count = 1
        self.assertTrue(self.cycle.refresh_detached_notice(self.v['window'], 50))
        self.assertEqual(self.device.closed, 0)

    def test_home_is_once_then_persistent_phantom_escalates_to_owned_restart(self):
        self.cycle.sent = False; self.cycle.connect_count = 0
        self.enterContext(support.patch.object(m, 'no_vpn', return_value=True))
        self.prime()
        self.assertTrue(self.cycle.refresh_detached_notice(self.v['window'], 200))
        self.assertEqual(sum(call[:2] == ('am', 'start') for call in self.shell_calls), 1)
        self.assertEqual(self.device.closed, 0)
        self.clock.now += 11
        with self.assertRaises(m.ResumeObservation):
            self.cycle.refresh_detached_notice(self.v['window'], 200)
        self.assertEqual(sum(call[:2] == ('am', 'start') for call in self.shell_calls), 1)
        self.assertEqual(self.device.closed, 1)

    def test_phantom_check_precedes_even_a_stale_notification_label(self):
        w = copy.deepcopy(self.v['window'])
        w['controls'] = [{'text': 'Allow notifications?', 'enabled': True, 'bounds': [1, 1, 10, 10]}]
        self.cycle.missing_ad_key = lambda w: None
        self.cycle.ad_focus_key = lambda w: None
        self.cycle.leave_notice = lambda *a: self.fail('Must not send Back to NO_WINDOW')
        self.cycle.process(w, 200)
        self.assertIsNotNone(self.cycle.notice_missing)
        self.clock.now = 21
        with self.assertRaises(m.ResumeObservation):
            self.cycle.process(w, 200)
        self.assertEqual(self.device.closed, 1)


if __name__ == '__main__':
    unittest.main()
