"""Bounded, owner-specific recovery for assigned-app and Play Store ANRs."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

import test_assigned_vpn_connection as support

m = support.vpn
PACKAGE = support.PACKAGE


class Device:
    def __init__(self):
        self.closed = 0
        self.store_stops = 0
        self.error = None
        self.on_stop = lambda: None
        self.stop_reply = 'ANR_STOPPED'
        self.commands = []

    def app_package(self):
        return PACKAGE

    def app_tap(self, resource):
        raise AssertionError('ANR recovery must not use an unbound resource tap')

    def app_close(self):
        self.closed += 1
        if self.error:
            raise self.error
        return True

    def adb(self, args, timeout=None):
        assert args[0] == 'shell'
        command = shlex.split(args[1])
        assert command[:6] == ['timeout', '-s', 'KILL', '5', 'sh', '-c']
        assert command[7:] == ['xenoid-store-anr',
                               'Window{abc u0 Application Not Responding: com.android.vending}', '5678']
        assert 'am force-stop --user 0 com.android.vending' in command[6]
        self.commands.append(command)
        self.store_stops += 1
        self.on_stop()
        if self.error:
            raise self.error
        return self.stop_reply


class AnrRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock()
        self.enterContext(patch.object(m, 'time', self.clock))
        self.device = Device()
        self.identity = ('/data/app/test/base.apk', 10123, '42')
        self.current_identity = self.identity
        self.pid = '1234'
        self.store_pid = '5678'
        self.focus = f'mCurrentFocus=Window{{abc u0 Application Not Responding: {PACKAGE}}}'
        self.logs = []
        self.reopened = []
        self.check = types.SimpleNamespace(identity=self.identity, previous=('old', 0), next_read=7)
        self.check._identity = lambda: self.current_identity
        self.check._shell = self.shell
        self.cycle = types.SimpleNamespace(
            package=PACKAGE, device=self.device, check=self.check, attempt=None,
            read_focus=lambda stage: self.focus, log=self.logs.append,
            reopen=self.reopened.append, connect_count=0, retry_observation=('old', 0))
        self.enterContext(patch.object(m, 'AssignedVpnCheck', lambda cycle: self.check))

    def shell(self, *args):
        if args == ('pidof', PACKAGE):
            return self.pid
        if args == ('pidof', m.ANR_STORE):
            return self.store_pid
        raise AssertionError(args)

    def recover(self, deadline=100):
        return m.recover_anr(self.cycle, deadline)

    def test_exact_owned_anr_restarts_without_hierarchy_or_wait_tap(self):
        self.cycle.observe = lambda: self.fail('Owned ANR needs no hierarchy selector')
        self.assertTrue(self.recover())
        self.assertEqual(self.device.closed, 1)
        self.assertEqual(self.reopened, [100])
        self.assertIsNone(self.check.previous)
        self.assertIsNone(self.cycle.retry_observation)
        self.assertEqual(self.check.next_read, float('-inf'))
        self.assertGreaterEqual(self.clock.now, 3)

    def test_restart_is_consumed_before_unknown_ack_and_never_replayed(self):
        self.device.error = RuntimeError('reply missing')
        with self.assertRaises(RuntimeError):
            self.recover()
        self.device.error = None
        self.assertFalse(self.recover())
        self.assertEqual(self.device.closed, 1)

    def test_active_assigned_tunnel_does_not_make_anr_permanent(self):
        self.assertTrue(self.recover())
        self.assertEqual(self.device.closed, 1)

    def test_reopened_attempt_cannot_restart_again(self):
        self.cycle.reopened = True
        self.assertFalse(self.recover())
        self.assertEqual(self.device.closed, 0)

    def test_other_package_anr_is_not_eligible(self):
        self.focus = self.focus.replace(PACKAGE, 'org.unrelated')
        self.assertFalse(self.recover())
        self.assertEqual(self.device.closed, 0)

    def test_changed_identity_blocks_all_actions(self):
        other = types.SimpleNamespace(identity=('different', 10124, '1'))
        with patch.object(m, 'AssignedVpnCheck', return_value=other):
            self.assertFalse(self.recover())
        self.assertEqual(self.device.closed, 0)

    def test_connection_attempt_pid_must_match(self):
        self.cycle.attempt = ('9999', 1000)
        self.assertFalse(self.recover())
        self.assertEqual(self.device.closed, 0)

    def test_new_focus_or_identity_during_quiet_period_blocks_restart(self):
        for changed in ('focus', 'identity', 'pid'):
            with self.subTest(changed=changed):
                self.setUp()
                def sleep(seconds):
                    self.clock.now += seconds
                    if changed == 'focus':
                        self.focus = f'mCurrentFocus=Window{{def u0 {PACKAGE}/{PACKAGE}.Home}}'
                    elif changed == 'identity':
                        self.current_identity = ('changed', 10124, '1')
                    else:
                        self.pid = '9012'
                self.clock.sleep = sleep
                self.assertFalse(self.recover())
                self.assertEqual(self.device.closed, 0)

    def test_insufficient_original_budget_never_restarts(self):
        self.assertFalse(self.recover(deadline=m.RETRY_RESERVE + 3))
        self.assertEqual(self.device.closed, 0)

    def test_observed_permission_underlay_does_not_hide_owned_anr(self):
        self.focus += ('\nmFocusedApp=ActivityRecord{c123 u0 '
                       'com.android.permissioncontroller/.permission.ui.GrantPermissionsActivity t22}')
        self.assertIsNone(m._anr_focus(self.focus, PACKAGE))
        self.assertTrue(self.recover())
        self.assertEqual(self.device.closed, 1)

    def test_observed_store_underlay_does_not_trap_startup_anr(self):
        self.focus += ('\nmFocusedApp=ActivityRecord{259134719 u0 '
                       'com.android.vending/com.google.android.finsky.unauthenticated.activity.UnauthenticatedMainActivity t1601}')
        self.assertIsNone(m._anr_focus(self.focus, PACKAGE))
        self.assertTrue(self.recover())
        self.assertEqual(self.device.closed, 1)

    def test_unknown_store_activity_or_user_cannot_authorize_anr_restart(self):
        for owner in ('com.android.vending/.Unknown',
                      'com.android.vending/com.google.android.finsky.unauthenticated.activity.UnauthenticatedMainActivity'):
            for user in (10,0):
                if user==0 and owner.endswith('UnauthenticatedMainActivity'):continue
                self.focus = (f'mCurrentFocus=Window{{abc u0 Application Not Responding: {PACKAGE}}}\n'
                              f'mFocusedApp=ActivityRecord{{123 u{user} {owner} t44}}')
                self.assertFalse(self.recover())
        self.assertEqual(self.device.closed,0)

    def test_crash_guard_routes_observed_owned_anr_to_recovery(self):
        self.focus += ('\nmFocusedApp=ActivityRecord{c123 u0 '
                       'com.android.permissioncontroller/.permission.ui.GrantPermissionsActivity t22}')
        self.cycle.deadline = 100
        with self.assertRaises(m.ResumeObservation):
            m.Cycle.check_target_crash(self.cycle)
        self.assertEqual(self.device.closed, 1)

    def test_unrelated_or_wrong_user_underlay_never_authorizes_owned_restart(self):
        current = self.focus
        for component in ('org.foreign/.Home', 'com.android.permissioncontroller/.Other'):
            with self.subTest(component=component):
                self.focus = current + f'\nmFocusedApp=ActivityRecord{{c123 u0 {component} t22}}'
                self.assertFalse(self.recover())
        self.focus = current + ('\nmFocusedApp=ActivityRecord{c123 u10 '
                                'com.android.permissioncontroller/.permission.ui.GrantPermissionsActivity t22}')
        self.assertFalse(self.recover())
        self.assertEqual(self.device.closed, 0)

    def store_focus(self):
        self.focus = (f'mCurrentFocus=Window{{abc u0 {m.ANR_PREFIX}{m.ANR_STORE}}}\n'
                      f'mFocusedApp=ActivityRecord{{def u0 {m.ANR_STORE}/'
                      'com.google.android.finsky.unauthenticated.activity.UnauthenticatedMainActivity t922}')

    def clear_dialog(self):
        self.focus = f'mCurrentFocus=Window{{def u0 {PACKAGE}/{PACKAGE}.Home}}'

    def recover_store(self, deadline=100):
        return m.recover_store_anr(self.cycle, deadline)

    def test_store_stop_preserves_assigned_process_and_budgets(self):
        self.store_focus()
        self.device.on_stop = self.clear_dialog
        self.cycle.connect_count = m.MAX_CONNECTS
        self.assertTrue(self.recover_store())
        self.assertEqual((self.device.store_stops, self.device.closed), (1, 0))
        self.assertEqual(self.reopened, [100])
        self.assertEqual(self.cycle.connect_count, m.MAX_CONNECTS)
        self.assertIsNone(self.check.previous)
        self.assertIsNone(self.cycle.retry_observation)
        self.assertFalse(self.recover_store())
        self.assertEqual(self.device.store_stops, 1)

    def test_unknown_store_stop_ack_is_observed_without_replay(self):
        self.store_focus()
        self.device.on_stop = self.clear_dialog
        self.device.error = RuntimeError('reply missing after dispatch')
        self.assertTrue(self.recover_store())
        self.assertEqual((self.device.store_stops, self.device.closed), (1, 0))
        self.assertEqual(self.reopened, [100])

    def test_persistent_store_anr_is_bounded_even_with_unknown_ack(self):
        self.store_focus()
        self.device.error = RuntimeError('reply missing')
        self.assertFalse(self.recover_store())
        self.assertEqual(self.clock.now, 1 + m.RECOVERY_SETTLE_SECONDS)
        self.device.error = None
        self.assertFalse(self.recover_store())
        self.assertEqual((self.device.store_stops, self.device.closed), (1, 0))
        self.assertEqual(self.reopened, [])

    def test_store_recovery_does_not_require_unbound_hierarchy_control(self):
        self.store_focus()
        self.cycle.observe = lambda: self.fail('Store recovery must not select an unbound UI resource')
        self.device.on_stop = self.clear_dialog
        self.assertTrue(self.recover_store())
        self.assertEqual((self.device.store_stops, self.device.closed), (1, 0))

    def test_store_wrong_owner_pid_or_budget_blocks_dispatch(self):
        for change in ('foreign', 'pid', 'budget'):
            with self.subTest(change=change):
                self.store_focus()
                self.store_pid = '5678'
                deadline = 100
                if change == 'foreign':
                    self.focus = self.focus.replace(m.ANR_STORE, 'org.unrelated')
                elif change == 'pid':
                    self.store_pid = '5678 9012'
                else:
                    deadline = m.RETRY_RESERVE + m.RECOVERY_SETTLE_SECONDS
                self.assertFalse(self.recover_store(deadline=deadline))
        self.assertEqual((self.device.store_stops, self.device.closed), (0, 0))

    def test_store_process_change_during_quiet_period_blocks_dispatch(self):
        self.store_focus()
        def changed(seconds):
            self.clock.now += seconds
            self.store_pid = '9012'
        self.clock.sleep = changed
        self.assertFalse(self.recover_store())
        self.assertEqual(self.device.store_stops, 0)

    def test_final_guard_skip_is_not_replayed(self):
        self.store_focus()
        self.device.stop_reply = 'ANR_SKIPPED'
        self.assertFalse(self.recover_store())
        self.assertFalse(self.recover_store())
        self.assertEqual(self.device.store_stops, 1)
        self.assertEqual(self.reopened, [])

    def test_unreadable_post_stop_focus_does_not_claim_recovery(self):
        self.store_focus()
        self.device.on_stop = lambda: setattr(self, 'focus', 'mCurrentFocus=null')
        self.assertFalse(self.recover_store())
        self.assertEqual(self.reopened, [])

    def test_changed_assigned_process_after_store_stop_blocks_reopen(self):
        self.store_focus()
        def changed():
            self.clear_dialog()
            self.pid = '9012'
        self.device.on_stop = changed
        self.assertFalse(self.recover_store())
        self.assertEqual(self.reopened, [])


class GuardedStoreCommandTests(unittest.TestCase):
    def test_live_shell_guard_rejects_changed_focus_pid_user_and_multiple_windows(self):
        device = Device()
        cycle = types.SimpleNamespace(device=device)
        self.assertEqual(m.guarded_store_anr_stop(cycle, 'abc', '5678'), 'ANR_STOPPED')
        body, *arguments = device.commands[0][6:]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            scripts = {
                'am': '#!/bin/sh\nif [ "$1" = get-current-user ]; then printf "%s\\n" "$TEST_USER"; '
                      'else printf "%s\\n" "$*" >> "$TEST_ACTIONS"; fi\n',
                'pidof': '#!/bin/sh\nprintf "%s\\n" "$TEST_PID"\n',
                'dumpsys': '#!/bin/sh\nprintf "%s\\n" "$TEST_FOCUS"\n',
            }
            for name, source in scripts.items():
                path = directory / name
                path.write_text(source)
                path.chmod(0o755)
            expected = 'Window{abc u0 Application Not Responding: com.android.vending}'
            for change in ('none', 'user', 'pid', 'focus', 'multiple'):
                with self.subTest(change=change):
                    actions = directory / 'actions'
                    actions.unlink(missing_ok=True)
                    env = dict(os.environ, PATH=str(directory) + os.pathsep + os.environ['PATH'],
                               TEST_USER='10' if change == 'user' else '0',
                               TEST_PID='9012' if change == 'pid' else '5678', TEST_ACTIONS=str(actions),
                               TEST_FOCUS='mCurrentFocus=' + (expected.replace('vending', 'other') if change == 'focus'
                                          else expected) + ('\nmCurrentFocus=' + expected if change == 'multiple' else ''))
                    result = subprocess.run(['/bin/sh', '-c', body, *arguments], env=env,
                                            capture_output=True, text=True, timeout=3, check=True)
                    self.assertEqual(result.stdout.strip(), 'ANR_STOPPED' if change == 'none' else 'ANR_SKIPPED')
                    self.assertEqual(actions.read_text().strip() if actions.exists() else '',
                                     'force-stop --user 0 com.android.vending' if change == 'none' else '')

    def test_invalid_identity_is_rejected_before_command_construction(self):
        device = Device()
        cycle = types.SimpleNamespace(device=device)
        for token, pid in (('abc;bad', '5678'), ('abc', '5678 9012'), ('abc', '0')):
            with self.subTest(token=token, pid=pid):
                with self.assertRaises(RuntimeError):
                    m.guarded_store_anr_stop(cycle, token, pid)
        self.assertEqual(device.store_stops, 0)


if __name__ == '__main__':
    unittest.main()
