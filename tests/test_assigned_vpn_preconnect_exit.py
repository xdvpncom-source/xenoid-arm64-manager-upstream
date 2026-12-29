"""A dead requested launch is a retryable failure, never an extra restart."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_assigned_vpn_connection as support
from test_assigned_vpn_background import launcher
from test_assigned_vpn_continuous import view

m = support.vpn
NO_VPN = support.networks(owner=1000).replace('VPN', 'WIFI').replace('tun0', 'wlan0')


def scope_fixture(package=support.PACKAGE, main=support.MAIN, uid=support.UID,
                  path=None, version='732'):
    path = path or '/data/app/~~Kk==/' + package + '-1==/base.apk'
    info = ('priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false\n'
            'ActivityInfo:\n  name=' + main.partition('/')[2] + '\n  packageName=' + package + '\n'
            '  taskAffinity=null targetActivity=null persistableMode=PERSIST_ROOT_ONLY\n'
            '  launchMode=LAUNCH_SINGLE_TOP\n  ApplicationInfo:\n    packageName=' + package + '\n'
            '    taskAffinity=' + package + '\n    uid=' + str(uid) + '\n    sourceDir=' + path + '\n'
            '    enabled=true versionCode=' + version + '\n')
    recents = ('ACTIVITY MANAGER RECENT TASKS (dumpsys activity recents)\n  Recent tasks:\n'
               '  * Recent #1: Task{abc #380 type=standard I=' + main + '}\n'
               '    userId=0 effectiveUid=u0a' + str(uid - 10000) + '\n'
               '    intent={flg=0x10000000 cmp=' + main + '}\n    mActivityComponent=' + main + '\n'
               '    Activities=[]\n    taskId=380 rootTaskId=380\n'
               '  Visible recent tasks (most recent first):\n')
    activities = ('ACTIVITY MANAGER ACTIVITIES (dumpsys activity activities)\n'
                  'Display #0 (activities from top to bottom):\n'
                  '  * Task{def #301 type=home I=' + m.LAUNCHER + ' U=0}\n'
                  '    * Hist #0: ActivityRecord{aaa u0 ' + m.LAUNCHER + ' t301}\n'
                  '  mCurTaskIdForUser={0=380}\n  VisibleActivityProcess:[ ProcessRecord{aaa 123:com.android.launcher3/u0a63}]\n')
    return info, recents, activities


class DisappearedAndroid(support.Android):
    def __init__(self):
        super().__init__()
        self.before = launcher()
        self.after = self.before
        self.focus = m.LAUNCHER
        self.routes = [NO_VPN]
        self.absence_replies = ['XENOID_PID_ABSENT']
        self.absence_commands = []
        self.default_home = m.LAUNCHER
        self.fresh_commands = []
        self.fresh_reply = 'FRESH_TASK_REQUESTED'
        self.on_fresh = lambda: None
        self.backs = 0
        self.scope_info, self.scope_recents, self.scope_activities = scope_fixture()

    def back(self):
        self.backs += 1

    def adb(self, args, timeout=None):
        if args == m.CRASH_FOCUS_COMMAND:
            return f'mCurrentFocus=Window{{a22f u0 {self.focus}}}'
        if args[:1] == ['shell'] and len(args) == 2 and 'xenoid-fresh-task' in args[1]:
            self.fresh_commands.append(shlex.split(args[1]))
            self.on_fresh()
            if isinstance(self.fresh_reply, Exception):
                raise self.fresh_reply
            return self.fresh_reply
        if args[:1] == ['shell'] and len(args) == 2 and args[1].startswith('xenoid_pid_output='):
            self.absence_commands.append(args[1])
            value = self.absence_replies[min(len(self.absence_commands) - 1, len(self.absence_replies) - 1)]
            if isinstance(value, Exception):
                raise value
            return value
        if args == ['shell', 'cmd', 'package', 'resolve-activity', '--brief', '--user', '0',
                    '-a', 'android.intent.action.MAIN', '-c', 'android.intent.category.HOME']:
            return self.default_home
        if args == ['shell', 'cmd', 'package', 'resolve-activity', '--user', '0',
                    '-a', 'android.intent.action.MAIN', '-c', 'android.intent.category.LAUNCHER', '-p', support.PACKAGE]:
            return self.scope_info
        if args == ['shell', 'dumpsys', 'activity', 'recents']:
            return self.scope_recents
        if args == ['shell', 'dumpsys', 'activity', '-a', 'activities']:
            return self.scope_activities
        return super().adb(args, timeout)


class PreconnectExitTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(m, 'FOREGROUND_REPEAT_ROUNDS', False))
        self.clock = support.Clock()
        self.enterContext(patch.object(m, 'time', self.clock))
        self.device = DisappearedAndroid()
        self.cycle = m.Cycle(self.device)
        self.cycle.deadline = 100

    def requested(self):
        self.cycle.launch_requested = True
        self.cycle.vpn_setup = True

    def check_exit(self):
        return self.cycle.fail_preconnect_exit(self.device.before, 100)

    def test_dead_requested_launch_fails_early_without_reopen_or_budget_reset(self):
        self.requested()
        self.cycle.reopened = True
        self.cycle.fresh_task_requested = True
        self.cycle.connect_count = 2
        with self.assertRaisesRegex(RuntimeError, '^Assigned app exited before Connect$'):
            self.check_exit()
        self.assertEqual(len(self.device.absence_commands), 2)
        self.assertEqual(self.clock.now, 3)
        self.assertEqual((self.device.opened, self.device.closed, self.cycle.connect_count), (0, 0, 2))
        self.assertTrue(self.cycle.reopened)

    def test_normal_run_records_launch_then_exits_before_210_second_wait(self):
        with self.assertRaisesRegex(RuntimeError, '^Assigned app exited before Connect$'):
            self.cycle.run(100)
        self.assertEqual((self.device.opened, self.device.closed), (1, 0))
        self.assertTrue(self.cycle.launch_requested)
        self.assertLess(self.clock.now, 30)
        self.assertEqual(self.cycle.connect_count, 0)
        self.assertEqual(len(self.device.fresh_commands), 1)

    def test_not_requested_or_already_connecting_never_claims_launch_exit(self):
        for condition in ('not-requested', 'not-opened', 'sent', 'attempt'):
            with self.subTest(condition=condition):
                self.requested()
                if condition == 'not-requested':
                    self.cycle.launch_requested = False
                elif condition == 'not-opened':
                    self.cycle.vpn_setup = False
                elif condition == 'sent':
                    self.cycle.sent = True
                else:
                    self.cycle.sent = False
                    self.cycle.attempt = ('2417', 1000)
                self.check_exit()
        self.assertEqual(self.device.absence_commands, [])

    def test_unknown_or_present_pid_result_is_never_absence(self):
        self.requested()
        for result in ('', 'XENOID_PID_UNPROVEN', '2417', RuntimeError('transport unavailable')):
            with self.subTest(result=str(result)):
                self.device.absence_replies = [result]
                self.assertIsNone(self.check_exit())
        self.assertEqual(self.clock.now, 0)
        self.assertEqual(self.device.opened, 0)

    def test_pid_reappearance_blocks_failure(self):
        self.requested()
        self.device.absence_replies = ['XENOID_PID_ABSENT', 'XENOID_PID_UNPROVEN']
        self.assertIsNone(self.check_exit())
        self.assertEqual(len(self.device.absence_commands), 2)

    def test_vpn_present_on_either_read_blocks_failure(self):
        self.requested()
        for routes in ([support.networks()], [NO_VPN, support.networks()]):
            with self.subTest(routes=routes):
                self.device.reads.clear()
                self.device.routes = routes
                self.assertIsNone(self.check_exit())

    def test_changed_focus_or_geometry_during_quiet_period_blocks_failure(self):
        self.requested()
        def changed(seconds):
            self.clock.now += seconds
            self.device.focus = 'org.foreign/.Home'
        self.clock.sleep = changed
        self.assertIsNone(self.check_exit())
        self.assertEqual(self.device.opened, 0)

    def test_wrong_user_foreign_root_and_nondefault_launcher_block_proof(self):
        self.requested()
        self.device.before['focus_observation']['user'] = 10
        self.assertIsNone(self.check_exit())
        self.device.before['focus_observation']['user'] = 0
        self.device.before['windows'][0]['root_package'] = 'org.foreign'
        self.assertIsNone(self.check_exit())
        self.device.before['windows'][0]['root_package'] = 'com.android.launcher3'
        self.device.default_home = 'org.foreign/.Home'
        self.assertIsNone(self.check_exit())
        self.assertEqual(self.device.absence_commands, [])

    def test_identity_change_remains_a_hard_stop(self):
        self.requested()
        identity = self.cycle.check.identity
        def changed(seconds):
            self.clock.now += seconds
            self.cycle.check._identity = lambda: (identity[0], identity[1] + 1, identity[2])
        self.clock.sleep = changed
        with self.assertRaises(m.AssignedAppRequired):
            self.check_exit()
        self.assertEqual(self.device.opened, 0)

    def test_explicit_error_stays_retryable_and_uses_existing_cooldown(self):
        with patch.object(m, 'PilotDevice', return_value=self.device), patch.object(m, 'Cycle') as cycle:
            cycle.return_value.run.side_effect = RuntimeError('Assigned app exited before Connect')
            with patch.object(m.signal, 'setitimer'):
                with self.assertRaises(SystemExit) as caught:
                    m.main()
        self.assertEqual(caught.exception.code, 75)
        self.assertEqual(self.clock.now, m.FAILED_ATTEMPT_IDLE_SECONDS)
        self.assertIn('QA attempt failed: Assigned app exited before Connect', self.device.logs)

    def test_fresh_task_is_once_only_and_preserves_connection_and_restart_budgets(self):
        self.requested()
        self.cycle.reopened = True
        self.cycle.connect_count = 2
        with self.assertRaises(m.ResumeObservation):
            self.check_exit()
        self.assertEqual(len(self.device.fresh_commands), 1)
        self.assertEqual((self.device.opened, self.device.closed, self.cycle.connect_count), (0, 0, 2))
        self.assertTrue(self.cycle.reopened)
        self.assertIsNone(self.check_exit())  # Asynchronous startup grace.
        self.clock.now = self.cycle.preconnect_launch_grace_until
        with self.assertRaisesRegex(RuntimeError, '^Assigned app exited before Connect$'):
            self.check_exit()
        self.assertEqual(len(self.device.fresh_commands), 1)

    def test_unknown_fresh_launch_ack_is_not_replayed(self):
        self.requested()
        self.device.fresh_reply = RuntimeError('reply missing after dispatch')
        with self.assertRaises(m.ResumeObservation):
            self.check_exit()
        self.clock.now = self.cycle.preconnect_launch_grace_until
        with self.assertRaisesRegex(RuntimeError, '^Assigned app exited before Connect$'):
            self.check_exit()
        self.assertEqual(len(self.device.fresh_commands), 1)
        self.assertNotIn('QA cycle completed successfully', self.device.logs)

    def test_new_process_can_present_a_new_notification_request(self):
        self.requested()
        old_key = (m.NOTICE_WINDOW, 'aaa')
        self.cycle.notice_back_sent.add(old_key)
        self.cycle.privacy_sent = True
        with self.assertRaises(m.ResumeObservation):
            self.check_exit()
        key = (m.NOTICE_WINDOW, 'bbb')
        with patch.object(self.cycle, 'optional_notice', return_value=key), \
                patch.object(self.cycle, 'has_focus', return_value=True), \
                patch.object(m, 'notice_request_matches', return_value=True):
            self.cycle.leave_notice({}, 100)
        self.assertEqual(self.device.backs, 1)
        self.assertEqual(self.cycle.notice_back_sent, {old_key, key})
        self.assertTrue(self.cycle.privacy_sent)

    def test_fresh_launch_must_materialize_process_and_normal_ui_before_success(self):
        self.enterContext(patch.object(m, 'BACKGROUND_VERIFIED_CONNECTIONS', False))
        def appeared():
            self.device.absence_replies = ['XENOID_PID_UNPROVEN']
            self.device.before = view('Disconnected', 'Connect')
            self.device.after = view()
            self.device.focus = support.MAIN
            self.device.routes = [support.networks()]
        self.device.on_fresh = appeared
        self.assertEqual(self.cycle.run(100), 'connected')
        self.assertEqual(len(self.device.fresh_commands), 1)
        self.assertEqual(self.device.closed, 1)
        self.assertEqual(self.device.taps, [(540, 840)])
        self.assertIn('QA cycle completed successfully', self.device.logs)

    def test_fresh_task_is_not_dispatched_without_original_recovery_headroom(self):
        self.requested()
        with self.assertRaisesRegex(RuntimeError, '^Assigned app exited before Connect$'):
            self.cycle.fail_preconnect_exit(self.device.before, 70)
        self.assertEqual(self.device.fresh_commands, [])

    def test_foreign_task_scope_falls_back_to_retry_without_clear_task(self):
        self.requested()
        self.device.scope_info = self.device.scope_info.replace('taskAffinity=null', 'taskAffinity=org.shared')
        with self.assertRaisesRegex(RuntimeError, '^Assigned app exited before Connect$'):
            self.check_exit()
        self.assertEqual(self.device.fresh_commands, [])

    def test_fresh_task_shell_targets_only_verified_component_after_live_guards(self):
        self.requested()
        with self.assertRaises(m.ResumeObservation):
            self.check_exit()
        command = self.device.fresh_commands[0]
        self.assertEqual(command[:6], ['timeout', '-s', 'KILL', '10', 'sh', '-c'])
        self.assertEqual(command[7:], ['xenoid-fresh-task', 'Window{a22f u0 ' + m.LAUNCHER + '}',
                                       support.PACKAGE, support.MAIN])
        body, *arguments = command[6:]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            scripts = {
                'am': '#!/bin/sh\nif [ "$1" = get-current-user ]; then printf "%s\\n" "$TEST_USER"; '
                      'else printf "%s\\n" "$*" >> "$TEST_ACTIONS"; fi\n',
                'pidof': '#!/bin/sh\nprintf "%s" "$TEST_PID_OUTPUT"\nexit "$TEST_PID_STATUS"\n',
                'dumpsys': '#!/bin/sh\nprintf "%s\\n" "$TEST_FOCUS"\n',
            }
            for name, source in scripts.items():
                path = directory / name
                path.write_text(source)
                path.chmod(0o755)
            focus = 'mCurrentFocus=Window{a22f u0 ' + m.LAUNCHER + '}'
            for change in ('none', 'user', 'pid', 'read-error', 'focus', 'multiple'):
                with self.subTest(change=change):
                    actions = directory / 'actions'
                    actions.unlink(missing_ok=True)
                    env = dict(os.environ, PATH=str(directory) + os.pathsep + os.environ['PATH'],
                               TEST_USER='10' if change == 'user' else '0', TEST_ACTIONS=str(actions),
                               TEST_PID_STATUS='0' if change == 'pid' else '127' if change == 'read-error' else '1',
                               TEST_PID_OUTPUT='1234' if change == 'pid' else '',
                               TEST_FOCUS=focus.replace('a22f', 'b33e') if change == 'focus'
                               else focus + ('\n' + focus if change == 'multiple' else ''))
                    result = subprocess.run(['/bin/sh', '-c', body, *arguments], env=env,
                                            capture_output=True, text=True, timeout=3, check=True)
                    self.assertEqual(result.stdout.strip(), 'FRESH_TASK_REQUESTED' if change == 'none'
                                     else 'FRESH_TASK_SKIPPED')
                    expected = ('start --user 0 -W -a android.intent.action.MAIN '
                                '-c android.intent.category.LAUNCHER -f 0x10008000 -n ' + support.MAIN)
                    self.assertEqual(actions.read_text().strip() if actions.exists() else '',
                                     expected if change == 'none' else '')

    def test_absence_shell_requires_exit_one_and_empty_output(self):
        self.requested()
        self.cycle.assigned_process_absent()
        command = self.device.absence_commands[0]
        self.assertIn('pidof ' + support.PACKAGE + ' 2>&1', command)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            pidof = directory / 'pidof'
            pidof.write_text('#!/bin/sh\nprintf "%s" "$TEST_PID_OUTPUT"\nexit "$TEST_PID_STATUS"\n')
            pidof.chmod(0o755)
            for status, output in (('1', ''), ('0', '2417'), ('0', ''), ('1', 'read error'), ('127', '')):
                with self.subTest(status=status, output=output):
                    env = dict(os.environ, PATH=str(directory) + os.pathsep + os.environ['PATH'],
                               TEST_PID_STATUS=status, TEST_PID_OUTPUT=output)
                    result = subprocess.run(['/bin/sh', '-c', command], env=env, capture_output=True,
                                            text=True, timeout=3, check=True)
                    self.assertEqual(result.stdout.strip(), 'XENOID_PID_ABSENT' if (status, output) == ('1', '')
                                     else 'XENOID_PID_UNPROVEN')


class FreshTaskScopeTests(unittest.TestCase):
    def setUp(self):
        self.info, self.recents, self.activities = scope_fixture()
        self.identity = ('/data/app/~~Kk==/' + support.PACKAGE + '-1==/base.apk', support.UID, '732')

    def valid(self):
        return m.fresh_task_scope_matches(self.info, self.recents, self.activities,
                                          support.PACKAGE, support.MAIN, self.identity)

    def test_observed_single_top_null_affinity_empty_owned_recent_task_is_eligible(self):
        self.assertTrue(self.valid())

    def test_foreign_affinity_alias_uid_or_apk_rejects_clear_task(self):
        original = self.info
        for before, after in (('taskAffinity=null', 'taskAffinity=org.shared'),
                              ('taskAffinity=' + support.PACKAGE, 'taskAffinity=org.foreign'),
                              ('targetActivity=null', 'targetActivity=org.foreign.Main'),
                              ('uid=' + str(support.UID), 'uid=10099'),
                              ('versionCode=732', 'versionCode=733')):
            with self.subTest(after=after):
                self.info = original.replace(before, after)
                self.assertFalse(self.valid())

    def test_nonempty_foreign_or_ambiguous_recent_task_rejects_clear_task(self):
        original = self.recents
        for before, after in (('Activities=[]', 'Activities=[ActivityRecord{abc u0 org.foreign/.Home t380}]'),
                              ('effectiveUid=u0a123', 'effectiveUid=u0a99'),
                              ('userId=0', 'userId=10'),
                              ('mActivityComponent=' + support.MAIN, 'mActivityComponent=org.foreign/.Home')):
            with self.subTest(after=after):
                self.recents = original.replace(before, after)
                self.assertFalse(self.valid())
        self.recents = original.replace('  Visible recent tasks', original.split('  Visible recent tasks')[0] + '  Visible recent tasks')
        self.assertFalse(self.valid())

    def test_active_target_or_shared_task_rejects_clear_task(self):
        original = self.activities
        for extra in ('  * Task{abc #380 type=standard U=0}\n',
                      '  * Task{abc #500 type=standard A=10123:' + support.PACKAGE + ' U=0}\n',
                      '  * Task{abc #500 type=standard I=' + support.MAIN + ' U=0}\n',
                      '    * Hist #0: ActivityRecord{abc u0 ' + support.MAIN + ' t500}\n'):
            with self.subTest(extra=extra):
                self.activities = original + extra
                self.assertFalse(self.valid())

    def test_truncated_or_unrecognized_task_enumeration_is_not_absence(self):
        original = self.activities
        for value in ('ACTIVITY MANAGER ACTIVITIES\nDisplay #0 (activities from top to bottom):\n',
                      original.split('  mCurTaskIdForUser=')[0],
                      original.replace('  * Task{def #301 type=home I=' + m.LAUNCHER + ' U=0}\n', '')):
            with self.subTest(value=value):
                self.activities = value
                self.assertFalse(self.valid())
        self.activities = original
        self.recents = self.recents.split('  Visible recent tasks')[0]
        self.assertFalse(self.valid())


if __name__ == '__main__':
    unittest.main()
