"""Returned UI-reader failures recover only a passively verified assigned ad."""
import copy
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_assigned_vpn_connection as support

m = support.vpn
AD = support.PACKAGE + '/com.google.android.gms.ads.AdActivity'
NO_VPN = ('Current Networks:\n  NetworkAgentInfo{network{100} ni{ETHERNET CONNECTED} '
          'nc{[ Transports: ETHERNET Capabilities: INTERNET&VALIDATED ]}}\nNetwork Requests:\n')


class ReaderAndroid(support.Android):
    def __init__(self):
        super().__init__(); self.unreadable = True; self.close_commands = []
        self.reply = 'AD_CLOSED'; self.focus = AD; self.passive_pid = '2417'
        self.passive_network = NO_VPN; self.failure = 'Android UI inspection failed: ui_reader_timeout'
        self.after_first_proof = None; self.proofs = 0

    def inspect_window(self, **kwargs):
        if self.unreadable: raise RuntimeError(self.failure)
        return super().inspect_window(**kwargs)

    def adb(self, args, timeout=None):
        if args == ['shell', 'dumpsys', 'window', 'displays']:
            self.proofs += 1
            reply = (f'mCurrentFocus=Window{{abc u0 {self.focus}}}\n'
                     f'mFocusedApp=ActivityRecord{{def u0 {self.focus} t1}}')
            if self.proofs == 1 and self.after_first_proof: self.after_first_proof(self)
            return reply
        if args == ['shell', 'cat', '/proc/uptime']: return '100.00 50.00'
        if len(args) == 2 and args[0] == 'shell' and args[1].startswith('timeout '):
            self.close_commands.append((args, timeout))
            if self.reply == 'AD_CLOSED': self.unreadable = False
            return self.reply
        if self.unreadable and args == ['shell', 'dumpsys', 'connectivity']: return self.passive_network
        if self.unreadable and args == ['shell', 'pidof', support.PACKAGE]: return self.passive_pid
        return super().adb(args, timeout)


class ReaderRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock(); self.enterContext(patch.object(m, 'time', self.clock))
        self.device = ReaderAndroid(); self.cycle = m.Cycle(self.device); self.cycle.deadline = 200

    def test_returned_reader_error_recovers_then_completes_original_normal_cycle(self):
        self.assertEqual(self.cycle.run(200), 'connected')
        self.assertEqual(len(self.device.close_commands), 1)
        self.assertEqual((self.device.opened, self.device.closed, len(self.device.taps)), (1, 1, 1))
        self.assertIn('Unreadable assigned advertisement closed without clearing data', self.device.logs)
        self.assertIn('QA cycle completed successfully', self.device.logs)

    def test_unknown_close_ack_consumed_and_never_replayed(self):
        self.device.reply = 'AD_UNCONFIRMED'
        for _ in range(2):
            with self.assertRaises(m.FocusReadFailed): self.cycle.observe()
        self.assertEqual(len(self.device.close_commands), 1)
        self.assertTrue(self.cycle.reopened); self.assertTrue(self.cycle.close_unconfirmed)
        self.assertEqual(self.cycle.cleanup_failed_attempt(200), 'unconfirmed')

    def test_non_reader_errors_do_not_enter_recovery(self):
        for failure in ('Device command queue is full', 'ADB command failed', 'Android UI inspection failed'):
            self.device.failure = failure
            self.assertIsNone(self.cycle.observe())
        self.assertFalse(self.device.close_commands); self.assertEqual(self.device.proofs, 0)
        self.device.inspect_window = lambda **kwargs: (_ for _ in ()).throw(TimeoutError('client socket expired'))
        with self.assertRaises(TimeoutError): self.cycle.observe()
        self.assertFalse(self.device.close_commands)
        self.assertEqual(self.device.proofs, 0)

    def test_wrong_focus_vpn_pid_change_and_no_budget_send_nothing(self):
        changes = (lambda d: setattr(d, 'focus', support.MAIN),
                   lambda d: setattr(d, 'passive_network', support.networks()),
                   lambda d: setattr(d, 'after_first_proof', lambda obj: setattr(obj, 'passive_pid', '9999')),
                   lambda d: setattr(d, 'after_first_proof', lambda obj: setattr(obj, 'passive_network', support.networks())),
                   lambda d: setattr(d, 'after_first_proof', lambda obj: setattr(obj, 'focus', support.MAIN)))
        for change in changes:
            device = ReaderAndroid(); cycle = m.Cycle(device); cycle.deadline = 200; change(device)
            self.assertIsNone(cycle.observe())
            self.assertFalse(device.close_commands)
            self.assertFalse(cycle.reader_recovery_blocked)
        self.cycle.deadline = 20
        self.assertIsNone(self.cycle.observe())
        self.assertFalse(self.device.close_commands)

    def test_expiry_during_passive_checks_sends_no_close(self):
        self.device.after_first_proof = lambda d: setattr(self.clock, 'now', 45)
        self.assertIsNone(self.cycle.observe())
        self.assertFalse(self.device.close_commands)
        self.assertFalse(self.cycle.reader_recovery_blocked)

    def test_license_is_not_closed_or_retried(self):
        self.device.focus = support.PACKAGE + '/' + m.PLAY_LICENSE_ACTIVITY
        with self.assertRaises(m.PlayLicenseRequired): self.cycle.observe()
        self.assertFalse(self.device.close_commands)

    def test_positive_identity_changes_are_terminal_but_unavailable_read_is_retryable(self):
        cases = ((['am','get-current-user'], '10'),
                 (['cmd','package','path','--user','0',support.PACKAGE], 'package:/data/app/other/base.apk'),
                 (['cmd','package','list','packages','-U','--show-versioncode','--user','0',support.PACKAGE],
                  f'package:{support.PACKAGE} versionCode:732 uid:10124'),
                 (['sha256sum',self.cycle.check.identity[0]], 'b'*64+'  '+self.cycle.check.identity[0]))
        for command, output in cases:
            device = ReaderAndroid(); cycle = m.Cycle(device); cycle.deadline = 200
            original = device.adb
            device.adb = lambda args, timeout=None: output if args == ['shell',*command] else original(args,timeout)
            with self.assertRaises(m.AssignedAppRequired): cycle.observe()
            self.assertFalse(device.close_commands)
        original = self.device.adb
        def unavailable(args, timeout=None):
            if args == ['shell','sha256sum',self.cycle.check.identity[0]]: raise RuntimeError('read unavailable')
            return original(args,timeout)
        self.device.adb = unavailable
        self.assertIsNone(self.cycle.observe())
        self.assertFalse(self.device.close_commands)

    def test_normal_healthy_path_has_no_passive_recovery_or_extra_close(self):
        self.device.unreadable = False
        self.assertEqual(self.cycle.run(200), 'connected')
        self.assertFalse(self.device.close_commands); self.assertEqual(self.device.proofs, 0)
        self.assertEqual((self.device.opened, self.device.closed, len(self.device.taps)), (1, 1, 1))

    def test_initial_launcher_or_main_reader_error_preserves_app_open_and_normal_cycle(self):
        for focus in ('com.android.launcher3/com.android.launcher3.uioverrides.QuickstepLauncher', support.MAIN):
            device = ReaderAndroid(); device.focus = focus
            original_open = device.app_open
            def open_app():
                original_open(); device.unreadable = False
            device.app_open = open_app
            cycle = m.Cycle(device)
            with self.subTest(focus=focus): self.assertEqual(cycle.run(200), 'connected')
            self.assertFalse(device.close_commands)
            self.assertEqual((device.opened, device.closed, len(device.taps)), (1, 1, 1))
            self.assertFalse(cycle.reader_recovery_blocked)

    def test_known_prior_reopen_keeps_normal_waiting_without_another_close(self):
        self.cycle.reopened = True
        self.assertIsNone(self.cycle.observe())
        self.assertFalse(self.device.close_commands); self.assertEqual(self.device.proofs, 0)
        self.assertFalse(self.cycle.reader_recovery_blocked)

    def test_explicit_alternative_modes_keep_their_existing_reader_handling(self):
        for flag in ('BACKGROUND_VERIFIED_CONNECTIONS', 'FOREGROUND_REPEAT_ROUNDS'):
            with patch.object(m, flag, True): self.assertIsNone(self.cycle.observe())
        self.assertFalse(self.device.close_commands); self.assertEqual(self.device.proofs, 0)

    def test_each_connect_latch_prevents_reader_recovery_after_possible_input(self):
        for field, value in (('sent', True), ('connect_count', 1), ('attempt', ('2417', 1760000000000))):
            device = ReaderAndroid(); cycle = m.Cycle(device); cycle.deadline = 200
            setattr(cycle, field, value)
            with self.subTest(field=field): self.assertIsNone(cycle.observe())
            self.assertFalse(device.close_commands); self.assertEqual(device.proofs, 0)

    def test_normal_cycle_survives_one_postconnect_reader_error(self):
        self.device.unreadable = False
        original = self.device.inspect_window
        failed = []
        def inspect(**kwargs):
            if self.device.taps and not failed:
                failed.append(True)
                raise RuntimeError('Android UI inspection failed: ui_reader_timeout')
            return original(**kwargs)
        self.device.inspect_window = inspect
        self.assertEqual(self.cycle.run(200), 'connected')
        self.assertEqual(failed, [True])
        self.assertFalse(self.device.close_commands); self.assertEqual(self.device.proofs, 0)
        self.assertEqual((self.device.opened, self.device.closed, len(self.device.taps)), (1, 1, 1))
        self.assertIn('QA cycle completed successfully', self.device.logs)


FAKE = r'''import hashlib,os,sys
from pathlib import Path
name=Path(sys.argv[0]).name;args=sys.argv[1:]
if name=='am':
 if args==['get-current-user']:print(os.getenv('USER_VALUE','0'))
 else:Path(os.environ['ACTION']).touch();Path(os.environ['ABSENT']).touch()
elif name=='cmd':
 if args[:2]==['package','path']:print('package:'+os.environ['APK'])
 else:print('package:'+os.environ['PKG']+' versionCode:732 uid:10123')
elif name=='sha256sum':
 if args:print(os.getenv('APK_HASH','a'*64)+'  '+args[0])
 else:print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()+'  -')
elif name=='pidof':
 if Path(os.environ['ABSENT']).exists():sys.exit(1)
 p=Path(os.environ['PID_COUNT']);n=int(p.read_text())+1 if p.exists() else 1;p.write_text(str(n))
 print(os.getenv('LATE_PID','2417') if n>1 else '2417')
elif name=='dumpsys':
 if args==['connectivity']:print(os.environ['NETWORK'])
 else:print('mCurrentFocus=Window{'+os.getenv('TOKEN','abc')+' u0 '+os.environ['AD']+'}')
else:sys.exit(2)
if os.getenv('EXPIRE_DURING')==name:Path(os.environ['UPTIME']).write_text('1000.00 50.00\n')
if os.getenv('FAILED_TOOL')==name:sys.exit(1)
'''


class ReaderDispatchTests(unittest.TestCase):
    def run_guard(self, changes=None):
        device = ReaderAndroid(); cycle = m.Cycle(device)
        with patch.object(m, 'time', support.Clock()):
            cycle.guarded_unreadable_ad_close(('abc', '2417', m.no_vpn_evidence(NO_VPN)), 30)
        words = shlex.split(device.close_commands[0][0][1]); body, args = words[6], words[7:]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); (root/'uptime').write_text('100.00 50.00\n')
            body = body.replace('/proc/uptime', str(root/'uptime'))
            for name in ('am', 'cmd', 'sha256sum', 'pidof', 'dumpsys'):
                path = root/name; path.write_text('#!'+sys.executable+'\n'+FAKE); path.chmod(0o700)
            env = dict(os.environ, PATH=str(root)+os.pathsep+os.environ.get('PATH',''),
                       PKG=support.PACKAGE, AD=AD, APK=cycle.check.identity[0], NETWORK=NO_VPN,
                       ACTION=str(root/'action'), ABSENT=str(root/'absent'),
                       PID_COUNT=str(root/'pid'), UPTIME=str(root/'uptime'))
            env.update(changes or {})
            result = subprocess.run(['/bin/sh','-c',body,*args],env=env,capture_output=True,text=True,timeout=8)
            return result, (root/'action').exists()

    def test_exact_native_proof_allows_only_fixed_assigned_close(self):
        result, closed = self.run_guard()
        self.assertTrue(closed, result.stderr); self.assertEqual(result.stdout.strip(), 'AD_CLOSED')

    def test_final_pid_token_hash_or_network_change_blocks_close(self):
        for change in ({'LATE_PID':'9999'}, {'TOKEN':'def'},
                       {'NETWORK':support.networks()}, {'FAILED_TOOL':'cmd'}):
            with self.subTest(change=change):
                result, closed = self.run_guard(change)
                self.assertFalse(closed, result.stderr); self.assertEqual(result.stdout.strip(), 'AD_SKIPPED')
        result, closed = self.run_guard({'APK_HASH':'b'*64})
        self.assertFalse(closed); self.assertEqual(result.stdout.strip(), 'AD_CHANGED')

    def test_deadline_crossed_during_hash_or_focus_blocks_late_dispatch(self):
        for tool in ('sha256sum','dumpsys'):
            result, closed = self.run_guard({'EXPIRE_DURING':tool})
            self.assertFalse(closed, result.stderr); self.assertEqual(result.stdout.strip(), 'AD_SKIPPED')

    def test_final_license_focus_blocks_close(self):
        result, closed = self.run_guard({'AD':support.PACKAGE+'/'+m.PLAY_LICENSE_ACTIVITY})
        self.assertFalse(closed, result.stderr); self.assertEqual(result.stdout.strip(), 'AD_LICENSE')


if __name__ == '__main__': unittest.main()
