"""Hard round fences and data-preserving cleanup of persistent failed attempts."""
import copy
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import test_assigned_vpn_connection as support

m = support.vpn
PATH = '/data/app/~~Kk==/' + support.PACKAGE + '-1==/base.apk'
IDENTITY = (PATH, support.UID, '732')
DIGEST = 'a' * 64


class CleanupDevice:
    def __init__(self):
        self.calls=[];self.logs=[];self.reply='CLEANUP_CLOSED';self.error=None
    def log(self,line):self.logs.append(line)
    def adb(self,args,timeout=None):
        if args == ['shell','cat','/proc/uptime']:return '100.00 50.00'
        self.calls.append((args,timeout))
        if self.error:raise self.error
        return self.reply


def failed_cycle(device):
    cycle=object.__new__(m.Cycle)
    cycle.device=device;cycle.package=support.PACKAGE;cycle.attempt=None
    cycle.failure_cleanup_requested=False;cycle.close_unconfirmed=False
    cycle.check=types.SimpleNamespace(identity=IDENTITY,cleanup_identity=(*IDENTITY,DIGEST))
    return cycle


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.clock=support.Clock();self.enterContext(patch.object(m,'time',self.clock))
        self.device=CleanupDevice();self.cycle=failed_cycle(self.device)

    def test_failed_attempt_closes_once_with_bounded_guest_and_host_deadlines(self):
        self.assertEqual(self.cycle.cleanup_failed_attempt(30),'closed')
        args,seconds=self.device.calls[0];words=shlex.split(args[1])
        self.assertEqual(words[:4],['timeout','-s','KILL','18'])
        self.assertEqual(seconds,20)
        self.assertEqual(self.cycle.cleanup_failed_attempt(30),'unconfirmed')
        self.assertEqual(len(self.device.calls),1)
        for forbidden in ('pm clear','app_reset','input tap','keyevent','install '):self.assertNotIn(forbidden,words[6])
        self.assertIn('Failed attempt app closed without clearing data',self.device.logs)

    def test_unknown_close_ack_is_consumed_and_cannot_replay(self):
        self.device.error=RuntimeError('reply lost')
        self.assertEqual(self.cycle.cleanup_failed_attempt(30),'unconfirmed')
        self.device.error=None
        self.assertEqual(self.cycle.cleanup_failed_attempt(30),'unconfirmed')
        self.assertEqual(len(self.device.calls),1)

    def test_unconfirmed_earlier_close_blocks_another_cleanup(self):
        self.cycle.close_unconfirmed=True
        self.assertEqual(self.cycle.cleanup_failed_attempt(30),'unconfirmed')
        self.assertFalse(self.device.calls)

    def test_missing_hash_changed_identity_or_budget_sends_nothing(self):
        self.cycle.check.cleanup_identity=None
        self.assertEqual(self.cycle.cleanup_failed_attempt(30),'unverified')
        self.cycle.check.cleanup_identity=(*IDENTITY,DIGEST)
        self.cycle.check.identity=('/changed',support.UID,'732')
        self.assertEqual(self.cycle.cleanup_failed_attempt(30),'unverified')
        self.cycle.check.identity=IDENTITY
        self.assertEqual(self.cycle.cleanup_failed_attempt(2),'budget')
        self.assertFalse(self.device.calls)

    def test_late_license_or_assignment_change_is_terminal_without_retry_ready_marker(self):
        for reply,code in [('CLEANUP_LICENSE',78),('CLEANUP_CHANGED',1)]:
            self.device.reply=reply;self.cycle=failed_cycle(self.device)
            self.clock.now=0;markers=[]
            with patch.object(m,'PilotDevice',return_value=self.device),patch.object(m,'Cycle',return_value=self.cycle), \
                    patch.object(m.signal,'signal'),patch.object(m.signal,'setitimer'), \
                    patch.object(m,'terminal_marker',side_effect=markers.append):
                self.cycle.run=lambda deadline: (_ for _ in ()).throw(RuntimeError('Connect unavailable in the verified foreground'))
                with self.assertRaises(SystemExit) as caught:m.main()
            self.assertEqual(caught.exception.code,code)
            self.assertNotIn('QA retry ready after bounded round cleanup',markers)

    def test_short_budget_never_passes_zero_unlimited_timeout(self):
        for left in (0,.5,1,2,4):
            self.cycle=failed_cycle(self.device);self.device.calls=[]
            self.cycle.cleanup_failed_attempt(left)
            self.assertTrue(all(timeout>0 for _,timeout in self.device.calls))


class StartupAnrAndroid(support.Android):
    def __init__(self):super().__init__();self.anr=True
    def adb(self,args,timeout=None):
        if args == m.CRASH_FOCUS_COMMAND and self.anr:
            return (f'mCurrentFocus=Window{{abc u0 Application Not Responding: {support.PACKAGE}}}\n'
                    'mFocusedApp=ActivityRecord{259134719 u0 com.android.vending/'
                    'com.google.android.finsky.unauthenticated.activity.UnauthenticatedMainActivity t1601}')
        return super().adb(args,timeout)
    def app_close(self):
        self.anr=False
        return super().app_close()
    def clear_data(self,*args,**kwargs):raise AssertionError('App data must be preserved')


class StartupRecoveryTests(unittest.TestCase):
    def test_observed_startup_anr_over_store_can_reach_fresh_normal_cycle(self):
        device=StartupAnrAndroid();clock=support.Clock()
        with patch.object(m,'time',clock),patch.object(m.signal,'setitimer'):
            self.assertEqual(m.Cycle(device).run(200),'connected')
        self.assertEqual((device.closed,device.opened,len(device.taps)),(2,1,1))
        self.assertIn('Android ANR: relaunched assigned app; connection requires fresh verification',device.logs)
        self.assertIn('QA cycle completed successfully',device.logs)
        self.assertFalse(any('reset' in line.lower() for line in device.logs))

    def test_missing_connect_ad_failure_closes_before_next_outer_attempt(self):
        device=CleanupDevice();cycle=failed_cycle(device);clock=support.Clock();markers=[]
        def stuck(deadline):
            clock.now=211
            raise RuntimeError('Connect unavailable in the verified foreground')
        cycle.run=stuck
        with patch.object(m,'time',clock),patch.object(m,'PilotDevice',return_value=device), \
                patch.object(m,'Cycle',return_value=cycle),patch.object(m.signal,'signal'), \
                patch.object(m.signal,'setitimer'),patch.object(m,'terminal_marker',side_effect=markers.append):
            with self.assertRaises(SystemExit) as caught:m.main()
        self.assertEqual(caught.exception.code,75)
        self.assertEqual(len(device.calls),1)
        self.assertIn('Failed attempt app closed without clearing data',device.logs)
        self.assertEqual(markers[-1],'QA retry ready after bounded round cleanup')
        self.assertNotIn('QA cycle completed successfully',device.logs)


class BudgetTests(unittest.TestCase):
    def test_setup_work_and_cleanup_share_one_monotonic_three_hundred_second_limit(self):
        clock=support.Clock()
        with patch.object(m,'time',clock),patch.object(m.signal,'setitimer') as timer:
            budget=m.RoundBudget();budget.arm()
            self.assertEqual(timer.call_args.args[1],270)
            clock.now=270;budget.recovery()
            self.assertEqual((budget.deadline,budget.recovery_deadline),(300,300))
            self.assertEqual(timer.call_args.args[1],30)
            clock.now=299;budget.recovery()
            self.assertEqual(timer.call_args.args[1],1)
            clock.now=300
            with patch.object(m,'terminal_marker'),self.assertRaises(m.HardRoundExpired):budget.arm()

    def test_early_failure_cleanup_gets_thirty_seconds_not_a_fresh_round(self):
        clock=support.Clock()
        with patch.object(m,'time',clock),patch.object(m.signal,'setitimer'):
            budget=m.RoundBudget();clock.now=10;budget.recovery();self.assertEqual(budget.recovery_deadline,40)
            clock.now=39;budget.recovery();self.assertEqual(budget.recovery_deadline,40)

    def test_real_alarm_interrupts_hung_setup_and_hung_failure_logging(self):
        source=Path(m.__file__)
        program=f'''
import importlib.util,socket,sys,time,types
sys.modules['xenoid_device']=types.SimpleNamespace(Device=object)
s=importlib.util.spec_from_file_location('budget_test',{str(source)!r});m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
m.BUDGET=.6;m.WORK_BUDGET=.3;m.RECOVERY_BUDGET=.3
a,b=socket.socketpair()
class D:
 def log(self,message):a.recv(1)
m.PilotDevice=D
started=time.monotonic()
try:m.main()
except SystemExit as e:print('RESULT',e.code,round(time.monotonic()-started,3))
'''
        p=subprocess.run([sys.executable,'-c',program],capture_output=True,text=True,timeout=4)
        self.assertEqual(p.returncode,0,p.stderr)
        line=next(v for v in p.stdout.splitlines() if v.startswith('RESULT ')).split()
        self.assertEqual(line[1],'75')
        self.assertLess(float(line[2]),1.5)
        self.assertGreaterEqual(float(line[2]),.55)


FAKE_ANDROID = r'''import os,sys
from pathlib import Path
name=Path(sys.argv[0]).name;args=sys.argv[1:]
if name=='am':
 if args==['get-current-user']:print(os.getenv('ACTUAL_USER','0'))
 elif args==['force-stop','--user','0',os.environ['PKG']]:
  Path(os.environ['ACTION']).write_text('closed');Path(os.environ['ABSENT']).touch()
 else:sys.exit(2)
elif name=='cmd':
 if args[:2]==['package','path']:print('package:'+os.getenv('ACTUAL_PATH',os.environ['APK']))
 else:print('package:'+os.environ['PKG']+' versionCode:'+os.getenv('ACTUAL_VERSION','732')+' uid:'+os.getenv('ACTUAL_UID','10123'))
elif name=='sha256sum':print(os.getenv('ACTUAL_HASH',os.environ['HASH'])+'  '+os.environ['APK'])
elif name=='pidof':
 if Path(os.environ['ABSENT']).exists() or os.getenv('START_ABSENT')=='1':sys.exit(1)
 if os.getenv('PID_ERROR')=='1':print('denied',file=sys.stderr);sys.exit(2)
 counter=Path(os.environ['PID_COUNT']);n=int(counter.read_text())+1 if counter.exists() else 1;counter.write_text(str(n))
 pid=os.getenv('ACTUAL_PID','1234')
 if n>1:pid=os.getenv('LATE_PID',pid)
 print(pid)
elif name=='dumpsys':
 counter=Path(os.environ['FOCUS_COUNT']);n=int(counter.read_text())+1 if counter.exists() else 1;counter.write_text(str(n))
 component=os.getenv('FOCUS',os.environ['PKG']+'/com.example.Home')
 if n>1:component=os.getenv('LATE_FOCUS',component)
 print('mCurrentFocus=Window{abc u0 '+component+'}')
else:sys.exit(2)
if os.getenv('ADVANCE_UPTIME_TOOL')==name and (name!='dumpsys' or n==2):
 Path(os.environ['UPTIME']).write_text('1000.00 50.00\n')
if os.getenv('FAILED_TOOL')==name:sys.exit(1)
'''


class CleanupShellGuardTests(unittest.TestCase):
    def run_guard(self, changes=None, *, expired=False):
        device=CleanupDevice();cycle=failed_cycle(device)
        with patch.object(m,'time',support.Clock()):cycle.cleanup_failed_attempt(30)
        words=shlex.split(device.calls[0][0][1]);body=words[6];arguments=words[7:]
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'uptime').write_text('100.00 50.00\n')
            body=body.replace('/proc/uptime',str(root/'uptime'))
            if expired:arguments[-1]='99'
            for name in ('am','cmd','sha256sum','pidof','dumpsys'):
                file=root/name;file.write_text('#!'+sys.executable+'\n'+FAKE_ANDROID);file.chmod(0o700)
            env=dict(os.environ,PATH=str(root)+os.pathsep+os.environ.get('PATH',''),PKG=support.PACKAGE,
                     APK=PATH,HASH=DIGEST,ACTION=str(root/'action'),ABSENT=str(root/'absent'),
                     FOCUS_COUNT=str(root/'focus'),PID_COUNT=str(root/'pid'),UPTIME=str(root/'uptime'))
            env.update(changes or {})
            proc=subprocess.run(['/bin/sh','-c',body,*arguments],env=env,capture_output=True,text=True,timeout=8)
            return proc,(root/'action').exists()

    def test_exact_owned_app_and_stale_anr_without_pid_can_close(self):
        for changes in ({},{'START_ABSENT':'1','FOCUS':'Application Not Responding: '+support.PACKAGE}):
            with self.subTest(changes=changes):
                proc,closed=self.run_guard(changes)
                self.assertEqual(proc.stdout.strip(),'CLEANUP_CLOSED',proc.stderr)
                self.assertTrue(closed)

    def test_changed_apk_user_pid_or_foreign_focus_prevents_close(self):
        for changes in ({'ACTUAL_USER':'10'},{'ACTUAL_PATH':'/data/app/other/base.apk'},
                        {'ACTUAL_UID':'10124'},{'ACTUAL_VERSION':'733'},{'ACTUAL_HASH':'b'*64},
                        {'PID_ERROR':'1'},{'ACTUAL_PID':'1234 9999'},{'FOCUS':'org.other/.Home'},
                        {'LATE_FOCUS':'org.other/.Home'},{'FAILED_TOOL':'cmd'}):
            with self.subTest(changes=changes):
                proc,closed=self.run_guard(changes)
                self.assertFalse(closed,proc.stdout+proc.stderr)

    def test_initial_and_late_license_are_terminal_without_close(self):
        activity=support.PACKAGE+'/'+m.PLAY_LICENSE_ACTIVITY
        for changes in ({'FOCUS':activity},{'LATE_FOCUS':activity}):
            proc,closed=self.run_guard(changes)
            self.assertFalse(closed)
            self.assertEqual(proc.stdout.strip(),'CLEANUP_LICENSE')

    def test_expired_guest_deadline_cannot_send_delayed_close(self):
        proc,closed=self.run_guard(expired=True)
        self.assertFalse(closed)
        self.assertEqual(proc.stdout.strip(),'CLEANUP_SKIPPED')

    def test_guest_deadline_crossed_during_hash_or_final_focus_prevents_close(self):
        for tool in ('sha256sum','dumpsys'):
            with self.subTest(tool=tool):
                proc,closed=self.run_guard({'ADVANCE_UPTIME_TOOL':tool})
                self.assertFalse(closed,proc.stdout+proc.stderr)
                self.assertEqual(proc.stdout.strip(),'CLEANUP_SKIPPED')

    def test_pid_changed_between_initial_and_final_read_prevents_close(self):
        proc,closed=self.run_guard({'LATE_PID':'9999'})
        self.assertFalse(closed,proc.stdout+proc.stderr)
        self.assertEqual(proc.stdout.strip(),'CLEANUP_SKIPPED')

    def run_main_after_guard(self, changes):
        proc,closed=self.run_guard(changes)
        self.assertFalse(closed)
        device=CleanupDevice();device.reply=proc.stdout.strip()
        cycle=failed_cycle(device);clock=support.Clock();markers=[]
        cycle.run=lambda deadline: (_ for _ in ()).throw(RuntimeError('Connect unavailable in the verified foreground'))
        with patch.object(m,'time',clock),patch.object(m,'PilotDevice',return_value=device), \
                patch.object(m,'Cycle',return_value=cycle),patch.object(m.signal,'signal'), \
                patch.object(m.signal,'setitimer'),patch.object(m,'terminal_marker',side_effect=markers.append):
            with self.assertRaises(SystemExit) as caught:m.main()
        return proc.stdout.strip(),caught.exception.code,markers

    def test_failed_identity_or_hash_reads_remain_retryable_through_main(self):
        for tool in ('am','cmd','sha256sum'):
            with self.subTest(tool=tool):
                reply,code,markers=self.run_main_after_guard({'FAILED_TOOL':tool})
                self.assertEqual(reply,'CLEANUP_SKIPPED')
                self.assertEqual(code,75)
                self.assertEqual(markers[-1],'QA retry ready after bounded round cleanup')

    def test_positive_identity_mismatch_remains_terminal_through_main(self):
        for changes in ({'ACTUAL_UID':'10124'},{'ACTUAL_PATH':'/data/app/other/base.apk'},
                        {'ACTUAL_HASH':'b'*64}):
            with self.subTest(changes=changes):
                reply,code,markers=self.run_main_after_guard(changes)
                self.assertEqual(reply,'CLEANUP_CHANGED')
                self.assertEqual(code,1)
                self.assertNotIn('QA retry ready after bounded round cleanup',markers)


if __name__=='__main__':unittest.main()
