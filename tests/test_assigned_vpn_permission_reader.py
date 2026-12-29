"""An unreadable, caller-bound permission dialog cancels only its own app."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_assigned_vpn_connection as support

m = support.vpn
FIXTURE = json.loads((Path(__file__).parent / 'fixtures/permission_windows/unreadable-owned-permission-2-3.json').read_text())
NO_VPN = ('Current Networks:\n  NetworkAgentInfo{network{101} ni{ETHERNET CONNECTED} '
          'nc{[ Transports: ETHERNET Capabilities: INTERNET&VALIDATED ]} lp{{}}}\nNetwork Requests:\n')


def translated():
    v = copy.deepcopy(FIXTURE)
    for key in ('focus', 'activities'):
        v[key] = (v[key].replace(v['main'], support.MAIN).replace(v['package'], support.PACKAGE)
                  .replace('u0a97', 'u0a123').replace('10097', str(support.UID)).replace(v['pid'], '2417'))
    v.update(package=support.PACKAGE, main=support.MAIN, uid=support.UID, pid='2417')
    return v


def parsed(v):
    return m.owned_unreadable_permission(v['focus'], v['activities'], v['package'], v['main'], v['uid'], v['pid'])


class PermissionAndroid(support.Android):
    def __init__(self):
        super().__init__()
        self.fixture = translated()
        self.unreadable = True
        self.close_commands = []
        self.reply = 'PERMISSION_CLOSED'
        self.passive_network = NO_VPN
        self.passive_pid = '2417'
        self.activity_reads = 0
        self.after_first_activity = None

    def inspect_window(self, **kwargs):
        if self.unreadable:
            raise RuntimeError('Android UI inspection failed: ui_reader_timeout')
        return super().inspect_window(**kwargs)

    def adb(self, args, timeout=None):
        if args == ['shell', 'dumpsys', 'window', 'displays']:
            return self.fixture['focus']
        if args == ['shell', 'dumpsys', 'activity', '-a', 'activities']:
            self.activity_reads += 1
            value = self.fixture['activities']
            if self.activity_reads == 1 and self.after_first_activity:
                self.after_first_activity(self)
            return value
        if args == ['shell', 'cat', '/proc/uptime']:
            return '100.00 50.00'
        if len(args) == 2 and args[0] == 'shell' and args[1].startswith('timeout '):
            self.close_commands.append((args, timeout))
            if isinstance(self.reply, Exception):
                raise self.reply
            if self.reply == 'PERMISSION_CLOSED':
                self.unreadable = False
            return self.reply
        if self.unreadable and args == ['shell', 'dumpsys', 'connectivity']:
            return self.passive_network
        if self.unreadable and args == ['shell', 'pidof', support.PACKAGE]:
            return self.passive_pid
        return super().adb(args, timeout)


class PermissionProofTests(unittest.TestCase):
    def test_exact_recorded_request_has_owned_same_task_chain(self):
        result = parsed(FIXTURE)
        self.assertEqual(result[:2], ('a31f4ca', 'ActivityRecord{218769021 u0 com.android.permissioncontroller/.permission.ui.GrantPermissionsActivity t1596}'))
        self.assertEqual(result[3], 3)
        self.assertRegex(result[2], '^[a-f0-9]{64}$')

    def test_foreign_requester_user_result_task_main_or_process_reject(self):
        changes = (
            ('launchedFromUid=10097', 'launchedFromUid=10098'),
            ('launchedFromPackage=com.foxivpn.company', 'launchedFromPackage=org.other'),
            ('userId=0', 'userId=10'),
            ('resultWho=@android:requestPermissions:', 'resultWho=unrelated:'),
            ('t1596} resultWho=', 't1597} resultWho='),
            ('resultTo=ActivityRecord{244756954 u0 com.foxivpn.company/com.xdvpn.app.MainActivity',
             'resultTo=ActivityRecord{244756954 u0 com.foxivpn.company/org.other.Main'),
            ('1499081:com.foxivpn.company/u0a97', '1499082:com.foxivpn.company/u0a97'),
            ('android.content.pm.action.REQUEST_PERMISSIONS', 'android.intent.action.VIEW'),
            ('com.google.android.gms.ads.AdActivity', 'org.other.Overlay'),
        )
        for before, after in changes:
            v = copy.deepcopy(FIXTURE); self.assertIn(before, v['activities']); v['activities'] = v['activities'].replace(before, after)
            with self.subTest(before=before):
                self.assertIsNone(parsed(v))

    def test_duplicate_focus_or_resumed_record_rejects(self):
        for key, line in (('focus', FIXTURE['focus'].splitlines()[0]),
                          ('activities', '    topResumedActivity=ActivityRecord{218769021 u0 com.android.permissioncontroller/.permission.ui.GrantPermissionsActivity t1596}')):
            v = copy.deepcopy(FIXTURE); v[key] += '\n'+line
            self.assertIsNone(parsed(v))

    def test_duplicate_requester_fields_and_intent_action_reject(self):
        launch='launchedFromUid=10097 launchedFromPackage=com.foxivpn.company launchedFromFeature=null userId=0'
        for field in ('launchedFromUid=99999', 'launchedFromPackage=org.other', 'userId=10'):
            for occurrence in (1, 2):
                v=copy.deepcopy(FIXTURE)
                hits=list(re.finditer(re.escape(launch),v['activities']))
                self.assertGreaterEqual(len(hits),occurrence)
                hit=hits[occurrence-1]
                v['activities']=v['activities'][:hit.start()]+launch+' '+field+v['activities'][hit.end():]
                with self.subTest(field=field,occurrence=occurrence):self.assertIsNone(parsed(v))
        v=copy.deepcopy(FIXTURE)
        v['activities']=v['activities'].replace('act=android.content.pm.action.REQUEST_PERMISSIONS ',
            'act=android.content.pm.action.REQUEST_PERMISSIONS act=android.intent.action.VIEW ',1)
        self.assertIsNone(parsed(v))


class PermissionRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.clock = support.Clock(); self.enterContext(patch.object(m, 'time', self.clock))
        self.device = PermissionAndroid(); self.cycle = m.Cycle(self.device); self.cycle.deadline = 200

    def test_reader_failure_cancels_owned_request_then_completes_original_cycle(self):
        self.assertEqual(self.cycle.run(200), 'connected')
        self.assertEqual(len(self.device.close_commands), 1)
        self.assertEqual((self.device.opened, self.device.closed, len(self.device.taps)), (1, 1, 1))
        self.assertIn('Assigned permission requester closed without clearing data; no permission granted', self.device.logs)
        self.assertIn('QA cycle completed successfully', self.device.logs)

    def test_unknown_close_is_consumed_and_cannot_replay_or_cleanup(self):
        for reply in ('PERMISSION_UNCONFIRMED', None, TimeoutError('reply lost')):
            device=PermissionAndroid();device.reply=reply;cycle=m.Cycle(device);cycle.deadline=200
            for _ in range(2):
                with self.subTest(reply=reply),self.assertRaises(m.FocusReadFailed):cycle.observe()
            self.assertEqual(len(device.close_commands),1)
            self.assertEqual(cycle.cleanup_failed_attempt(200),'unconfirmed')

    def test_foreign_requester_vpn_window_or_changed_second_proof_sends_nothing(self):
        def foreign(d):
            d.fixture['activities'] = d.fixture['activities'].replace('launchedFromUid=10123', 'launchedFromUid=10124')
        def window(d):
            d.fixture['focus'] = d.fixture['focus'].replace('u0 ', 'u10 ')
        def later(d):
            d.after_first_activity = lambda obj: obj.fixture.__setitem__('activities', obj.fixture['activities'].replace('t1596', 't1597'))
        def changed_pid(d):
            d.after_first_activity = lambda obj: setattr(obj, 'passive_pid', '9999')
        for change in (foreign, window, later, changed_pid, lambda d: setattr(d, 'passive_network', support.networks())):
            device=PermissionAndroid();cycle=m.Cycle(device);cycle.deadline=200;change(device)
            with self.subTest(change=change):self.assertIsNone(cycle.observe())
            self.assertFalse(device.close_commands)

    def test_prior_reopen_no_budget_or_connect_input_never_enters_new_path(self):
        for name,value in (('reopened', True), ('deadline', 20), ('sent', True), ('connect_count', 1), ('attempt', ('2417',1))):
            device=PermissionAndroid();cycle=m.Cycle(device);cycle.deadline=200;setattr(cycle,name,value)
            with self.subTest(name=name):self.assertIsNone(cycle.observe())
            self.assertFalse(device.close_commands);self.assertEqual(device.activity_reads,0)

    def test_healthy_flow_and_initial_main_keep_original_behavior(self):
        self.device.unreadable=False
        self.assertEqual(self.cycle.run(200),'connected')
        self.assertFalse(self.device.close_commands);self.assertEqual(self.device.activity_reads,0)
        device=PermissionAndroid();device.fixture['focus']=device.fixture['focus'].replace(m.NOTICE_WINDOW,support.MAIN)
        old_open=device.app_open
        def open_app():old_open();device.unreadable=False
        device.app_open=open_app
        cycle=m.Cycle(device)
        self.assertEqual(cycle.run(200),'connected');self.assertFalse(device.close_commands)


FAKE = r'''import hashlib,os,sys
from pathlib import Path
name=Path(sys.argv[0]).name;args=sys.argv[1:]
if name=='am':
 if args==['get-current-user']:print(os.getenv('USER_VALUE','0'))
 elif args==['force-stop','--user','0',os.environ['PKG']]:Path(os.environ['ACTION']).touch();Path(os.environ['ABSENT']).touch()
 else:sys.exit(2)
elif name=='cmd':
 if args[:2]==['package','path']:print('package:'+os.environ['APK'])
 else:print('package:'+os.environ['PKG']+' versionCode:732 uid:10123')
elif name=='sha256sum':
 if args:print(os.getenv('APK_HASH','a'*64)+'  '+args[0])
 else:print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()+'  -')
elif name=='pidof':
 if Path(os.environ['ABSENT']).exists():sys.exit(1)
 p=Path(os.environ['PID_COUNT']);n=int(p.read_text())+1 if p.exists() else 1;p.write_text(str(n));print(os.getenv('LATE_PID','2417') if n>1 else '2417')
elif name=='dumpsys':
 if args==['connectivity']:
  p=Path(os.environ['NETWORK_COUNT']);n=int(p.read_text())+1 if p.exists() else 1;p.write_text(str(n))
  if n==2 and os.getenv('CHANGED_ACTIVITIES'):Path(os.environ['LATE_ACTIVITIES']).write_text(os.environ['CHANGED_ACTIVITIES'])
  print(os.environ['NETWORK'])
 elif args==['activity','-a','activities']:
  path=Path(os.environ['LATE_ACTIVITIES']);print(path.read_text() if path.exists() else os.environ['ACTIVITIES'])
 elif args==['window','displays']:
  p=Path(os.environ['FOCUS_COUNT']);n=int(p.read_text())+1 if p.exists() else 1;p.write_text(str(n))
  value=os.environ['FOCUS']
  if n>1 and os.getenv('LATE_TOKEN'):value=value.replace('a31f4ca',os.environ['LATE_TOKEN'])
  print(value)
 else:sys.exit(2)
else:sys.exit(2)
if os.getenv('EXPIRE_DURING')==name:Path(os.environ['UPTIME']).write_text('1000.00 50.00\n')
if os.getenv('FAILED_TOOL')==name:sys.exit(1)
'''


class PermissionDispatchTests(unittest.TestCase):
    def run_guard(self,changes=None):
        device=PermissionAndroid();cycle=m.Cycle(device);cycle.deadline=200
        with patch.object(m,'time',support.Clock()):
            proof=cycle.passive_permission_after_reader_error(40)
            self.assertIsNotNone(proof)
            cycle.guarded_unreadable_permission_close(proof,30)
        words=shlex.split(device.close_commands[0][0][1]);body,args=words[6],words[7:]
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'uptime').write_text('100.00 50.00\n');body=body.replace('/proc/uptime',str(root/'uptime'))
            for name in ('am','cmd','sha256sum','pidof','dumpsys'):
                path=root/name;path.write_text('#!'+sys.executable+'\n'+FAKE);path.chmod(0o700)
            env=dict(os.environ,PATH=str(root)+os.pathsep+os.environ.get('PATH',''),PKG=support.PACKAGE,
                APK=cycle.check.identity[0],NETWORK=NO_VPN,ACTIVITIES=device.fixture['activities'],FOCUS=device.fixture['focus'],
                ACTION=str(root/'action'),ABSENT=str(root/'absent'),PID_COUNT=str(root/'pid'),FOCUS_COUNT=str(root/'focus'),
                NETWORK_COUNT=str(root/'network-count'),LATE_ACTIVITIES=str(root/'late-activities'),UPTIME=str(root/'uptime'))
            env.update(changes or {})
            result=subprocess.run(['/bin/sh','-c',body,*args],env=env,capture_output=True,text=True,timeout=10)
            return result,(root/'action').exists()

    def test_final_guest_proof_closes_only_assigned_requester(self):
        result,closed=self.run_guard()
        self.assertTrue(closed,result.stderr);self.assertEqual(result.stdout.strip(),'PERMISSION_CLOSED')

    def test_final_uid_task_window_network_pid_changes_prevent_dispatch(self):
        v=translated()
        changes=({'ACTIVITIES':v['activities'].replace('launchedFromUid=10123','launchedFromUid=10124')},
                 {'ACTIVITIES':v['activities'].replace('t1596','t1597')},
                 {'LATE_TOKEN':'deadbeef'}, {'NETWORK':support.networks()}, {'LATE_PID':'9999'}, {'FAILED_TOOL':'cmd'})
        for change in changes:
            with self.subTest(change=change):
                result,closed=self.run_guard(change)
                self.assertFalse(closed,result.stderr);self.assertEqual(result.stdout.strip(),'PERMISSION_SKIPPED')

    def test_final_hash_user_or_deadline_change_prevents_dispatch(self):
        for change in ({'APK_HASH':'b'*64},{'USER_VALUE':'10'}):
            result,closed=self.run_guard(change)
            self.assertFalse(closed);self.assertEqual(result.stdout.strip(),'PERMISSION_CHANGED')
        for tool in ('sha256sum','dumpsys'):
            result,closed=self.run_guard({'EXPIRE_DURING':tool})
            self.assertFalse(closed);self.assertEqual(result.stdout.strip(),'PERMISSION_SKIPPED')

    def test_requester_change_during_final_network_read_prevents_dispatch(self):
        original=translated()['activities']
        for old,new in (('launchedFromUid=10123','launchedFromUid=10124'),
                        ('resultWho=@android:requestPermissions:','resultWho=unrelated:'),
                        ('t1596','t1597')):
            with self.subTest(changed=old):
                result,closed=self.run_guard({'CHANGED_ACTIVITIES':original.replace(old,new)})
                self.assertFalse(closed,result.stderr)
                self.assertEqual(result.stdout.strip(),'PERMISSION_SKIPPED')


if __name__=='__main__':unittest.main()
