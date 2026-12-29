"""Pure waiting-input protocol tests. No host, Android or service actions."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest

HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('waiting_input',HERE/'waiting_input.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)


def sample(second=False,healthy=False):
    runtime={'pid':100,'start_ticks':1000,'namespace':'pid:[100]','cid':'a'*64}
    records='\n\n'.join('S: Sysfs=/devices/virtual/input/'+s+'\nH: Handlers='+e+' 'for e,s in [('event17','input93'),('event18','input94')])
    return {'runtime':runtime,'service':{'pid':30 if healthy else 20,'start_ticks':3000 if healthy else 2000,'state':'S'},
        'input_sha256':w.INPUT_SHA,'overlay_sha256':w.OVERLAY_SHA,'uid':[0]*4,'fds':['/dev/uinput']*2,'uinput':'a:df',
        'events':'event17 input93\nevent18 input94','sysfs':{'event17':'13:81','event18':'13:82'},
        'nodes':{'event17':'character device|660|0|1004|1|5|100|d:51'if healthy else None,
                 'event18':'character device|660|0|1004|1|5|101|d:52'},
        'directory':['event17','event18']if healthy else['event18'],'real_input':records,'visible_input':records if healthy else'',
        'service_state':'running','boot':'1'if healthy else'0','zygote':'running'if healthy else'restarting',
        'package_service':'Service package: found'if healthy else'Service package: not found',
        'activity_service':'Service activity: found'if healthy else'Service activity: not found',
        'exits':[{'pid':502 if second else 501,'parent':100,'start_ticks':7000 if second else 6000,'state':'Z',
                  'exit_code':32512,'namespace':'pid:[100]','observed_at':102 if second else 100}],
        'wall':102 if second else 100,'monotonic':2 if second else 0}


class Fake:
    waiting_boundary_proven=False
    def __init__(self):self.runtime=sample()['runtime'];self.row=('run','waiting',11,'{}');self.now=0;self.deadline=20;self.n=0;self.claims=0;self.calls=0
    def guard(self,**kwargs):pass
    def sample(self,post=False):
        self.n+=1;return sample(second=self.n>=2,healthy=post)
    def sleep(self,n):self.now+=n
    def monotonic(self):return self.now
    def consume(self,p):self.claims+=1
    def dispatch(self,p):self.calls+=1;return w.MARKER
    def post_ready(self,s):return [(50,5000),(51,5001)]


class Policy(unittest.TestCase):
    def test_assigned_package_requires_unique_exact_pm_path(self):
        path='/data/app/random/app/base.apk';line='package:'+path+'=com.example.vpn'
        self.assertEqual(w.assigned_package(line,path),'com.example.vpn')
        for raw,configured in [(line+'\n'+line,None),('package:/data/app/other/base.apk=com.other.vpn',None),(line,'com.foreign.app')]:
            with self.subTest(raw=raw,configured=configured),self.assertRaises(RuntimeError):w.assigned_package(raw,path,configured)
    def test_generic_pairs_are_derived(self):
        a,b=sample(),sample(True);proof=w.fault_pair(a,b,a['runtime'])
        script=w.dispatch_script(proof,120)
        self.assertIn('input93/event17/dev',script);self.assertNotIn('input83',script)
        self.assertEqual(script.count('setprop ctl.restart vendor.inputflinger-hal'),1)
        self.assertNotIn('mknod',script);self.assertNotIn('clear ',script)
    def test_single_or_old_namespace_exit_is_rejected(self):
        a,b=sample(),sample(True);b['exits']=copy.deepcopy(a['exits'])
        with self.assertRaisesRegex(RuntimeError,'repeated_exit'):w.fault_pair(a,b,a['runtime'])
        b=sample(True);b['exits'][0]['namespace']='pid:[foreign]'
        with self.assertRaisesRegex(RuntimeError,'exit_unproven'):w.fault_pair(a,b,a['runtime'])
    def test_healthy_waiting_and_zero_nodes_are_rejected(self):
        for change in ({'boot':'1'},{'directory':[]},{'visible_input':'host inputs'}):
            with self.subTest(change=change):
                a=sample();a.update(change)
                with self.assertRaises(RuntimeError):w.fault_pair(a,sample(True),a['runtime'])
    def test_wrong_node_service_binary_or_uid_is_rejected(self):
        for change in ({'input_sha256':'b'*64},{'uid':[1000]*4},{'uinput':'a:de'},
                       {'nodes':{'event17':None,'event18':'symbolic link|660|0|1004|1|5|101|d:52'}}):
            with self.subTest(change=change):
                a=sample();a.update(change)
                with self.assertRaises(RuntimeError):w.fault_pair(a,sample(True),a['runtime'])
    def test_runtime_and_manifest_change_rejected(self):
        a,b=sample(),sample(True);b['runtime']={**b['runtime'],'pid':101}
        with self.assertRaisesRegex(RuntimeError,'runtime_changed'):w.fault_pair(a,b,a['runtime'])
        b=sample(True);b['events']='event18 input94\nevent17 input93'
        with self.assertRaisesRegex(RuntimeError,'fault_changed'):w.fault_pair(a,b,a['runtime'])
    def test_current_native_adapter_cannot_enable_apply(self):
        self.assertFalse(w.WaitingNative.waiting_boundary_proven)
        adapter=Fake();result=w.execute(adapter,allow_apply=True)
        self.assertFalse(result['ok']);self.assertEqual(result['reason'],'waiting_input_cooperative_boundary_missing')
        self.assertEqual((adapter.claims,adapter.calls),(0,0))
    def test_readonly_detection_does_not_consume(self):
        adapter=Fake();self.assertTrue(w.execute(adapter)['eligible']);self.assertEqual((adapter.claims,adapter.calls),(0,0))
    def test_future_proven_adapter_protocol_dispatches_once(self):
        adapter=Fake();adapter.waiting_boundary_proven=True
        result=w.execute(adapter,allow_apply=True)
        self.assertTrue(result['ok']);self.assertFalse(result['round_success']);self.assertEqual((adapter.claims,adapter.calls),(1,1))
    def test_unknown_dispatch_reply_never_retries(self):
        adapter=Fake();adapter.waiting_boundary_proven=True
        def fail(proof):adapter.calls+=1;raise TimeoutError()
        adapter.dispatch=fail
        result=w.execute(adapter,allow_apply=True)
        self.assertEqual(result['status'],'unconfirmed_no_replay');self.assertEqual((adapter.claims,adapter.calls),(1,1))
    def test_same_runtime_claim_rejects_repeated_invocation(self):
        adapter=Fake();adapter.waiting_boundary_proven=True
        def once(proof):
            if adapter.claims:raise FileExistsError()
            adapter.claims+=1
        adapter.consume=once
        self.assertTrue(w.execute(adapter,allow_apply=True)['ok'])
        result=w.execute(adapter,allow_apply=True);self.assertFalse(result['ok']);self.assertEqual(adapter.calls,1)

    def test_sandbox_inventory_includes_failed_and_activating(self):
        unit='xenoid-script-sandbox-3-abc.service'
        with tempfile.TemporaryDirectory()as temp:
            root=Path(temp);group='/system.slice/'+unit;path=root/group.lstrip('/');path.mkdir(parents=True)
            (path/'cgroup.procs').write_text('99\n')
            def run(args,**kwargs):
                text=(unit+' loaded failed failed\n')if args[1]=='list-units'else(
                    'ActiveState=failed\nSubState=failed\nMainPID=0\nControlPID=0\nControlGroup='+group+'\n')
                return types.SimpleNamespace(returncode=0,stdout=text.encode())
            with self.assertRaisesRegex(RuntimeError,'sandbox_active'):w.no_sandboxes(3,run,root)
            (path/'cgroup.procs').write_text('')
            self.assertTrue(w.no_sandboxes(3,run,root))
            def activating(args,**kwargs):
                result=run(args,**kwargs)
                if args[1]=='show':result.stdout=result.stdout.replace(b'ActiveState=failed',b'ActiveState=activating')
                return result
            with self.assertRaisesRegex(RuntimeError,'sandbox_active'):w.no_sandboxes(3,activating,root)

    def test_real_shell_rejects_late_boot_pid_manifest_and_expiry(self):
        with tempfile.TemporaryDirectory()as temp:
            root=Path(temp);bin=root/'bin';bin.mkdir();state=root/'state';empty=root/'empty';empty.touch()
            mock=bin/'mock'
            mock.write_text('''#!/usr/bin/env python3
import json,os,sys
from pathlib import Path
name=Path(sys.argv[0]).name;a=sys.argv[1:];path=Path(os.environ['FAKE_STATE']);s=json.loads(path.read_text());out=''
if name=='getprop':
 k=a[0];s[k]=s.get(k,0)+1
 out={'sys.boot_completed':('1' if os.environ.get('LATE_BOOT')=='1' and s[k]>1 else '0'),'init.svc.zygote':'restarting','init.svc.vendor.inputflinger-hal':'running','init.svc_debug_pid.vendor.inputflinger-hal':('30' if os.environ.get('LATE_PID')=='1' and s[k]>1 else '20')}[k]
elif name=='awk':out='2000' if a[-1].endswith('/stat') else '0 0 0 0'
elif name=='readlink':out='/dev/uinput' if '/fd/'in a[0]else'/system/bin/xenoid-input'
elif name=='sha256sum':out=(os.environ['INPUT_HASH']if'/proc/'in a[0]else os.environ['OVERLAY_HASH'])+'  '+a[0]
elif name=='cat':
 k=a[0];s[k]=s.get(k,0)+1
 out={'/mnt/vendor/persist_staging/input_events':'event17 input93\\nevent18 input94','/sys/class/input/input93/event17/dev':'13:81','/sys/class/input/input94/event18/dev':'13:82'}[k]
 if k.endswith('input_events')and s[k]>1 and os.environ.get('LATE_EVENTS')=='1':out='event17 input999\\nevent18 input94'
elif name=='ls':out='event18'
elif name=='stat':out='character device|660|0|1004|1|5|101|d:52'
elif name=='date':out=os.environ['FAKE_NOW']
elif name=='setprop':s['action']=s.get('action',0)+1
path.write_text(json.dumps(s))
if out:print(out)
''');mock.chmod(0o755)
            for name in ('getprop','awk','readlink','sha256sum','cat','ls','stat','date','setprop'):(bin/name).symlink_to(mock)
            env={**os.environ,'PATH':str(bin)+os.pathsep+os.environ['PATH'],'FAKE_STATE':str(state),
                 'INPUT_HASH':w.INPUT_SHA,'OVERLAY_HASH':w.OVERLAY_SHA,'FAKE_NOW':'100'}
            a,b=sample(),sample(True);script=w.dispatch_script(w.fault_pair(a,b,a['runtime']),120).replace('/proc/bus/input/devices',str(empty))
            for change in ({},{'LATE_BOOT':'1'},{'LATE_PID':'1'},{'LATE_EVENTS':'1'},{'FAKE_NOW':'121'}):
                state.write_text('{}');run=subprocess.run(['/bin/sh','-c',script],env={**env,**change},capture_output=True,text=True)
                expected=0 if change else 1
                self.assertEqual(json.loads(state.read_text()).get('action',0),expected,(change,run.stdout,run.stderr))
                self.assertEqual(w.MARKER in run.stdout,bool(expected))


if __name__=='__main__':unittest.main()
