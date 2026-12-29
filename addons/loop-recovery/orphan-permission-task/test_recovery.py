"""Portable mocked-I/O core tests; every Android identity/dump is synthetic.

Uses only the public repository Broker and F88 addon assets. The private
installed-SDK ABI/field tests are deliberately separate. No RPC is performed.
"""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import json
import os
import re
import sys
import threading
from pathlib import Path
import tempfile
import time
import types
import unittest
from unittest import mock

HERE=Path(__file__).parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
g=load('orphan_worker_helper',HERE/'system_anr_close.py')
PRIOR_ORPHAN_SCAN=g.prior_orphan_claim
REPO=Path(os.environ.get('XENOID_PUBLIC_REPO',str(HERE.parents[2])))
QA=REPO/'qa'
sys.path.insert(0,str(QA))
public_worker=load('portable_public_broker',QA/'script_host.py')
ORIGINAL=REPO/'addons/loop-recovery/system-anr-close/system_anr_close.py'


class Claims:
    def __init__(self):self.intents={};self.results=[]
    def exists(self,key):return key in self.intents
    def consume(self,key,value):self.intents[key]=value;return 'claim'
    def result(self,name,value):self.results.append(copy.deepcopy(value))


class StageTests(unittest.TestCase):
    def setUp(self):
        self.v=json.loads((HERE/'synthetic-orphan-task.json').read_text());self.v.pop('synthetic')
        self.identity={**self.v['identity'],'sha256':'d'*64,'size':12345,'assignment_id':42}
        self.package=self.identity['package'];self.main=self.package+'/org.example.ui.MainActivity'
        self.config={'run_id':'a'*32,'package':self.package,'interval':10,'assigned_apk':{'id':42,'sha256':'d'*64}}
        self.calls=[];self.checks=0;self.sdk=[];self.claims=Claims();self.claim_factories=0
        self.offset=0;self.slow_check=False;self.slow_consume=False;self.partial_claim=False
        self.unknown=False;self.post_old=False;self.record_failure=False
        self.reply={'ok':True,'exitCode':0,'stdout':'','stderr':''}
        outer=self
        class SDK:
            # Synthetic transport shim, not an installed SDK ABI test.
            def root_exec(self,command,timeout=None):
                return self.request('POST','/root/exec',{'command':command},timeout=timeout)
            def request(self,method,path,body,timeout):
                outer.assertTrue(outer.lock_held)
                outer.sdk.append((method,path,body,timeout,len(outer.calls)))
                if outer.unknown:raise TimeoutError('unknown')
                return outer.reply
        self.manager=types.SimpleNamespace(_userspace_runtime_epoch=lambda **kw:'e'*64,daemon_client=lambda **kw:SDK())
        self.lock_held=False
        @contextlib.contextmanager
        def lock(**kwargs):
            self.lock_held=True
            try:yield
            finally:self.lock_held=False
        self.manager.instance_operation_lock=lock
        self.manager._owned_container_record=lambda **kw:({'Id':'b'*64,'State':{'Running':True}},None)
        def native(manager,args,**kwargs):
            self.calls.append(args);self.assertEqual(args[:3],['/system/bin/timeout','-s','KILL'])
            core=args[4:]
            if self.sdk and not self.unknown:
                if core==['dumpsys','activity','recents']:text='ACTIVITY MANAGER RECENT TASKS\n'+('id=74 userId=0 hasTask=true\n'if self.post_old else'')
                elif core==['dumpsys','activity','-a','activities']:text='ACTIVITY MANAGER ACTIVITIES\n'
                elif core==['dumpsys','window','windows']:text='WINDOW MANAGER WINDOWS\n'
                else:raise AssertionError(core)
            elif core==['dumpsys','window','displays']:text=self.v['focus']
            elif core==['dumpsys','activity','-a','activities']:text=self.v['activities']
            elif core==['dumpsys','activity','recents']:text=self.v['recents']
            elif core[:3]==['cmd','package','resolve-activity']:text=self.main+'\n'if '--brief'in core else self.v['resolved_main']
            elif core==['dumpsys','input']:text="Input Dispatcher State:\n  DispatchEnabled: true\n  DispatchFrozen: false\n  FocusedDisplayId: 0\n  FocusedApplications:\n    displayId=0, name='ActivityRecord{ab12 u0 com.android.permissioncontroller/.permission.ui.GrantPermissionsActivity t74}', dispatchingTimeout=5000ms\n  FocusedWindows: <none>\n"
            else:raise AssertionError(core)
            return types.SimpleNamespace(returncode=0,stdout=text.encode())
        self.config.update(expected_container_id='b'*64,command_timeout=60)
        self.broker=public_worker.Broker(self.manager,lambda _level,_message:None,config=self.config)
        self.broker.native_display_exec=native
        package=types.ModuleType('xenoid');package.__path__=[];config=types.ModuleType('xenoid.config');config.InstanceError=type('InstanceError',(Exception,),{})
        patch=mock.patch.dict(sys.modules,{'xenoid':package,'xenoid.config':config});patch.start();self.addCleanup(patch.stop)
        self.h=types.SimpleNamespace(foreground_window=lambda *args:('cd34','0','com.android.permissioncontroller','com.android.permissioncontroller.permission.ui.GrantPermissionsActivity'))
        self.events=[{'seq':10,'time':'2026-12-28T19:00:00+00:00','iteration':1,'level':'error','message':'Iteration 1 failed (retry requested); next attempt in 10s'},
                     {'seq':11,'time':'2026-12-28T19:00:01+00:00','iteration':2,'level':'info','message':'Iteration 2 started'},
                     {'seq':12,'time':'2026-12-28T19:00:02+00:00','iteration':2,'level':'output','message':'App opened: '+self.package},
                     {'seq':13,'time':'2026-12-28T19:04:30+00:00','iteration':2,'level':'error','message':'Iteration 2 failed (retry requested); next attempt in 10s'},
                     {'seq':14,'time':'2026-12-28T19:04:40+00:00','iteration':3,'level':'info','message':'Iteration 3 started'}]
        self.absent={'assigned_uid':10111,'main_child_count':0,'assigned_uid_process_count':0,'complete_proc_scan':True,
                     'permission_owner':{'pid':246,'uid':10155,'start_ticks':444}}
        self.platform={'init_pid':900,'init_start_ticks':999}
        self.realclock=time.monotonic
        for patch in (mock.patch.object(g,'apk',side_effect=lambda *a,**kw:copy.deepcopy(self.identity)),
                      mock.patch.object(g,'guest_record',return_value={'init_pid':900,'init_start_ticks':999}),
                      mock.patch.object(g,'orphan_absence',side_effect=lambda *a:copy.deepcopy(self.absent)),
                      mock.patch.object(g,'producer',return_value=self.platform),
                      mock.patch.object(g,'prior_orphan_claim',return_value=False),
                      mock.patch.object(g,'orphan_native_client_source',return_value={'sha256':g.ORPHAN_NATIVE_CLIENT_SHA}),
                      mock.patch.object(g,'history',side_effect=lambda *a:copy.deepcopy(self.events)),
                      mock.patch.object(g,'worker_drain',return_value={'worker_children':0}),
                      mock.patch.object(g,'no_reader',return_value={'managed_ui_reader_processes':0}),
                      mock.patch.object(g.time,'monotonic',side_effect=lambda:self.realclock()+self.offset)):
            patch.start();self.addCleanup(patch.stop)
    def check(self,*args):
        self.checks+=1
        if self.slow_check and self.checks==7:self.offset=11
    def factory(self,*args):
        self.claim_factories+=1;outer=self
        class Proxy:
            def exists(self,key):return outer.claims.exists(key)
            def consume(self,key,value):
                answer=outer.claims.consume(key,value)
                if outer.slow_consume:outer.offset=11
                if outer.partial_claim:raise OSError('partial')
                return answer
            def result(self,*args):
                if outer.record_failure:raise OSError('record')
                return outer.claims.result(*args)
        return Proxy()
    def run_stage(self,bound=True):
        with mock.patch.object(g,'ORPHAN_RELEASE_GATE',{'schema':'dev.xenoid.orphan-task-mechanism-release/v1','field_outcome_sha256':'f'*64,'field_outcome_canonical_sha256':'e'*64}if bound else None):
            return g._orphan_permission_stage(self.h,self.broker,Path('/unused'),7,self.config,3,
                clock=lambda:self.realclock()+self.offset,current_check=self.check,claims_factory=self.factory)
    def test_default_release_gate_blocks_before_claim_and_reads(self):
        result=self.run_stage(False);self.assertEqual(result['reason'],'orphan_task_release_unbound')
        self.assertFalse(self.calls);self.assertFalse(self.sdk);self.assertEqual(self.claim_factories,0)
    def test_three_parser_proofs_one_synthetic_sdk_call_then_verified_absence(self):
        result=self.run_stage();self.assertEqual(result['status'],'orphan_task_removed',result)
        self.assertEqual(len(self.sdk),1);self.assertIs(result['input_sent'],True)
        self.assertEqual(self.sdk[0][:2],('POST','/root/exec'));self.assertIn('/system/bin/cmd activity stack remove 74',self.sdk[0][2]['command'])
        self.assertEqual(len(self.claims.intents),1)
    def test_unknown_transport_spent_no_post_reads_or_replay(self):
        self.unknown=True;result=self.run_stage();self.assertIsNone(result['input_sent']);self.assertEqual(len(self.calls),self.sdk[0][-1])
        self.assertEqual(self.run_stage()['status'],'already_consumed');self.assertEqual(len(self.sdk),1)
    def test_ack_only_is_not_absence(self):
        self.post_old=True;result=self.run_stage();self.assertEqual(result['status'],'orphan_task_remove_sent');self.assertTrue(result['transport_acknowledged'])
    def test_actual_minimal_response_shape_permits_only_ro_absence_checks(self):
        self.reply={'ok':True,'stdout':''};self.post_old=True
        result=self.run_stage();self.assertEqual(result['status'],'orphan_task_remove_sent',result)
        self.assertTrue(result['transport_acknowledged']);self.assertFalse(result['command_exit_proved'])
        self.assertEqual(len(self.calls)-self.sdk[0][-1],3)
    def test_missing_exit_fields_can_still_prove_old_task_absent(self):
        self.reply={'ok':True,'stdout':''};result=self.run_stage()
        self.assertEqual(result['status'],'orphan_task_removed',result)
        self.assertFalse(result['command_exit_proved']);self.assertTrue(result['old_task_activity_window_absent'])
    def test_contradictory_or_malformed_responses_never_authorize_postreads(self):
        for reply in({'ok':1,'stdout':''},{'ok':True,'stdout':None},{'ok':True,'stdout':'extra'},
                      {'ok':True,'stdout':'','exit':False},{'ok':True,'stdout':'','exit':0,'exitCode':1},
                      {'ok':True,'stdout':'','stderr':'error'},{'ok':True,'stdout':'','errorCode':'failed'},
                      {'ok':True,'stdout':'','httpStatus':500}):
            self.claims.intents.clear();self.sdk.clear();self.calls.clear();self.reply=reply
            result=self.run_stage();self.assertIsNone(result['transport_acknowledged'],reply)
            self.assertEqual(len(self.calls),self.sdk[0][-1]);self.assertEqual(result['status'],'unconfirmed')
    def test_final_row_or_late_clock_failure_creates_no_claim(self):
        self.slow_check=True;result=self.run_stage();self.assertEqual(result['status'],'blocked',result);self.assertFalse(self.claims.intents);self.assertFalse(self.sdk)
    def test_slow_durability_spends_without_dispatching_stale_task(self):
        self.slow_consume=True;result=self.run_stage();self.assertTrue(result['claim_consumed']);self.assertFalse(self.sdk);self.assertFalse(result['dispatch_attempted'])
    def test_partial_claim_write_truth_unknown(self):
        self.partial_claim=True;result=self.run_stage();self.assertIsNone(result['claim_consumed']);self.assertFalse(self.sdk);self.assertTrue(self.claims.intents)
    def test_bool_ack_unknown_no_post_reads(self):
        self.reply['exitCode']=False;result=self.run_stage();self.assertIsNone(result['transport_acknowledged']);self.assertEqual(len(self.calls),self.sdk[0][-1])
    def test_result_write_error_keeps_ack_and_absence(self):
        self.record_failure=True;result=self.run_stage();self.assertEqual(result['status'],'orphan_task_removed');self.assertTrue(result['input_sent']);self.assertIn('result_record_error',result)
    def test_foreign_request_or_unknown_uid_scan_blocks_before_claim(self):
        self.v['activities']=self.v['activities'].replace('launchedFromUid=10111','launchedFromUid=10112')
        self.assertEqual(self.run_stage()['status'],'not_applicable');self.assertFalse(self.claims.intents)
    def test_runtime_identity_error_propagates(self):
        class RuntimeIdentityError(RuntimeError):pass
        self.h.RuntimeIdentityError=RuntimeIdentityError
        with mock.patch.object(g,'guest_record',side_effect=RuntimeIdentityError('changed')):
            with self.assertRaises(RuntimeIdentityError):self.run_stage()
    def test_late_task_or_unknown_absence_rejects_before_claim(self):
        calls=[0];old=g.orphan_absence
        def absent(*args):
            calls[0]+=1
            if calls[0]==3:raise RuntimeError('orphan_proc_scan_unknown')
            return old(*args)
        with mock.patch.object(g,'orphan_absence',side_effect=absent):result=self.run_stage()
        self.assertEqual(result['reason'],'orphan_proc_scan_unknown');self.assertFalse(self.claims.intents);self.assertFalse(self.sdk)
    def test_timeout_integer_boundary_can_shorten_without_false_plan_failure(self):
        self.slow_consume=False;consume=self.claims.consume
        def delayed(*args):
            answer=consume(*args);self.offset=2.1;return answer
        self.claims.consume=delayed
        result=self.run_stage();self.assertEqual(result['status'],'orphan_task_removed',result)
        self.assertEqual(len(self.sdk),1)
    def test_real_durable_claim_unknown_is_spent_and_cannot_replay(self):
        with tempfile.TemporaryDirectory()as folder:
            claims=g.OrphanClaims(folder,owner_uid=os.getuid());self.factory=lambda *args:claims;self.unknown=True
            result=self.run_stage();self.assertIsNone(result['input_sent']);self.assertEqual(len(self.sdk),1)
            files=list(Path(folder).glob('.orphan-leaf-task-remove-*.json'))
            self.assertEqual(len(files),2)
            for path in files:self.assertEqual(path.stat().st_mode&0o777,0o600)
            self.assertEqual(self.run_stage()['status'],'already_consumed');self.assertEqual(len(self.sdk),1)
    def test_third_proof_permission_owner_lifetime_change_is_not_new_authority(self):
        calls=[0]
        def absent(*args):
            calls[0]+=1;value=copy.deepcopy(self.absent)
            if calls[0]==3:value['permission_owner']['start_ticks']+=1
            return value
        with mock.patch.object(g,'orphan_absence',side_effect=absent):result=self.run_stage()
        self.assertEqual(result['reason'],'orphan_late_proof_changed');self.assertFalse(self.claims.intents);self.assertFalse(self.sdk)
    def test_same_unknown_task_window_recreation_cannot_consume_or_dispatch_again(self):
        self.unknown=True;self.run_stage();intent=copy.deepcopy(next(iter(self.claims.intents.values())))
        with tempfile.TemporaryDirectory()as folder:
            claims=g.OrphanClaims(folder,owner_uid=os.getuid());claims.consume(g.orphan_task_key(intent['proof']),intent)
            self.factory=lambda *args:claims;self.unknown=False;self.sdk.clear();self.calls.clear()
            self.v['focus']=self.v['focus'].replace('cd34','abcdef1')
            with mock.patch.object(g,'prior_orphan_claim',side_effect=PRIOR_ORPHAN_SCAN):result=self.run_stage()
            self.assertEqual(result['status'],'already_consumed',result);self.assertFalse(self.sdk)
            self.assertEqual(len(list(Path(folder).glob('.orphan-leaf-task-remove-*.json'))),1)
    def test_prior_generation_scan_does_not_veto_new_task_activity_or_owner(self):
        self.unknown=True;self.run_stage();intent=copy.deepcopy(next(iter(self.claims.intents.values())));proof=intent['proof']
        with tempfile.TemporaryDirectory()as folder:
            claims=g.OrphanClaims(folder,owner_uid=os.getuid());claims.consume(g.orphan_task_key(proof),intent)
            changed=copy.deepcopy(proof);changed['request']['window_token']='abcdef1'
            self.assertTrue(PRIOR_ORPHAN_SCAN(claims,changed,self.realclock()+5))
            for kind in('task','activity','owner'):
                changed=copy.deepcopy(proof)
                if kind=='task':
                    changed['task']['task_id']=changed['task']['root_task_id']=changed['request']['task_id']=2274
                elif kind=='activity':changed['task']['only_activity_record']=changed['request']['activity_record']='abcdef2'
                else:changed['absence']['permission_owner']['start_ticks']+=1
                with self.subTest(kind=kind):self.assertFalse(PRIOR_ORPHAN_SCAN(claims,changed,self.realclock()+5))
    def test_untrusted_partial_and_count_limited_claim_scan_blocks(self):
        self.unknown=True;self.run_stage();intent=copy.deepcopy(next(iter(self.claims.intents.values())));proof=intent['proof']
        with tempfile.TemporaryDirectory()as folder:
            claims=g.OrphanClaims(folder,owner_uid=os.getuid());name=claims.consume(g.orphan_task_key(proof),intent);path=Path(folder)/name
            path.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError,'untrusted'):PRIOR_ORPHAN_SCAN(claims,proof,self.realclock()+5)
            path.chmod(0o600);path.write_bytes(b'{')
            with self.assertRaisesRegex(RuntimeError,'scan_unknown'):PRIOR_ORPHAN_SCAN(claims,proof,self.realclock()+5)
            for n in range(65):(Path(folder)/('.orphan-leaf-task-remove-'+format(n,'064x')+'.json')).write_bytes(b'{}')
            with self.assertRaisesRegex(RuntimeError,'scan_limited'):PRIOR_ORPHAN_SCAN(claims,proof,self.realclock()+5)
    def test_final_prior_scan_clock_or_row_change_creates_no_claim(self):
        count=[0]
        def scan(*args):
            count[0]+=1
            if count[0]==2:self.offset=11
            return False
        with mock.patch.object(g,'prior_orphan_claim',side_effect=scan):result=self.run_stage()
        self.assertEqual(result['status'],'blocked',result);self.assertFalse(self.claims.intents);self.assertFalse(self.sdk)
    def test_final_prior_scan_followed_by_changed_row_creates_no_claim(self):
        scans=[0];pending=[False]
        def scan(*args):
            scans[0]+=1
            if scans[0]==2:pending[0]=True
            return False
        def check(*args):
            if pending[0]:raise RuntimeError('system_anr_current_run_changed')
        self.check=check
        with mock.patch.object(g,'prior_orphan_claim',side_effect=scan):result=self.run_stage()
        self.assertEqual(result['reason'],'system_anr_current_run_changed');self.assertFalse(self.claims.intents);self.assertFalse(self.sdk)
    def test_same_byte_new_inode_during_claim_parse_blocks_scan(self):
        self.unknown=True;self.run_stage();intent=copy.deepcopy(next(iter(self.claims.intents.values())));proof=intent['proof']
        with tempfile.TemporaryDirectory()as folder:
            claims=g.OrphanClaims(folder,owner_uid=os.getuid());name=claims.consume(g.orphan_task_key(proof),intent)
            path=Path(folder)/name;raw=path.read_bytes();loads=json.loads
            def changed(*args,**kwargs):
                value=loads(*args,**kwargs);replacement=Path(folder)/'replace';replacement.write_bytes(raw);replacement.chmod(0o600);os.replace(replacement,path);return value
            with mock.patch.object(g.json,'loads',side_effect=changed):
                with self.assertRaisesRegex(RuntimeError,'orphan_claim_changed'):PRIOR_ORPHAN_SCAN(claims,proof,self.realclock()+5)


class SourceAndScanTests(unittest.TestCase):
    def test_generation_key_ignores_run_source_and_checks_absence(self):
        # Private tests separately compare this key to the field actor.
        proof={'target':{'container_id':'b'*64,'run_id':'a'*32},'runtime_epoch':'c'*64,
               'apk':{'sha256':'d'*64,'uid':10111},'absence':{'permission_owner':{'pid':246,'start_ticks':444}},
               'task':{'task_id':74},'request':{'activity_record':'abc','window_token':'def','result_to':{'record':'123'}}}
        changed=copy.deepcopy(proof);changed['target']['run_id']='e'*32;changed['source_sha256']='f'*64
        self.assertEqual(g.orphan_task_key(proof),g.orphan_task_key(changed))
        self.assertFalse(g.orphan_task_removed(proof,'ACTIVITY MANAGER RECENT TASKS\nid=74 userId=0 hasTask=true\n','ACTIVITY MANAGER ACTIVITIES\n','WINDOW MANAGER WINDOWS\n'))
    def test_embedded_task_and_command_match_published_sources(self):
        for value,path,pin in((g.ORPHAN_TASK_CONTRACT_SOURCE,'task_contract.py',g.ORPHAN_TASK_CONTRACT_SHA),
                               (g.ORPHAN_TASK_COMMAND_SOURCE,'task_remove_command.py',g.ORPHAN_TASK_COMMAND_SHA)):
            self.assertEqual(value,(HERE/path).read_bytes());self.assertEqual(hashlib.sha256(value).hexdigest(),pin)
    def test_original_functions_change_only_explicit_boundary_and_orchestration(self):
        old={n.name:n for n in ast.parse(ORIGINAL.read_text()).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
        new={n.name:n for n in ast.parse((HERE/'system_anr_close.py').read_text()).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
        changed={n for n in old if ast.dump(old[n],include_attributes=False)!=ast.dump(new[n],include_attributes=False)}
        self.assertEqual(changed,{'predecessor_before_round','pre_round'})
        self.assertEqual(hashlib.sha256(g.ORPHAN_CONTRACT_SOURCE).hexdigest(),g.ORPHAN_CONTRACT_SHA)
        parent=(HERE/'task_contract.py').read_bytes()
        parent_functions={n.name:n for n in ast.parse(parent).body if isinstance(n,ast.FunctionDef)}
        projection_functions={n.name:n for n in ast.parse(g.ORPHAN_CONTRACT_SOURCE).body if isinstance(n,ast.FunctionDef)}
        self.assertEqual(set(projection_functions),{'integer','component','parse_request'})
        for name,value in projection_functions.items():
            self.assertEqual(ast.dump(value,include_attributes=False),ast.dump(parent_functions[name],include_attributes=False))
    def test_complete_all4_uid_scan_and_unknown_process_reject(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d);proc=root/'900/root/proc';proc.mkdir(parents=True)
            def put(pid,uids,name):
                p=proc/str(pid);p.mkdir(exist_ok=True)
                (p/'stat').write_text(str(pid)+' (some name) '+' '.join(['S']+['0']*18+['444'])+'\n')
                (p/'status').write_text('Uid:\t'+' '.join(map(str,uids))+'\n')
                (p/'cmdline').write_bytes(name.encode()+b'\0')
            put(246,[10155]*4,'com.android.permissioncontroller');put(321,[1000]*4,'system_server')
            real=Path
            with mock.patch.object(g,'Path',side_effect=lambda value:root if value=='/proc'else real(value)):
                result=g.orphan_absence({'init_pid':900},{'uid':10111,'package':'org.example._assigned'},{'pid':246,'uid':10155},time.monotonic()+3)
                self.assertTrue(result['complete_proc_scan'])
                put(321,[1000,1000,10111,1000],'unrelated')
                with self.assertRaisesRegex(RuntimeError,'assigned_process_present'):
                    g.orphan_absence({'init_pid':900},{'uid':10111,'package':'org.example._assigned'},{'pid':246,'uid':10155},time.monotonic()+3)
                (proc/'321/status').unlink()
                with self.assertRaisesRegex(RuntimeError,'scan_unknown'):
                    g.orphan_absence({'init_pid':900},{'uid':10111,'package':'org.example._assigned'},{'pid':246,'uid':10155},time.monotonic()+3)
    def test_uid_transition_during_same_pid_start_read_is_unknown(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d);proc=root/'900/root/proc';proc.mkdir(parents=True)
            for pid,uid,name in ((321,1000,'system_server'),(246,10155,'com.android.permissioncontroller')):
                p=proc/str(pid);p.mkdir();(p/'stat').write_text(str(pid)+' (some name) '+' '.join(['S']+['0']*18+['444'])+'\n')
                (p/'status').write_text('Uid:\t'+' '.join([str(uid)]*4)+'\n');(p/'cmdline').write_bytes(name.encode()+b'\0')
            real_path=Path;real_open=os.open;calls=[0]
            def opening(path,*args,**kwargs):
                if real_path(path)==proc/'321/stat':
                    calls[0]+=1
                    if calls[0]==2:(proc/'321/status').write_text('Uid:\t1000 1001 1000 1000\n')
                return real_open(path,*args,**kwargs)
            with mock.patch.object(g,'Path',side_effect=lambda value:root if value=='/proc'else real_path(value)),mock.patch.object(g.os,'open',side_effect=opening):
                with self.assertRaisesRegex(RuntimeError,'scan_changed'):
                    g.orphan_absence({'init_pid':900},{'uid':10111,'package':'org.example._assigned'},{'pid':246,'uid':10155},time.monotonic()+3)


if __name__=='__main__':unittest.main()
