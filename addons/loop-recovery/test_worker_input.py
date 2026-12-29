"""Worker hook and real flock ordering; no Android or remote operations."""
import contextlib
import fcntl
import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
import types
import sys
import unittest
from unittest.mock import patch

HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('worker_input',HERE/'worker_input.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)


class Shutdown(BaseException):pass
class IdentityError(RuntimeError):pass


class Hook(unittest.TestCase):
    def setUp(self):
        self.temp=self.enterContext(tempfile.TemporaryDirectory());self.calls=[]
        self.env={'Path':Path,'__file__':str(Path(self.temp)/'script_host.py'),'RuntimeIdentityError':IdentityError,
                  'stat':__import__('stat'),'hashlib':hashlib,'sys':__import__('sys'),'re':__import__('re')}
        exec(w.HOOK_TEMPLATE.replace('@HELPER_SHA@','a'*64),self.env)
    def call(self,result=None,error=None):
        outer=self
        class Probe:
            def adb(self,args,timeout):
                outer.calls.append((args,timeout))
                if error:raise error
                return result
        return self.env['_worker_input_boot'](Probe(),Path(self.temp),3,{'run_id':'r'},11)
    def test_healthy_boot_keeps_exact_original_probe(self):
        self.assertEqual(self.call('1'),'1');self.assertEqual(self.calls,[(['shell','getprop','sys.boot_completed'],6)])
    def test_absent_optional_helper_retains_zero_boot(self):self.assertEqual(self.call('0'),'0')
    def test_absent_helper_preserves_original_transport_failure(self):
        error=RuntimeError('transport unavailable')
        with self.assertRaises(RuntimeError)as caught:self.call(error=error)
        self.assertIs(caught.exception,error)
    def test_identity_change_and_shutdown_are_not_converted(self):
        for error in (IdentityError('owner changed'),Shutdown()):
            with self.subTest(error=type(error).__name__),self.assertRaises(type(error)):self.call(error=error)
    def install_fake_helper(self,source,**attrs):
        raw=source.encode();info=types.SimpleNamespace(st_mode=0o100600,st_uid=0,st_nlink=1,st_dev=1,st_ino=2,st_size=len(raw),st_mtime_ns=1)
        path=types.SimpleNamespace(exists=lambda:True,lstat=lambda:info,read_bytes=lambda:raw)
        self.env['Path']=lambda _:types.SimpleNamespace(with_name=lambda _:path)
        self.env['__name__']='_worker_hook_test'
        exec(w.HOOK_TEMPLATE.replace('@HELPER_SHA@',hashlib.sha256(raw).hexdigest()),self.env)
        h=types.SimpleNamespace(RuntimeIdentityError=IdentityError,**attrs)
        h._WorkerInputOwnerError=self.env['_WorkerInputOwnerError']
        self.enterContext(patch.dict(sys.modules,{'_worker_hook_test':h}))
    def test_second_acquisition_identity_error_propagates(self):
        self.install_fake_helper('def worker_boot(h,*args):\n raise h.RuntimeIdentityError("changed")\n')
        with self.assertRaises(IdentityError):self.call('0')
    def test_second_acquisition_preserves_original_error_object(self):
        original=ValueError('registered identity changed')
        self.install_fake_helper('def worker_boot(h,*args):\n raise h._WorkerInputOwnerError(h.failure)\n',failure=original)
        with self.assertRaises(ValueError)as caught:self.call('0')
        self.assertIs(caught.exception,original)
    def test_helper_shutdown_propagates(self):
        self.install_fake_helper('def worker_boot(h,*args):\n raise h.stop\n',stop=Shutdown())
        with self.assertRaises(Shutdown):self.call('0')


class Gate(unittest.TestCase):
    def setUp(self):
        self.temp=self.enterContext(tempfile.TemporaryDirectory());path=Path(self.temp)/'operation.lock';path.touch()
        self.worker=self.enterContext(path.open('rb'));self.control=self.enterContext(path.open('rb'));self.calls=[]
        self.adapter=types.SimpleNamespace(lock=self.worker,final_dispatch_guard=lambda:self.calls.append('guard'))
    def test_stop_already_owns_exclusive_gate_prevents_dispatch(self):
        fcntl.flock(self.control,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with self.assertRaises(BlockingIOError):w.dispatch_under_host_gate(self.adapter,{},lambda p:self.calls.append('command'))
        self.assertEqual(self.calls,[])
    def test_stop_cannot_acknowledge_until_short_command_finishes(self):
        def dispatch(proof):
            with self.assertRaises(BlockingIOError):fcntl.flock(self.control,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.calls.append('command');return 'done'
        self.assertEqual(w.dispatch_under_host_gate(self.adapter,{},dispatch),'done')
        fcntl.flock(self.control,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.assertEqual(self.calls,['guard','command'])
    def test_changed_run_cancels_and_releases_gate(self):
        def stop():raise Shutdown()
        self.adapter.final_dispatch_guard=stop
        with self.assertRaises(Shutdown):w.dispatch_under_host_gate(self.adapter,{},lambda p:self.calls.append('command'))
        fcntl.flock(self.control,fcntl.LOCK_EX|fcntl.LOCK_NB);self.assertEqual(self.calls,[])
    def test_unknown_command_exception_releases_gate_without_retry(self):
        def fail(p):self.calls.append('command');raise TimeoutError()
        with self.assertRaises(TimeoutError):w.dispatch_under_host_gate(self.adapter,{},fail)
        fcntl.flock(self.control,fcntl.LOCK_EX|fcntl.LOCK_NB);self.assertEqual(self.calls,['guard','command'])


class WorkerOwned(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:');self.addCleanup(self.db.close)
        self.db.execute('CREATE TABLE runs(id,state,iteration,config,current)')
        self.config={'run_id':'r','expected_container_id':'a'*64,'source':'source','verify_apk':True,
                     'identity_reservations':True,'shared_app':True,'repeat_count':0}
        self.db.execute('INSERT INTO runs VALUES(?,?,?,?,1)',('r','waiting',11,json.dumps(self.config)))
        self.held=False;self.calls=[]
        outer=self
        def current(folder,config):
            row=self.db.execute('SELECT id,state,config FROM runs WHERE current=1').fetchone()
            if row is None or row[0]!='r'or row[1]=='stopped'or json.loads(row[2])!=config:raise Shutdown()
        class OwnerError(Exception):
            def __init__(self,original):self.original=original
        self.h=types.SimpleNamespace(recovery_current=current,db=lambda folder:contextlib.nullcontext(self.db),_WorkerInputOwnerError=OwnerError)
        manager=types.SimpleNamespace(context=types.SimpleNamespace(state_root=Path('/native')))
        @contextlib.contextmanager
        def owned(**kwargs):
            self.held=True
            try:yield manager
            finally:self.held=False
        self.probe=types.SimpleNamespace(owned_manager=owned,manager=manager)
        self.native=types.SimpleNamespace(SOURCES={hashlib.sha256(b'source').hexdigest()},private_inode=lambda p:('dev','inode'))
        self.enterContext(patch.object(w,'load_native',return_value=self.native));self.enterContext(patch.object(w,'verify_bundle',return_value='base'))
        self.adapter=types.SimpleNamespace(__enter__=lambda self:self,__exit__=lambda self,*args:None)
        class Adapter:
            def __enter__(self):return self
            def __exit__(self,*args):return None
        self.enterContext(patch.object(w,'make_adapter',return_value=Adapter()))
    def call(self):return w.worker_boot(self.h,self.probe,Path('/unused'),3,self.config,11)
    def test_hook_runs_synchronously_under_native_ownership(self):
        def execute(adapter,allow_apply):
            self.assertTrue(self.held);self.assertTrue(allow_apply);self.calls.append('execute')
            return {'ok':False,'status':'blocked'}
        self.native.execute=execute
        self.assertFalse(self.call());self.assertEqual(self.calls,['execute']);self.assertFalse(self.held)
    def test_stop_or_new_assignment_before_hook_never_enters_native(self):
        self.native.execute=lambda *args,**kwargs:self.fail('unexpected execution')
        for column,value in [('state','stopped'),('id','new')]:
            with self.subTest(column=column):
                self.db.execute('UPDATE runs SET '+column+'=?',(value,))
                with self.assertRaises(Shutdown):self.call()
                self.db.execute('UPDATE runs SET id="r",state="waiting"')
    def test_stop_during_native_hook_propagates_normal_shutdown(self):
        def execute(*args,**kwargs):
            self.db.execute('UPDATE runs SET state="stopped"');self.h.recovery_current(None,self.config)
        self.native.execute=execute
        with self.assertRaises(Shutdown):self.call()
        self.assertFalse(self.held)
    def test_cooldown_does_not_repeat_probe(self):
        self.native.execute=lambda *args,**kwargs:self.calls.append('execute')or {'ok':False,'status':'blocked'}
        self.assertFalse(self.call());self.assertFalse(self.call());self.assertEqual(self.calls,['execute'])
    def test_native_lock_replacement_during_acquisition_blocks(self):
        values=iter([('dev','old'),('dev','new')]);self.native.private_inode=lambda p:next(values)
        self.native.execute=lambda *args,**kwargs:self.fail('replaced lock executed')
        with self.assertRaisesRegex(RuntimeError,'native_lock_replaced'):self.call()
        self.assertFalse(self.held)
    def test_acquisition_error_is_marked_for_original_propagation(self):
        original=ValueError('identity changed')
        @contextlib.contextmanager
        def fail(**kwargs):raise original;yield
        self.probe.owned_manager=fail
        with self.assertRaises(self.h._WorkerInputOwnerError)as caught:self.call()
        self.assertIs(caught.exception.original,original)
    def test_queued_start_is_left_to_original_wait(self):
        self.db.execute('UPDATE runs SET state="queued"')
        self.native.execute=lambda *args,**kwargs:self.fail('queued probe')
        self.assertFalse(self.call());self.assertFalse(self.held)


class Sources(unittest.TestCase):
    def test_generic_distribution_restores_exact_checked_in_worker(self):
        import worker_distribution as distribution
        manifest=json.loads((HERE/'worker-input-release.json').read_text())
        sha=hashlib.sha256((HERE/'worker_input.py').read_bytes()).hexdigest()
        self.assertEqual(manifest['helpers']['worker_input.py'],sha)
        source=(HERE.parents[1]/'qa/script_host.py').read_text()
        base=hashlib.sha256(source.encode()).hexdigest()
        values={distribution.REGISTRY:json.dumps({'schema':'dev.xenoid.worker-input-distribution/v1',
            'bundle_id':distribution.BUNDLE_ID,'hosts':[123]}).encode(),
            **{name:(HERE/name).read_bytes()for name in distribution.HELPERS}}
        with patch.object(distribution.os.path,'lexists',return_value=True),patch.object(distribution,'read',side_effect=lambda p:values[p.name]):
            transformed=distribution.adapt({'script_host.py':source,'untouched':'same'},123)
        text=transformed['script_host.py']
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(),manifest['workers'][base])
        self.assertEqual(w.original_worker(text,sha),base)
        self.assertEqual(transformed['untouched'],'same');compile(text,'worker','exec')
        with self.assertRaises(RuntimeError):w.original_worker(text.replace('repeat_count','wrong_count',1),sha)


if __name__=='__main__':unittest.main()
