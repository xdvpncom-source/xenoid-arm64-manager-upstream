"""Portable mocked-I/O tests using the repository's original Broker API.

Every identity, native dump and command reply below is synthetic. No installed
SDK, private operation artifact, Android runtime or network is consulted.
"""
import contextlib,copy,hashlib,importlib.util,sys,tempfile,time,types,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
REPO=HERE.parents[2]
QA=REPO/'qa'
sys.path.insert(0,str(QA))

def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
h=load('public_close_original_worker',QA/'script_host.py')
g=load('public_close_recovery_helper',HERE/'system_anr_close.py')
c=load('public_close_recovery_contract',HERE/'system_contract.py')
shape=load('public_close_recovery_shapes',HERE/'test_contract.py')
CID='b'*64
PACKAGE='org.example.alternatevpn'
APK_PATH='/data/app/~~synthetic/org.example.alternatevpn-test/base.apk'
SYSTEM_PID=912
EPOCH='c'*64

def statline(pid,start):return str(pid)+' (synthetic) '+' '.join(['S']+['0']*18+[str(start)])
def history():return [{'seq':1,'time':'2000-01-01T00:00:01+00:00','iteration':10,'level':'error','message':'Iteration 10 failed (retry requested); next attempt in 10s'},{'seq':2,'time':'2000-01-01T00:00:02+00:00','iteration':11,'level':'error','message':'Iteration 11 failed (retry requested); next attempt in 10s'},{'seq':3,'time':'2000-01-01T00:00:03+00:00','iteration':12,'level':'info','message':'Iteration 12 started'}]
def routing():
 name='abcdef1 '+c.SYSTEM_TITLE
 return '''Input Dispatcher State:
  DispatchEnabled: true
  DispatchFrozen: false
  InputFilterEnabled: false
  Pointer Capture Requested: false
  Display: 0
    Windows:
      0: name='''+name+''', id=12, displayId=0, inputConfig=0x0, alpha=1, frame=[37,1221][1403,1898], globalScale=1, applicationInfo.name=system, applicationInfo.token=<null>, touchableRegion=[-1440,-3120][2880,6240], ownerPid=912, ownerUid=1000, dispatchingTimeout=5000ms, token=0x1234, touchOcclusionMode=USE_OPACITY
  Connections:
    0: channelName='''+name+''', status=NORMAL, monitor=false, responsive=true
  FocusedWindows:
    displayId=0, name='''+name+'''
Input Dispatcher State at time of last ANR:
'''
def xml():return '<displays><display id="0"><window id="7" type="TYPE_SYSTEM" title="Application Not Responding: system" active="true" focused="true" layer="4" bounds="[37,1221][1403,1898]"><node package="android" bounds="[37,1221][1403,1898]" visible-to-user="true"><node package="android" resource-id="android:id/aerr_close" bounds="[93,1646][1347,1814]" visible-to-user="true" enabled="true" clickable="true"/></node></window></display></displays>'

class Manager:
 def __init__(self):
  self.context=types.SimpleNamespace(instance_id='synthetic-instance',resource_tag='123456abcdef',state_root='/synthetic-state');self.depth=0;self.taps=[];self.unknown=False;self.adb_target='synthetic:5555'
 @contextlib.contextmanager
 def instance_operation_lock(self,**kwargs):
  if self.depth:raise AssertionError('recursive native ownership lock')
  self.depth+=1
  try:yield
  finally:self.depth-=1
 def _owned_container_record(self,**kwargs):return {'Id':CID,'State':{'Running':True,'Pid':222}},None
 def _userspace_runtime_epoch(self,**kwargs):return EPOCH
 def daemon_client(self,**kwargs):return self
 def tap(self,x,y):
  self.taps.append((x,y))
  if self.unknown:raise TimeoutError('synthetic unknown dispatch')
  return {'ok':True}

def entered(case,manager):
 value=manager.__enter__()
 case.addCleanup(manager.__exit__,None,None,None)
 return value


class Recovery(unittest.TestCase):
 def setUp(self):
  self.folder=Path(entered(self,tempfile.TemporaryDirectory()));self.manager=Manager();self.calls=[];self.commands=[];self.logs=[];self.legacy_reads=0;self.repairs=[];self.events=history();self.stage1=False;self.bad_route=False;self.command_unknown=False;self.command_code=0;self.result_fail=False
  self.config={'run_id':'a'*32,'source':(REPO/'addons/assigned-vpn/assigned_vpn.py').read_text(),'expected_container_id':CID,'instance_id':'synthetic-instance','resource_tag':'123456abcdef','package':PACKAGE,'android_user':0,'shared_app':True,'verify_apk':True,'assigned_apk':{'id':73,'sha256':'d'*64},'assigned_apk_size':654321,'interval':10,'command_timeout':60}
  self.broker=h.Broker(self.manager,lambda level,message:self.logs.append((level,message)),verify=lambda:self.manager,config=self.config,app_cache={})
  config_module=types.ModuleType('xenoid.config');config_module.InstanceError=type('InstanceError',(RuntimeError,),{});package=types.ModuleType('xenoid');package.__path__=[]
  entered(self,mock.patch.dict(sys.modules,{'xenoid':package,'xenoid.config':config_module}))
  entered(self,mock.patch.object(h.shutil,'which',return_value='/mock/adb'))
  entered(self,mock.patch.object(h.subprocess,'run',side_effect=self.adb_reply))
  self.broker.native_display_exec=self.native_reply
  self.broker.ensure_native_interaction=self.ready
  entered(self,mock.patch.object(h,'native_touch_point',side_effect=lambda dump,profile,x,y:(x,y,{'display_id':0})))
  for name,value in [('guest_record',{'init_pid':222,'init_start_ticks':345}),('producer',{'schema':'synthetic-producer','container_id':CID,'init_pid':222,'init_start_ticks':345}),('worker_drain',{'worker_children':0}),('no_reader',{'managed_ui_reader_processes':0}),('loaded_services',{'mapped_services':[{'path':'/system/framework/services.jar','device':'0:1','inode':123}],'classpath_services_present':False,'classpath_value_sha256':None})]:
   entered(self,mock.patch.object(g,name,side_effect=lambda *a,v=value,**kw:copy.deepcopy(v)))
  entered(self,mock.patch.object(g,'absence',side_effect=lambda *a:{'package':PACKAGE,'uid':10123,'main_pid_count':0,'child_pid_count':0,'assigned_uid_process_count':0,'complete_proc_scan':True}))
  entered(self,mock.patch.object(g,'history',side_effect=lambda *a:copy.deepcopy(self.events)))
 def adb_reply(self,args,**kwargs):
  self.assertEqual(args[:4],['/mock/adb','-s','synthetic:5555','shell']);self.assertIn('uiautomator dump --windows',args[4]);self.assertIn('timeout -s KILL',args[4]);self.legacy_reads+=1
  return types.SimpleNamespace(returncode=0,stdout=(xml()+'\nXENOID_UI_FOCUS_AFTER\n'+shape.display()).encode(),stderr=b'')
 def ready(self,manager,deadline,**kwargs):
  self.repairs.append(kwargs.get('repair'));return {'ready':True,'dump':self.input_dump(),'profile':{},'mapping':{'display_id':0,'logical_size':[1440,3120],'orientation':0}}
 def input_dump(self):return routing().replace('responsive=true','responsive=false')if self.bad_route else routing()
 def native_reply(self,manager,args,**kwargs):
  self.calls.append(args)
  if args==['dumpsys','window','displays']:text=shape.display()
  elif args==['dumpsys','window','windows']:text=shape.windows(PACKAGE)if self.stage1 else shape.block(0,'abcdef1',c.SYSTEM_TITLE,'SYSTEM_ERROR')
  elif args==['dumpsys','input']:text=self.input_dump()
  elif args==['dumpsys','activity','processes']:text='  *PERS* UID 1000 ProcessRecord{abc123 912:system/1000}\n    mCrashing=false null mNotResponding=false [com.android.server.am.AppNotRespondingDialog@deaf123] bad=false\n'
  elif args==['cmd','package','list','packages','--user','0','-f']:text='package:'+APK_PATH+'='+PACKAGE+'\npackage:/data/app/other/base.apk='+PACKAGE+'.prefix\n'
  elif 'stale-close-assigned-apk-scan'in args:
   self.assertEqual(args[:3],['/system/bin/timeout','-s','KILL']);self.assertTrue(args[3].isdigit());text=APK_PATH+'\n'
  elif 'system-anr-apk'in args:
   self.assertEqual(args[-1],PACKAGE);text='0\npackage:'+APK_PATH+'\npackage:'+PACKAGE+'.prefix versionCode:99 uid:10124\npackage:'+PACKAGE+' versionCode:0 uid:10123\n654321\n'+'d'*64+'  '+APK_PATH+'\n'
  elif 'assigned-anr-main'in args:text='333\n'+PACKAGE+'\n10123 10123 10123 10123\n'+statline(333,678)+'\n'
  elif args[:2]==['sh','-c']and'pidof system_server'in args[2]:text='912\nsystem_server\n1000 1000 1000 1000\n'+statline(912,567)+'\n'
  elif args[3:4]==['xenoid-assigned-anr-budget']:
   self.commands.append(args)
   if self.command_unknown:raise TimeoutError('synthetic unknown command')
   return types.SimpleNamespace(returncode=self.command_code,stdout=b'CLEANUP_CLOSED\n',stderr=b'')
  else:raise AssertionError('unexpected synthetic command: '+repr(args))
  return types.SimpleNamespace(returncode=0,stdout=text.encode(),stderr=b'')
 def run_helper(self,**kwargs):
  before=g.encoded(self.config)
  def current(folder,config,broker,deadline,iteration):
   self.assertEqual(g.encoded(config),before);self.assertEqual(iteration,12);self.assertLess(time.monotonic(),deadline)
  result=g.pre_round(h,self.broker,self.folder,9,self.config,12,c,current_check=kwargs.get('current_check',current),claims_factory=lambda folder:g.Claims(folder,owner_uid=__import__('os').getuid()),assigned_claims_factory=lambda folder:g.AssignedClaims(folder,owner_uid=__import__('os').getuid()))
  self.assertIs(self.broker.config,self.config);return result
 def test_stage1_dynamic_package_version_zero_one_command_no_ui(self):
  self.stage1=True;r=self.run_helper();self.assertEqual(r['status'],'assigned_closed',r);self.assertIs(r['command_acknowledged'],True);self.assertEqual(len(self.commands),1);self.assertIn(PACKAGE,self.commands[0]);self.assertFalse(self.manager.taps);self.assertEqual(self.legacy_reads,0)
  self.assertEqual(self.run_helper()['status'],'already_consumed');self.assertEqual(len(self.commands),1)
 def test_stage1_cold_none_hash_resolution_does_not_mutate_raw_config_or_cache(self):
  self.stage1=True;self.config.update(package=None,android_user=None);before=copy.deepcopy(self.config);r=self.run_helper();self.assertEqual(r['status'],'assigned_closed',r);self.assertEqual(self.config,before);self.assertEqual(self.broker.app_cache,{});self.assertTrue(any('stale-close-assigned-apk-scan'in a for a in self.calls))
 def test_stage1_unknown_is_spent_and_noninteger_ack_is_not_success(self):
  self.stage1=True;self.command_unknown=True;r=self.run_helper();self.assertEqual(r['status'],'unconfirmed');self.assertIsNone(r['input_sent']);self.assertEqual(self.run_helper()['status'],'already_consumed');self.assertEqual(len(self.commands),1)
 def test_stage1_typed_false_returncode_not_integer_zero(self):
  self.stage1=True;self.command_code=False;r=self.run_helper();self.assertEqual(r['status'],'unconfirmed');self.assertIsNone(r['command_acknowledged'])
 def test_stage2_actual_original_tap_and_callable_logger_after_full_guard(self):
  r=self.run_helper();self.assertEqual(r['status'],'close_sent',r);self.assertIs(r['input_sent'],True);self.assertEqual(len(self.manager.taps),1);self.assertEqual(self.legacy_reads,2);self.assertEqual(self.repairs,[False]);self.assertTrue(any(level=='action'for level,_ in self.logs));self.assertEqual(self.run_helper()['status'],'already_consumed');self.assertEqual(len(self.manager.taps),1)
 def test_stage2_cold_and_exact_current_cache_resolve_without_relabeling(self):
  self.config.update(package=None,android_user=None);key=self.broker.app_assignment_key();self.assertEqual(key[3],'current');self.broker.app_cache['resolution']=(key,PACKAGE);before=copy.deepcopy(self.broker.app_cache);r=self.run_helper();self.assertEqual(r['status'],'close_sent',r);self.assertEqual(self.broker.app_cache,before);self.assertIsNone(self.config['package']);self.assertFalse(any('stale-close-assigned-apk-scan'in a for a in self.calls))
 def test_failed_final_route_creates_no_claim_and_later_same_window_can_succeed(self):
  self.bad_route=True;r=self.run_helper();self.assertFalse(r['input_sent']);self.assertFalse(list(self.folder.glob('.stale-system-close-*.json')));self.assertFalse(self.manager.taps)
  self.bad_route=False;self.assertEqual(self.run_helper()['status'],'close_sent');self.assertEqual(len(self.manager.taps),1)
 def test_unknown_tap_spent_no_replay_and_record_error_does_not_mask_ack(self):
  self.manager.unknown=True;r=self.run_helper();self.assertIsNone(r['input_sent']);self.assertEqual(self.run_helper()['status'],'already_consumed');self.assertEqual(len(self.manager.taps),1)
 def test_result_record_failure_preserves_successful_ack(self):
  with mock.patch.object(g.Claims,'result',side_effect=OSError('synthetic result failure')):r=self.run_helper()
  self.assertEqual(r['status'],'close_sent',r);self.assertIs(r['input_sent'],True);self.assertIn('result_record_error',r);self.assertEqual(len(self.manager.taps),1)
 def test_no_failed_history_no_native_reads_and_identity_failure_propagates(self):
  self.events=[];self.assertEqual(self.run_helper()['status'],'not_applicable');self.assertEqual(self.calls,[]);self.assertEqual(self.legacy_reads,0)
  self.events=history()
  def changed(*args):raise h.RuntimeIdentityError('synthetic identity changed')
  with self.assertRaises(h.RuntimeIdentityError):self.run_helper(current_check=changed)
  self.assertFalse(self.manager.taps);self.assertFalse(list(self.folder.glob('.*.json')))
if __name__=='__main__':unittest.main()
