"""Synthetic local publication fixtures; exact operator proof replay is optional."""
import importlib.util,json,os,sys,tempfile,types,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
s=importlib.util.spec_from_file_location('portable_registry_renderer',HERE/'registry_expansion.py');b=importlib.util.module_from_spec(s);s.loader.exec_module(b)
ADDON=Path(os.environ.get('XENOID_ORPHAN_ADDON',str(HERE)))
s=importlib.util.spec_from_file_location('portable_source_fixture',ADDON/'test_publisher.py');fixture=importlib.util.module_from_spec(s);s.loader.exec_module(fixture)
def gate(package):
 ids={str(n):format(n,'032x')for n in(1,2,3)};physical=json.dumps({'read_only':True,'runtime_actions':False,'host':{'status':'observed','profile':{'ok':True,'run_pins':ids}}},sort_keys=True).encode();functional=b'{"schema":"synthetic-only"}'
 value={'schema':'dev.xenoid.next-c40d-canary-source-and-functional-root-admission/v1','package_sha256':package,'host_id':19,'devices':3,'automatic_orphan_branch_live_trigger_proven':False,'cycles':{n:{'run_id':run,'full':1,'continued':1,'last_full_and_later':{'complete':True,'finished_event_id':10,'later_open_event_id':20,'iteration':1,'later_open_iteration':2}}for n,run in ids.items()}}
 for k in('all3_installed_next_new_generation_and_preserved_sdk_runtime','all3_strict_full_and_later_positive','all78_current_bindings_preserved','data_not_cleared_sdk_or_android_not_replaced','supports_preparing_separate_broad_plan'):value[k]=True
 evidence={'physical_source_proof':physical,'functional_proof':functional}
 for n,raw in evidence.items():value[n]={'raw_sha256':b.sha(raw)}
 return json.dumps(value,sort_keys=True).encode(),evidence

def load(source,path):
 compat=types.ModuleType('compatibility');compat.validate_panel=lambda *a,**k:None;m=types.ModuleType('synthetic_broad');m.__file__=str(path)
 with mock.patch.dict(sys.modules,{'compatibility':compat}):exec(compile(source,str(path),'exec'),m.__dict__)
 return m
class Registry(unittest.TestCase):
 def fixture(self,root,apply=True):
  case=fixture.Publisher();self.addCleanup(case.doCleanups);m,panel,companion=case.fixture(root)
  raw=(root/'release/controller_install.py').read_text();p=mock.patch.object(b,'PACKAGE',m.PACKAGE_ID);p.start();self.addCleanup(p.stop)
  proof,evidence=gate(m.PACKAGE_ID);source,binding=b.render(raw,[19,29],proof,expected_sha=b.sha(raw),expected_gate_sha=b.sha(proof),evidence=evidence)
  if apply:m.apply(m.plan(panel,companion,[19],owner=os.getuid()),root/'canary-archive',quiet=lambda:None)
  return load(source,root/'release/registry_expand.py'),panel,companion,raw,proof,evidence,binding
 def test_default_unbound_before_source_or_gate_authority(self):
  self.assertIsNone(b.PUBLISHER_SHA);self.assertIsNone(b.CANARY_GATE_SHA)
  with self.assertRaisesRegex(ValueError,'unbound'):b.render('source',[19],b'{}')
 def test_only_registry_changes_and_all_source_inodes_stay(self):
  with tempfile.TemporaryDirectory()as d:
   root=Path(d);m,panel,comp,_,_,_,binding=self.fixture(root)
   paths=[p for f in(panel,comp)for p in f.iterdir()if p.is_file()and p.name!=m.REGISTRY];before={str(p):(p.read_bytes(),p.stat().st_ino,p.stat().st_mtime_ns)for p in paths}
   value=m.plan(panel,comp,None,owner=os.getuid());changed=[p for p,v in value['desired'].items()if m.read(p,owner=os.getuid(),missing=True)[0]!=v]
   self.assertEqual(changed,[panel.resolve()/m.REGISTRY]);self.assertEqual(m.public_plan(value)['registry']['hosts'],[19,29]);self.assertFalse(binding['canary_error_branch_live_trigger_proven'])
   self.assertEqual(m.apply(value,root/'broad-archive',quiet=lambda:None)['files'],1);self.assertEqual(before,{str(p):(p.read_bytes(),p.stat().st_ino,p.stat().st_mtime_ns)for p in paths})
   self.assertFalse(m.apply(m.plan(panel,comp,None,owner=os.getuid()),root/'broad-archive',quiet=lambda:None)['changed'])
 def test_initial_f88_or_mode_repair_is_not_registry_only(self):
  for kind in('initial','mode','source'):
   with self.subTest(kind=kind),tempfile.TemporaryDirectory()as d:
    root=Path(d);m,panel,comp,*_=self.fixture(root,apply=kind!='initial')
    if kind=='mode':(panel/'orphan_worker_input.py').chmod(0o755)
    if kind=='source':(panel/'orphan_worker_input.py').write_bytes(b'drift')
    with self.assertRaises(RuntimeError):m.plan(panel,comp,None,owner=os.getuid())
    self.assertFalse((root/'broad-archive').exists())
 def test_gate_hash_evidence_or_cycle_mismatch_prevents_generation(self):
  with tempfile.TemporaryDirectory()as d:
   _,_,_,source,proof,evidence,_=self.fixture(Path(d),apply=False)
   with self.assertRaisesRegex(ValueError,'gate_unbound'):b.render(source,[19,29],proof,expected_sha=b.sha(source),expected_gate_sha='0'*64,evidence=evidence)
   with self.assertRaisesRegex(ValueError,'evidence_changed'):b.render(source,[19,29],proof,expected_sha=b.sha(source),expected_gate_sha=b.sha(proof),evidence={**evidence,'functional_proof':b'{}'})
   bad=json.loads(proof);bad['cycles']['1']['last_full_and_later']['later_open_event_id']=1;bad=json.dumps(bad).encode()
   with self.assertRaisesRegex(ValueError,'cycle_unproved'):b.render(source,[19,29],bad,expected_sha=b.sha(source),expected_gate_sha=b.sha(bad),evidence=evidence)
 def test_enrollment_rejects_bool_duplicate_or_foreign_package(self):
  for hosts,package in(([19,19],b.F88_PACKAGE),([True],b.F88_PACKAGE),([19],'0'*64)):
   raw=json.dumps({'schema':'dev.xenoid.stale-system-close-distribution/v1','package_sha256':package,'hosts':hosts}).encode()
   with self.assertRaises(ValueError):b.enrolled_hosts(raw)
  raw=json.dumps({'schema':'dev.xenoid.stale-system-close-distribution/v1','package_sha256':b.F88_PACKAGE,'hosts':[29,19]}).encode();self.assertEqual(b.enrolled_hosts(raw),[19,29])
 def test_write_is_exclusive_and_contains_only_source_and_binding(self):
  with tempfile.TemporaryDirectory()as d:
   root=Path(d)/'out';b.write(root,'# source',{'runtime_actions':False})
   self.assertEqual({p.name for p in root.iterdir()},{'registry_expand.py','binding.json'})
   with self.assertRaises(FileExistsError):b.write(root,'changed',{})
 def test_optional_actual_operator_canary_rebuild(self):
  names=('XENOID_TEST_NEXT_PUBLISHER','XENOID_TEST_CANARY_GATE','XENOID_TEST_PHYSICAL_SOURCE_PROOF','XENOID_TEST_FUNCTIONAL_PROOF','XENOID_TEST_F88_ENROLLMENT')
  if not all(os.environ.get(n)for n in names):self.skipTest('Optional operator-supplied actual publisher/gate/proof/enrollment files')
  source=Path(os.environ[names[0]]).read_text();proof=Path(os.environ[names[1]]).read_bytes();evidence={k:Path(os.environ[n]).read_bytes()for k,n in zip(('physical_source_proof','functional_proof'),names[2:4])};hosts=b.enrolled_hosts(Path(os.environ[names[4]]).read_bytes())
  out,binding=b.render(source,hosts,proof,expected_sha=b.sha(source),expected_gate_sha=b.sha(proof),evidence=evidence)
  self.assertFalse(binding['canary_error_branch_live_trigger_proven']);self.assertEqual(b.sha(out),'a27688b7d43b3eb8be4d8451994f0474d8c1027adb106e992b0283036e9ae981')
if __name__=='__main__':unittest.main()
