import ast,copy,hashlib,importlib.util,json,os,sys,tempfile,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
sys.path.insert(0,str(HERE))
import build_package as b
import controller_patch as p
import distribution as d

def entered(case,manager):
 value=manager.__enter__()
 case.addCleanup(manager.__exit__,None,None,None)
 return value


def sha(raw):return hashlib.sha256(raw).hexdigest()
class Package(unittest.TestCase):
 def test_exact_runtime_and_complete_profiles(self):
  release=json.loads((HERE/'release.json').read_bytes());expected=json.loads((HERE/'expected-source-release.json').read_bytes())
  for local,name in(('distribution.py','worker_distribution.py'),('system_anr_close.py','system_anr_close.py'),('system_contract.py','system_contract.py'),('system_worker_input.py','system_worker_input.py')):self.assertEqual(sha((HERE/local).read_bytes()),expected['files'][name])
  for name in('host.py','compatibility.py'):self.assertEqual(sha((b.BASES/("f88-"+name+".txt")).read_bytes()),expected['files'][name])
  self.assertEqual(p.PINS,release['worker_pins']);self.assertEqual(d.STALE_CLOSE_PINS,p.PINS);self.assertEqual(d.STALE_CLOSE_PRIOR,'7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a')
  self.assertTrue((HERE/'distribution.py').read_bytes().startswith((HERE.parent/'worker_distribution.py').read_bytes()))
 def test_unknown_controller_fails_before_output(self):
  with self.assertRaisesRegex(ValueError,'controller_not_reviewed'):b.build(b'INSTALL = "unknown"\n')
  with tempfile.TemporaryDirectory()as root:
   root=Path(root);source=root/'unknown.py';source.write_text('unknown')
   with mock.patch.object(sys,'argv',['build_package','--controller-source',str(source),'--output',str(root/'out')]):
    with self.assertRaises(ValueError):b.main()
   self.assertFalse((root/'out').exists())
 def test_output_is_exclusive_new_directory(self):
  with tempfile.TemporaryDirectory()as root:
   target=Path(root)/'package';b.write(target,{'fixture.py':b'fixture\n'});self.assertEqual((target/'fixture.py').read_bytes(),b'fixture\n')
   with self.assertRaises(FileExistsError):b.write(target,{'fixture.py':b'changed'})
   self.assertEqual((target/'fixture.py').read_bytes(),b'fixture\n')
 def test_no_operational_paths_or_artifact_binaries(self):
  for name in('system_anr_close.py','system_contract.py','system_worker_input.py','controller_patch.py','publisher.py','build_package.py'):
   text=(HERE/name).read_text()
   for forbidden in('/Users/','fleet-watch-','postcutoff-repair/','sshpass'):self.assertNotIn(forbidden,text,name)
  self.assertFalse(list(HERE.glob('*.jar')));self.assertFalse(list(HERE.glob('*.apk')))
 def test_operator_supplied_controller_emits_exact_reviewed_manifest(self):
  path=os.environ.get('XENOID_TEST_CONTROLLER_SOURCE')
  if not path:self.skipTest('Optional operator-supplied exact compatible controller')
  files,manifest=b.build(Path(path).read_bytes());expected=json.loads((HERE/'expected-source-release.json').read_bytes());self.assertEqual(manifest,expected)
  self.assertEqual(set(files),set(expected['files'])|{'source-release.json'})
  for name,pin in expected['files'].items():self.assertEqual(sha(files[name]),pin)

class Distribution(unittest.TestCase):
 def setUp(self):
  self.temp=entered(self,tempfile.TemporaryDirectory());self.root=Path(self.temp)
  entered(self,mock.patch.object(d,'__file__',str(self.root/'distribution.py')))
  entered(self,mock.patch.object(d,'read',side_effect=lambda path:path.read_bytes()))
 def registry(self,hosts):
  (self.root/d.STALE_CLOSE_REGISTRY).write_text(json.dumps({'schema':'dev.xenoid.stale-system-close-distribution/v1','package_sha256':d.STALE_CLOSE_PACKAGE,'hosts':hosts}))
 def test_both_optional_registries_missing_or_empty_leave_sources_unchanged(self):
  source={'script_host.py':'unselected fixture'};self.assertIs(d.adapt(source,7),source);self.registry([]);self.assertIs(d.adapt(source,7),source)
 def test_unselected_host_is_unchanged_and_unknown_selected_worker_rejected(self):
  self.registry([7]);source={'script_host.py':'unselected fixture'}
  with mock.patch.object(d,'_STALE_CLOSE_PREVIOUS_ADAPT',side_effect=lambda files,host:files):
   self.assertIs(d.adapt(source,8),source)
   with self.assertRaisesRegex(RuntimeError,'base_not_reviewed'):d.adapt(source,7)
 def test_selected_exact_shape_gets_only_hook_and_two_helpers(self):
  anchor='    with tempfile.TemporaryDirectory(prefix=f"xp-{number}-", dir="/run") as temp:\n'
  call='    if _stale_system_close_pre_round(broker, folder, number, config, iteration, log):\n        return 75\n'
  old_pin='WORKER_INPUT_HELPER_SHA = "'+d.STALE_CLOSE_OLD_F5+'"'
  before=old_pin+'\ndef run_iteration(folder,number,config,manager,iteration,app_cache=None):\n'+anchor+'        pass\n';after=before.replace(old_pin,'WORKER_INPUT_HELPER_SHA = "'+d.STALE_CLOSE_PINS['worker_input.py']+'"',1).replace('def run_iteration(',d.STALE_CLOSE_LOADER+'def run_iteration(',1).replace(anchor,call+anchor,1)
  for name in('system_anr_close.py','system_contract.py','system_worker_input.py'):(self.root/name).write_bytes((HERE/name).read_bytes())
  pins={**d.STALE_CLOSE_PINS,'script_host.py':sha(after.encode())};self.registry([7])
  with mock.patch.object(d,'_STALE_CLOSE_PREVIOUS_ADAPT',side_effect=lambda files,host:files),mock.patch.object(d,'STALE_CLOSE_PRIOR',sha(before.encode())),mock.patch.object(d,'STALE_CLOSE_PINS',pins):result=d.adapt({'script_host.py':before,'unrelated':'same'},7)
  self.assertEqual(result['script_host.py'],after);self.assertEqual(result['unrelated'],'same');self.assertEqual(set(result),{'script_host.py','unrelated','system_anr_close.py','system_contract.py','worker_input.py'})
 def test_duplicate_or_boolean_host_registration_is_rejected(self):
  for hosts in([7,7],[True]):
   self.registry(hosts)
   with self.assertRaisesRegex(RuntimeError,'registry_changed'):d.adapt({'script_host.py':'fixture'},7)
 def test_same_controller_files_preserve_unselected_original_boot_helper(self):
  official=os.environ.get('XENOID_TEST_OFFICIAL_WORKER_SOURCE');source=Path(official).read_text()if official else(HERE.parents[2]/'qa/script_host.py').read_text();self.registry([7])
  if official:
   self.assertEqual(sha(source.encode()),d.STALE_CLOSE_PRIOR)
   base=next(key for key,value in d.WORKERS.items()if value==d.STALE_CLOSE_PRIOR)
   hook=d.HOOK_TEMPLATE.replace('@HELPER_SHA@',d.HELPERS['worker_input.py']).replace('@BASE_SHA@',base)
   self.assertEqual(source.count(hook),1);source=source.replace(hook,'',1).replace(d.HOOK_CALL,d.ORIGINAL_CALL,1);self.assertEqual(sha(source.encode()),base)
  (self.root/d.REGISTRY).write_text(json.dumps({'schema':'dev.xenoid.worker-input-distribution/v1','bundle_id':d.BUNDLE_ID,'hosts':[7,8]}))
  for name in('worker_input.py','waiting_input.py'):(self.root/name).write_bytes((HERE.parent/name).read_bytes())
  for name in('system_anr_close.py','system_contract.py','system_worker_input.py'):(self.root/name).write_bytes((HERE/name).read_bytes())
  files={'script_host.py':source,'script_runtime.py':'unchanged synthetic SDK','extra_helper.py':'unchanged extension'}
  legacy=d.adapt(files,8)
  self.assertEqual(sha(legacy['script_host.py'].encode()),d.WORKERS[sha(source.encode())])
  self.assertEqual(sha(legacy['worker_input.py'].encode()),d.STALE_CLOSE_OLD_F5)
  if official:
   selected=d.adapt(files,7);self.assertEqual(sha(selected['script_host.py'].encode()),d.STALE_CLOSE_PINS['script_host.py']);self.assertEqual(sha(selected['worker_input.py'].encode()),d.STALE_CLOSE_PINS['worker_input.py'])
  else:
   with self.assertRaisesRegex(RuntimeError,'stale_close_base_not_reviewed'):d.adapt(files,7)
   selected=legacy
  for out in(legacy,selected):
   self.assertEqual(out['script_runtime.py'],files['script_runtime.py']);self.assertEqual(out['extra_helper.py'],files['extra_helper.py'])
  (self.root/'worker_input.py').write_bytes((HERE/'system_worker_input.py').read_bytes())
  with self.assertRaisesRegex(RuntimeError,'worker_distribution_helper_changed'):d.adapt(files,7)
if __name__=='__main__':unittest.main()
