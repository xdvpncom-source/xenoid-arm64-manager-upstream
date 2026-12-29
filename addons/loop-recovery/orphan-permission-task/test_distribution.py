"""Exercise the new selector delta over a synthetic complete F88 phase."""
import hashlib,importlib.util,json,tempfile,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
s=importlib.util.spec_from_file_location('portable_subset_distribution',HERE/'distribution.py');d=importlib.util.module_from_spec(s);s.loader.exec_module(d)
def sha(v):return hashlib.sha256(v.encode()).hexdigest()
class Selector(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
  for p in(mock.patch.object(d,'__file__',str(self.root/'distribution.py')),mock.patch.object(d,'read',side_effect=lambda path:path.read_bytes()),mock.patch.object(d,'_ORPHAN_PREVIOUS_ADAPT',side_effect=lambda files,host:files)):
   p.start();self.addCleanup(p.stop)
  self.before='WORKER_INPUT_HELPER_SHA = "'+d.ORPHAN_PRIOR_PINS['worker_input.py']+'"\n'+d.STALE_CLOSE_LOADER+'def run_iteration():\n    pass\n'
  after=self.before.replace(d.STALE_CLOSE_LOADER,d.ORPHAN_LOADER,1).replace('WORKER_INPUT_HELPER_SHA = "'+d.ORPHAN_PRIOR_PINS['worker_input.py']+'"','WORKER_INPUT_HELPER_SHA = "'+d.ORPHAN_PINS['worker_input.py']+'"',1)
  for name,value in(('ORPHAN_PRIOR_PINS',{**d.ORPHAN_PRIOR_PINS,'script_host.py':sha(self.before)}),('ORPHAN_PINS',{**d.ORPHAN_PINS,'script_host.py':sha(after)})):
   p=mock.patch.object(d,name,value);p.start();self.addCleanup(p.stop)
  import os
  self.f88=Path(os.environ.get('XENOID_F88_ADDON',str(HERE.parent/'system-anr-close')))
  self.files={'script_host.py':self.before,'worker_input.py':(self.f88/'system_worker_input.py').read_text(),'system_anr_close.py':(self.f88/'system_anr_close.py').read_text(),'system_contract.py':(self.f88/'system_contract.py').read_text(),'waiting_input.py':'synthetic old waiting','script_runtime.py':'synthetic unchanged SDK'}
  self.files['waiting_input.py']='synthetic old waiting';p=mock.patch.object(d,'ORPHAN_PRIOR_PINS',{**d.ORPHAN_PRIOR_PINS,'waiting_input.py':sha(self.files['waiting_input.py'])});p.start();self.addCleanup(p.stop)
  for name,file in(('orphan_system_anr_close.py','system_anr_close.py'),('orphan_system_contract.py',None),('orphan_worker_input.py','orphan_worker_input.py')):
   (self.root/name).write_bytes((HERE/file).read_bytes()if file else(self.f88/'system_contract.py').read_bytes())
 def registry(self,hosts,enrolled=(7,19)):
  (self.root/d.ORPHAN_REGISTRY).write_text(json.dumps({'schema':'dev.xenoid.orphan-permission-distribution/v1','package_sha256':d.ORPHAN_PACKAGE,'hosts':hosts}))
  (self.root/'.stale-system-close-config.json').write_text(json.dumps({'schema':'dev.xenoid.stale-system-close-distribution/v1','package_sha256':d.ORPHAN_PRIOR_PACKAGE,'hosts':list(enrolled)}))
 def test_no_optional_registry_leaves_previous_result_unchanged(self):self.assertIs(d.adapt(self.files,19),self.files)
 def test_valid_subset_changes_only_selected_runtime_four(self):
  self.registry([7]);self.assertIs(d.adapt(self.files,19),self.files);selected=d.adapt(self.files,7)
  self.assertEqual(selected['script_runtime.py'],self.files['script_runtime.py']);self.assertEqual(selected['waiting_input.py'],self.files['waiting_input.py'])
  self.assertEqual(sha(selected['script_host.py']),d.ORPHAN_PINS['script_host.py']);self.assertEqual(self.files['script_host.py'],self.before)
 def test_duplicate_bool_unknown_or_unenrolled_rejects(self):
  for hosts,enrolled in(([7,7],[7,19]),([True],[7,19]),([8],[7,19]),([7],[True,7]),([7],[7,7])):
   self.registry(hosts,enrolled)
   with self.subTest(hosts=hosts,enrolled=enrolled),self.assertRaises(RuntimeError):d.adapt(self.files,7)
 def test_complete_f88_phase_and_new_alias_integrity_still_required(self):
  self.registry([19]);changed={**self.files,'system_anr_close.py':'drift'}
  with self.assertRaisesRegex(RuntimeError,'f88_preimage_changed'):d.adapt(changed,19)
  (self.root/'orphan_worker_input.py').write_text('drift')
  with self.assertRaisesRegex(RuntimeError,'helper_changed'):d.adapt(self.files,19)
if __name__=='__main__':unittest.main()
