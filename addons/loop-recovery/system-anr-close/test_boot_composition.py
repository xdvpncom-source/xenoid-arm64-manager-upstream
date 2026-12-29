"""The real boot-input validator accepts only the exact composed worker."""
import hashlib,importlib.util,json,os,sys,tempfile,types,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
QA=HERE.parents[2]/'qa'

def sha(raw):return hashlib.sha256(raw).hexdigest()
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
new=load('public_composed_boot',HERE/'system_worker_input.py')
old=load('public_original_boot',HERE.parent/'worker_input.py')
RELEASE=json.loads((HERE/'release.json').read_bytes())

def worker():
 path=os.environ.get('XENOID_TEST_OFFICIAL_WORKER_SOURCE')
 if not path:raise unittest.SkipTest('Optional operator-supplied exact official worker')
 source=Path(path).read_text();old_sha=sha((HERE.parent/'worker_input.py').read_bytes())
 if sha(source.encode())!=RELEASE['worker_before']:raise AssertionError('official worker changed')
 base=old.original_worker(source,old_sha)
 source=source.replace('WORKER_INPUT_HELPER_SHA = "'+old_sha+'"','WORKER_INPUT_HELPER_SHA = "'+sha((HERE/'system_worker_input.py').read_bytes())+'"',1)
 source=source.replace('def run_iteration(',new.GENERIC_LOADER+'def run_iteration(',1).replace(new.GENERIC_ANCHOR,new.GENERIC_CALL+new.GENERIC_ANCHOR,1)
 return source,base

class BootComposition(unittest.TestCase):
 def test_existing_public_worker_validation_remains_unchanged(self):
  source=(QA/'script_host.py').read_text();base=sha(source.encode());helper=sha((HERE.parent/'worker_input.py').read_bytes())
  hook=old.HOOK_TEMPLATE.replace('@HELPER_SHA@',helper).replace('@BASE_SHA@',base)
  source=source.replace(old.ORIGINAL_CALL,old.HOOK_CALL,1).replace('def supervisor(',hook+'def supervisor(',1)
  self.assertEqual(new.original_worker(source,helper),base);self.assertEqual(old.original_worker(source,helper),base)
 def test_exact_source_composition_restores_checked_in_worker(self):
  source,base=worker();self.assertEqual(sha(source.encode()),RELEASE['worker_after'])
  helper=sha((HERE/'system_worker_input.py').read_bytes());self.assertEqual(helper,RELEASE['worker_pins']['worker_input.py'])
  self.assertEqual(new.original_worker(source,helper),base)
  for changed in(source+'\n# unrelated edit\n',source.replace('system_anr_result_invalid','changed_result',1),source.replace(new.GENERIC_CALL,'',1)):
   with self.assertRaises(RuntimeError):new.original_worker(changed,helper)
 def test_actual_verify_worker_source_helper_and_bundle_reads(self):
  source,base=worker()
  with tempfile.TemporaryDirectory()as root:
   root=Path(root);(root/'script_host.py').write_text(source);(root/'worker_input.py').write_bytes((HERE/'system_worker_input.py').read_bytes())
   for path in root.iterdir():path.chmod(0o600)
   helper=load('public_actual_boot_helper',root/'worker_input.py')
   with mock.patch.object(sys,'path',[str(QA),*sys.path]):h=load('public_actual_composed_worker',root/'script_host.py')
   h.__name__='__main__';actual=Path.lstat
   def owner_only(path,*args,**kw):
    info=actual(path,*args,**kw);values={n:getattr(info,n)for n in dir(info)if n.startswith('st_')};values['st_uid']=0;return types.SimpleNamespace(**values)
   # Synthetic ownership only. Every file read, metadata check and source hash
   # remains the original production implementation.
   with mock.patch.object(Path,'lstat',owner_only):
    self.assertEqual(helper.verify_worker(h),base)
    sdk=root/'sdk.py';sdk.write_bytes(b'unchanged synthetic SDK');sdk.chmod(0o600)
    bundle=types.SimpleNamespace(BUNDLES=[{'script_host.py':base,'sdk.py':sha(sdk.read_bytes())}]);self.assertEqual(helper.verify_bundle(h,bundle),base)
    sdk.write_bytes(b'drifted SDK')
    with self.assertRaisesRegex(RuntimeError,'bundle_changed'):helper.verify_bundle(h,bundle)
    h.WORKER_INPUT_HELPER_SHA='0'*64
    with self.assertRaisesRegex(RuntimeError,'helper_changed'):helper.verify_worker(h)
 def test_original_global_boot_payload_is_unchanged(self):
  self.assertEqual(sha((HERE.parent/'worker_input.py').read_bytes()),RELEASE['controller_bootstrap_worker_input_sha256'])
  source=(HERE/'system_worker_input.py').read_text();self.assertNotIn(sha(source.encode()),source)
  self.assertEqual(new.NATIVE_HELPER_SHA,old.NATIVE_HELPER_SHA);self.assertEqual(new.BASE_WORKERS,old.BASE_WORKERS)

if __name__=='__main__':unittest.main()
