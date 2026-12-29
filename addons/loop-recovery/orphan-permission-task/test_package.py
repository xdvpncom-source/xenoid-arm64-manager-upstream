"""Portable source-build tests; exact operator source fixtures are optional."""
import ast,copy,hashlib,importlib.util,json,os,tempfile,types,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
s=importlib.util.spec_from_file_location('portable_next_build',HERE/'build_package.py');b=importlib.util.module_from_spec(s);s.loader.exec_module(b)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def mod(source):
 m=types.ModuleType('portable_companion');exec(compile(source,'<portable-companion>','exec'),m.__dict__);return m
class Build(unittest.TestCase):
 def test_unknown_controller_and_worker_cannot_generate_outputs(self):
  with self.assertRaisesRegex(ValueError,'unreviewed'):b.build('# unknown controller')
  with self.assertRaisesRegex(ValueError,'preimage_changed'):b.worker.build('# unknown worker',(b.F88/'system_worker_input.py').read_text(),(b.F88/'system_contract.py').read_text())
 def test_exact_runtime_sources_match_expected_release(self):
  r=json.loads((HERE/'release.json').read_text());m=json.loads((HERE/'expected-source-release.json').read_text())
  for name,file in(('orphan_system_anr_close.py','system_anr_close.py'),('orphan_worker_input.py','orphan_worker_input.py'),('worker_distribution.py','distribution.py')):self.assertEqual(sha((HERE/file).read_bytes()),m['files'][name])
  self.assertEqual(r['package_sha256'],b.patch.package_sha(r['worker_pins']))
 def test_output_is_exclusive_and_unknown_names_reject(self):
  with tempfile.TemporaryDirectory()as d:
   root=Path(d)/'out';b.write(root,{'fixture.py':b'# synthetic\n'})
   with self.assertRaises(FileExistsError):b.write(root,{'fixture.py':b'changed'})
   self.assertEqual((root/'fixture.py').read_bytes(),b'# synthetic\n')
   with self.assertRaisesRegex(ValueError,'name_invalid'):b.write(Path(d)/'other',{'../bad.py':b'x'})
 def test_companion_maps_and_old_functions_are_preserved(self):
  r=json.loads((HERE/'release.json').read_text());out,receipt=b.companion.build(r['worker_pins'],r)
  old=mod((HERE/'bases/f88-compatibility.py.txt').read_text());new=mod(out['compatibility.py'].decode())
  self.assertEqual({k:new.TRUSTED_PANEL_APIS[k]for k in old.TRUSTED_PANEL_APIS},old.TRUSTED_PANEL_APIS)
  self.assertEqual(receipt['after'],r['companion']);self.assertEqual(new.BASE_API,old.BASE_API)
  self.assertEqual(new.TRUSTED_PANEL_APIS[r['controller_after']]['worker_input.py'],old.WORKER_INPUT_BRIDGE_DEPENDENCIES['worker_input.py'])
 def test_worker_boot_reverse_implementation_is_unchanged(self):
  before=(b.F88/'system_worker_input.py').read_text();after=(HERE/'orphan_worker_input.py').read_text()
  functions=lambda v:{n.name:ast.dump(n,include_attributes=False)for n in ast.parse(v).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
  self.assertEqual(functions(before),functions(after))
  old=b.worker.assignments(before,('GENERIC_LOADER',))['GENERIC_LOADER'];restored=b.worker.replace_assignment(after,'GENERIC_LOADER',old)
  self.assertEqual(restored,before)
 def test_portable_tree_has_no_private_operational_inputs_or_binaries(self):
  for path in HERE.rglob('*'):
   if not path.is_file()or'__pycache__'in path.parts:continue
   self.assertNotIn(path.suffix,('.jar','.apk','.db','.sqlite3','.pyc'))
   if path.suffix in('.py','.json','.txt','.md')and not path.name.startswith('test_'):
    text=path.read_text()
    for forbidden in('/Users/','fleet-watch-six-hour/','postcutoff-repair/','private19-','sshpass'):self.assertNotIn(forbidden,text,path.name)
 def test_optional_exact_operator_controller_and_worker_rebuild(self):
  controller=os.environ.get('XENOID_TEST_F88_CONTROLLER_SOURCE');worker=os.environ.get('XENOID_TEST_F88_WORKER_SOURCE')
  if not(controller and worker):self.skipTest('Optional exact operator-supplied F88 controller and native worker')
  out,m=b.build(Path(controller).read_bytes(),Path(worker).read_bytes());expected=json.loads((HERE/'expected-source-release.json').read_text());self.assertEqual(m,expected)
  self.assertEqual(set(out),set(expected['files'])|{'source-release.json'})
  for n,pin in expected['files'].items():self.assertEqual(sha(out[n]),pin)
  self.assertEqual(json.loads(out['source-release.json']),expected)
if __name__=='__main__':unittest.main()
