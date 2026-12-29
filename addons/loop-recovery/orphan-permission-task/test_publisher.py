"""Synthetic temporary source publication; no services or runtime are touched."""
import ast,hashlib,importlib.util,json,os,sys,tempfile,types,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
s=importlib.util.spec_from_file_location('portable_publisher_builder',HERE/'publisher.py');b=importlib.util.module_from_spec(s);s.loader.exec_module(b)
def sha(v):return hashlib.sha256(v).hexdigest()
class Publisher(unittest.TestCase):
 def fixture(self,root):
  old={n:('# synthetic F88 '+n+'\n').encode()for n in b.BEFORE};comp={n:('# synthetic F88 '+n+'\n').encode()for n in b.COMPANION}
  registry=json.dumps({'schema':'dev.xenoid.stale-system-close-distribution/v1','package_sha256':b.F88_PACKAGE,'hosts':[19,29]},sort_keys=True,separators=(',',':')).encode()+b'\n'
  for name,value in(('BEFORE',{n:sha(v)for n,v in old.items()}),('COMPANION',{n:sha(v)for n,v in comp.items()}),('F88_REGISTRY_SHA',sha(registry))):
   patch=mock.patch.object(b,name,value);patch.start();self.addCleanup(patch.stop)
  sources={n:('# synthetic Next '+n+'\n').encode()for n in('device_scripts.py','worker_distribution.py',*b.ALIASES,'host.py','compatibility.py')};manifest={'package_sha256':'b'*64,'controller_after':sha(sources['device_scripts.py'])}
  base=(HERE/'bases/f88-publisher.py.txt').read_text();raw=b.render(base,manifest,sources).encode();sources['controller_install.py']=raw
  release={'schema':'dev.xenoid.generic-source-release/v1','package_sha256':manifest['package_sha256'],'controller_before':b.BEFORE['device_scripts.py'],'controller_after':manifest['controller_after'],'files':{n:sha(v)for n,v in sources.items()},'runtime_actions':False}
  folder=root/'release';folder.mkdir()
  for n,v in sources.items():(folder/n).write_bytes(v);(folder/n).chmod(0o644)
  (folder/'source-release.json').write_text(json.dumps(release,sort_keys=True,indent=2)+'\n')
  compat=types.ModuleType('compatibility');compat.validate_panel=lambda *a,**kw:None;m=types.ModuleType('local_source_publisher');m.__file__=str(folder/'controller_install.py')
  with mock.patch.dict(sys.modules,{'compatibility':compat}):exec(compile(raw,m.__file__,'exec'),m.__dict__)
  panel=root/'panel';panel.mkdir();companion=root/'companion';companion.mkdir()
  for n,v in old.items():(panel/n).write_bytes(v)
  for n,v in comp.items():(companion/n).write_bytes(v)
  (panel/'.stale-system-close-config.json').write_bytes(registry);(panel/'script_runtime.py').write_bytes(b'# synthetic protected SDK\n');(companion/'controller.py').write_bytes(b'# synthetic protected companion\n')
  return m,panel,companion
 def test_existing_public_engine_functions_ast_exact(self):
  base=(HERE/'bases/f88-publisher.py.txt').read_text();out=b.render(base,{'package_sha256':'a'*64,'controller_after':'b'*64},{})
  functions=lambda v:{n.name:ast.dump(n,include_attributes=False)for n in ast.parse(v).body if isinstance(n,ast.FunctionDef)}
  a,z=functions(base),functions(out)
  for name in('quiet_services','panel_path','read','protected','directory','atomic','apply'):self.assertEqual(a[name],z[name])
 def test_plan_apply_repeat_preserves_protected_inodes(self):
  with tempfile.TemporaryDirectory()as d:
   root=Path(d);m,panel,comp=self.fixture(root);keep=[panel/'system_anr_close.py',panel/'worker_input.py',panel/'.stale-system-close-config.json',panel/'script_runtime.py',comp/'controller.py'];before={str(p):(p.read_bytes(),p.stat().st_ino)for p in keep}
   value=m.plan(panel,comp,[19],owner=os.getuid());self.assertEqual(len(m.public_plan(value)['after']),8)
   result=m.apply(value,root/'archive',quiet=lambda:None);self.assertFalse(result['runtime_actions']);self.assertTrue(result['changed']);self.assertEqual(before,{str(p):(p.read_bytes(),p.stat().st_ino)for p in keep})
   self.assertFalse(m.apply(m.plan(panel,comp,None,owner=os.getuid()),root/'archive',quiet=lambda:None)['changed'])
 def test_nonquiet_or_expanded_scope_blocks_before_archive(self):
  with tempfile.TemporaryDirectory()as d:
   root=Path(d);m,panel,comp=self.fixture(root)
   with self.assertRaises(RuntimeError):m.plan(panel,comp,[19,29],owner=os.getuid())
   value=m.plan(panel,comp,[19],owner=os.getuid())
   with self.assertRaisesRegex(RuntimeError,'active'):m.apply(value,root/'archive',quiet=lambda:(_ for _ in()).throw(RuntimeError('active')))
   self.assertFalse((root/'archive').exists())
 def test_same_bytes_new_inode_after_plan_is_not_accepted(self):
  with tempfile.TemporaryDirectory()as d:
   root=Path(d);m,panel,comp=self.fixture(root);m.apply(m.plan(panel,comp,[19],owner=os.getuid()),root/'archive',quiet=lambda:None);value=m.plan(panel,comp,None,owner=os.getuid());path=comp/'host.py'
   def changed():
    replacement=path.with_name('temp');replacement.write_bytes(path.read_bytes());replacement.chmod(0o644);os.replace(replacement,path)
   with self.assertRaisesRegex(RuntimeError,'final_source_changed'):m.apply(value,root/'archive',quiet=changed)
if __name__=='__main__':unittest.main()
