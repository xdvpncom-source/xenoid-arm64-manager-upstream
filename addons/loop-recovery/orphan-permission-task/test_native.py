"""Synthetic local source trees exercise the production native guard engine."""
import hashlib,importlib.util,json,os,tempfile,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
s=importlib.util.spec_from_file_location('portable_native_builder',HERE/'controller_patch.py');b=importlib.util.module_from_spec(s);s.loader.exec_module(b)
def sha(v):return hashlib.sha256(v).hexdigest()
def snapshot(root):return{str(p.relative_to(root)):(p.stat().st_ino,p.read_bytes())for p in root.rglob('*')if p.is_file()}
class Native(unittest.TestCase):
 def setUp(self):
  self.old={n:('# synthetic F88 '+n+'\n')for n in b.F88_PINS};self.new={**self.old,**{n:'# synthetic Next '+n+'\n'for n in('script_host.py','worker_input.py','system_anr_close.py')}}
  self.pins={n:sha(v.encode())for n,v in self.old.items()};self.nextpins={n:sha(v.encode())for n,v in self.new.items()};self.legacy='# synthetic old worker\n';self.boot='# synthetic old boot\n'
  for name,value in(('F88_PINS',self.pins),('PRIOR',sha(self.legacy.encode())),('OLD_F5',sha(self.boot.encode())),('F88_PACKAGE','a'*64)):
   p=mock.patch.object(b,name,value);p.start();self.addCleanup(p.stop)
 def install(self,root):
  template=(b.F88/'install_branch.py.txt').read_text()
  tokens={'@PINS@':self.pins,'@PRIOR@':sha(self.legacy.encode()),'@PACKAGE@':b.F88_PACKAGE,'@OLD_F5@':sha(self.boot.encode()),'@PREVIOUS_PACKAGE@':b.PREVIOUS_PACKAGE,'@PREVIOUS_WORKER@':b.PREVIOUS_WORKER}
  for token,value in tokens.items():template=template.replace(token,repr(value))
  ns={};exec('import os,stat,re,json,hashlib\n'+template,ns)
  for n,v in {'script_host.py':self.legacy,'worker_input.py':self.boot,'waiting_input.py':self.old['waiting_input.py'],'script_runtime.py':'# synthetic protected SDK\n','extra.py':'# synthetic unrelated\n'}.items():p=root/n;p.write_text(v);p.chmod(0o755)
  files={**self.old,'script_runtime.py':'# synthetic protected SDK\n','extra.py':'# synthetic unrelated\n'}
  ns['_stale_close_install'](root,files,{},owner=os.getuid())
  nextfiles={**files,**self.new};out={};exec('import os,stat,re,json,hashlib\n'+b.branch(self.nextpins),out);return out['_orphan_permission_install'],nextfiles
 def test_complete_f88_upgrade_archives_four_and_keeps_contract_sdk_inodes(self):
  with tempfile.TemporaryDirectory()as d:
   root=Path(d);install,files=self.install(root);before=snapshot(root);r=install(root,files,{},owner=os.getuid())
   self.assertEqual(set(r['archive']['files']),{'script_host.py','worker_input.py','system_contract.py','system_anr_close.py'})
   for n in('system_contract.py','script_runtime.py','waiting_input.py','extra.py'):self.assertEqual(snapshot(root)[n],before[n])
   after=snapshot(root);self.assertEqual(install(root,files,{},owner=os.getuid()),r);self.assertEqual(snapshot(root),after)
 def test_unknown_preimage_or_missing_f88_provenance_never_writes(self):
  for kind in('worker','receipt','archive'):
   with self.subTest(kind=kind),tempfile.TemporaryDirectory()as d:
    root=Path(d);install,files=self.install(root)
    if kind=='worker':(root/'script_host.py').write_text('drift')
    elif kind=='receipt':(root/('.stale-system-close-publication-'+b.F88_PACKAGE+'.json')).unlink()
    else:(root/('.stale-system-close-backup-'+b.F88_PACKAGE)/'worker_input.py').write_text('drift')
    before=snapshot(root)
    with self.assertRaises((RuntimeError,FileNotFoundError)):install(root,files,{},owner=os.getuid())
    self.assertEqual(before,snapshot(root));self.assertFalse((root/('.orphan-permission-backup-'+b.package_sha(self.nextpins))).exists())
 def test_partial_write_cannot_replay_or_publish_receipt(self):
  with tempfile.TemporaryDirectory()as d:
   root=Path(d);install,files=self.install(root);replace=os.replace
   def drift(src,dst,**kw):
    replace(src,dst,**kw)
    if dst=='system_anr_close.py':(root/'script_runtime.py').write_text('drift')
   with mock.patch.object(os,'replace',side_effect=drift),self.assertRaises(RuntimeError):install(root,files,{},owner=os.getuid())
   self.assertFalse((root/('.orphan-permission-publication-'+b.package_sha(self.nextpins)+'.json')).exists());partial=snapshot(root)
   with self.assertRaises(RuntimeError):install(root,files,{},owner=os.getuid())
   self.assertEqual(partial,snapshot(root))
if __name__=='__main__':unittest.main()
