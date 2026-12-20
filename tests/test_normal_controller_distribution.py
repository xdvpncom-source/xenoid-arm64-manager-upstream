"""Deterministic archives and actual shell dispatch; no network or activation."""
import hashlib,importlib.util,io,json,os,subprocess,tarfile,tempfile,unittest
from pathlib import Path
from legacy_entrypoints import legacy_entrypoint
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];D=ROOT/'addons/rootfs-graphics/functional-controller-default';H=ROOT/'addons/rootfs-graphics/functional-default'
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
B=load('_normal_controller_release_finite',D/'build_release.py');HOST=load('_unchanged_normal_host_candidate_finite',H/'build_release.py')
dispatch=load('_paired_root_dispatch_tests',ROOT/'tests/test_functional_default_install.py')
def checked_in_host_release():
 raw=(H/'release.json').read_bytes();candidate=HOST.candidate()
 return candidate if raw==candidate[1] else HOST.selected_release(raw)
class Tests(unittest.TestCase):
 def test_new_descriptor_tools_and_old_controller_archive_are_deterministic(self):
  a=B.candidate();b=B.candidate();self.assertEqual(a,b);m,raw,tools,payload=a;self.assertFalse(m['runtimeQualified']);self.assertFalse(m['defaultActivation']);self.assertIsNone(m['qualification']);self.assertIsNone(m['actualLoadedControllerProof']);self.assertEqual((B.sha(payload),len(payload)),('1bbdbb51762e3588a830e8d107004a5f25bdc638cf3818061658740a6f472bd0',85872));self.assertEqual((D/'release.json').read_bytes(),raw)
  self.assertEqual(B.sha(B.entry_source(B.sha(raw))),'1b3a53f394711b0853c04160bea718d95a47e220165f19064d9f7cabb0ee5900')
 def test_current_host_candidate_preserves_legacy_archives_and_declares_fresh_default(self):
  # The earlier controller-only change froze the entire host wrapper. The
  # approved future-default feature changes that wrapper, not these payloads.
  m,raw,code=HOST.candidate();self.assertEqual((raw,code),HOST.candidate()[1:])
  legacy={'bootstrapSource':('b9a922a33a9eb50c261180d7062f6b972984016af9c4b3518741d3e419e3127e',2349982),
          'bootstrapSdk':('aa2fa60759ebeac77c99c59e1ba8572bbeee4b9a35e2f47df9cf252323fa88bf',129708),
          'canonical25Payload':('9c1049795bc32dc1293bce4d4f5e1c8bc85b56c8b7c270879d375ee0d5ac4311',27799917),
          'functional128':('c93edea810239eddb525b4e3b4f0a73bd3592a5bef61d2ae4b2c000c3748fef1',2372251)}
  self.assertEqual(set(m['archives']),set(legacy)|{'fresh27Payload'})
  for name,pin in legacy.items():self.assertEqual((m['archives'][name]['sha256'],m['archives'][name]['bytes']),pin)
  self.assertEqual(m['target']['graphicsManifestSha256'],'d22029150723e45cd336d3d7e909605ce38f329c14e7b139ad9991f0359913c8');self.assertEqual(m['target']['sourceFiles'],128)
  self.assertEqual(m['freshGraphicsDefault']['patchId'],'4349e17d77942f3f2205105002f3c161a38dde663396f962f26b0e78593022f0');self.assertTrue(m['freshGraphicsDefault']['existingReceiptJournalAndDisableSelectionWins']);self.assertFalse(m['runtimeQualified']);self.assertFalse(m['defaultActivation'])
  old={'legacy-install-addon.py':'f7ba1691f3cba5a708fb048b376d2ae039ca152b1152ab3d88a648a852423d9b','base-install-v54.sh':'c2c2360479a159072c060be1d80746d80a58d8fbfadc5a1571f337d30ce50a7d','preservation.py':'8ba979149bd26f132951b035a07b311f3689cbd00e1c5f37ed711baa83646cea','qa-tools/graphics_abi.py':'c367cfefea95de88c4a78566b90cd96d1b8badc4de8a47508fadb0381768446f'}
  self.assertEqual(set(m['codeFiles']),set(old)|{'install.py','fresh-default.py','fresh27-manifest.json'})
  for name,digest in old.items():self.assertEqual(m['codeFiles'][name]['sha256'],digest)
  for name in old:self.assertEqual(m['codeFiles'][name]['mode'],'0644')
  self.assertEqual(m['codeFiles']['fresh27-manifest.json']['sha256'],m['freshGraphicsDefault']['manifestSha256']);self.assertEqual((B.sha(code),len(code)),(m['codeArchive']['sha256'],m['codeArchive']['bytes']))
  with tarfile.open(fileobj=io.BytesIO(code),mode='r:gz')as archive:
   self.assertEqual(set(archive.getnames()),set(m['codeFiles']))
   for name,row in m['codeFiles'].items():
    value=archive.extractfile(name).read();self.assertEqual((B.sha(value),len(value)),(row['sha256'],row['bytes']));self.assertEqual(archive.getmember(name).mode,int(row['mode'],8))
 def test_main_gate_is_exact_both_current_entry_pins(self):
  _,raw,_=checked_in_host_release();entry=HOST.entry_source(B.sha(raw));held=B.candidate();self.assertEqual((D/'release.json').read_bytes(),held[1]);controller=B.entry_source(B.sha(held[1]));self.assertEqual((H/'install-entry.sh').read_bytes(),entry)
  gate=HOST.main_gate(B.sha(entry),B.sha(controller));self.assertEqual(gate,HOST.main_gate(B.sha(entry)));self.assertIn(B.sha(entry).encode(),gate);self.assertIn(B.sha(controller).encode(),gate)
  base=(H/'base-install-v54.sh').read_bytes();expected=base.replace(b'set -euo pipefail\n',b'set -euo pipefail\n\n'+gate+b'\n',1)
  self.assertEqual(B.sha(expected),'29f26ba98b612203fc3d7f2f3429f7cb28bca3e103461588fe762c091f9414e5')
  roots=dispatch.selected_successor() or {'install.sh':expected,'install-controller.sh':controller}
  for name in ('install.sh','install-controller.sh'):
   self.assertEqual(legacy_entrypoint(name).read_bytes(),roots[name])
  self.assertLess(roots['install.sh'].index(b'--controller'),roots['install.sh'].index(b'# Complete source128'))
 def test_selected_host_and_held_central_compose_in_both_orders_without_activation(self):
  host,_,code=HOST.candidate();host.update(runtimeQualified=True,defaultActivation=True,qualification={'fixtureOnlyNotLive':'metadata composition, not runtime proof'})
  raw=(json.dumps(host,sort_keys=True,indent=2)+'\n').encode();selected,selected_raw,selected_code=HOST.selected_release(raw)
  self.assertEqual(selected,host);self.assertEqual(selected_raw,raw);self.assertEqual(selected_code,code)
  original_read=Path.read_bytes
  with patch.object(Path,'read_bytes',lambda path:raw if path==H/'release.json'else original_read(path)):
   self.assertEqual(checked_in_host_release()[1],raw)
  central=B.candidate();he=HOST.entry_source(B.sha(raw));ce=B.entry_source(B.sha(central[1]));names=('install.sh','xenoid-functional-install.sh','xenoid-functional-controller-install.sh');reference=None
  with tempfile.TemporaryDirectory()as tmp:
   root=Path(tmp).resolve()
   for index,order in enumerate(('host-first','controller-first')):
    h=root/('host'+str(index));c=root/('central'+str(index))
    if order=='host-first':HOST.write_candidate(h,selected_host_release=raw,controller_entry=ce);B.write(c,host_entry=he)
    else:B.write(c,host_entry=he);HOST.write_candidate(h,selected_host_release=raw,controller_entry=ce)
    values={n:(h/n).read_bytes()for n in names};self.assertEqual(values,{n:(c/n).read_bytes()for n in names})
    self.assertEqual((h/'functional-default-release.json').read_bytes(),raw);self.assertEqual((h/'xenoid-functional-default-tools.tar.gz').read_bytes(),code)
    self.assertEqual((c/'functional-controller-release.json').read_bytes(),central[1]);self.assertFalse(json.loads(central[1])['runtimeQualified']);self.assertIsNone(json.loads(central[1])['actualLoadedControllerProof'])
    self.assertIn(B.sha(he).encode(),values['install.sh']);self.assertIn(B.sha(ce).encode(),values['install.sh'])
    if reference is None:reference=values
    self.assertEqual(values,reference)
  bad=dict(host);bad['qualification']={}
  with self.assertRaisesRegex(ValueError,'not_qualified'):HOST.selected_release(json.dumps(bad).encode())
  bad=dict(host);bad['target']={**host['target'],'native':'0'*64}
  with self.assertRaisesRegex(ValueError,'changes_frozen_inputs'):HOST.selected_release(json.dumps(bad).encode())
 def selected(self):
  host=HOST.candidate()[0];central=B.candidate()[0];host.update(runtimeQualified=True,defaultActivation=True,qualification={'fixtureOnlyNotLive':'selected host metadata'});central.update(runtimeQualified=True,defaultActivation=True,qualification={'fixtureOnlyNotLive':'selected central metadata'},actualLoadedControllerProof={'fixtureOnlyNotLive':'synthetic physical proof'})
  raw=lambda v:(json.dumps(v,sort_keys=True,indent=2)+'\n').encode();hraw,craw=raw(host),raw(central);return hraw,craw,HOST.entry_source(B.sha(hraw)),B.entry_source(B.sha(craw))
 def test_selected_activated_both_build_orders_idempotence_and_actual_shell_dispatch(self):
  hraw,craw,he,ce=self.selected();names=('install.sh','xenoid-functional-install.sh','xenoid-functional-controller-install.sh');reference=None
  with tempfile.TemporaryDirectory()as tmp:
   root=Path(tmp).resolve();env=self.tools(root)
   for index,order in enumerate(('host-first','controller-first','host-first')):
    h=root/('host'+str(index));c=root/('controller'+str(index))
    if order=='host-first':HOST.write_candidate(h,selected_host_release=hraw,controller_entry=ce);B.write(c,selected_controller_release=craw,host_entry=he)
    else:B.write(c,selected_controller_release=craw,host_entry=he);HOST.write_candidate(h,selected_host_release=hraw,controller_entry=ce)
    values={n:(h/n).read_bytes()for n in names};self.assertEqual(values,{n:(c/n).read_bytes()for n in names});self.assertEqual((h/'functional-default-release.json').read_bytes(),hraw);self.assertEqual((c/'functional-controller-release.json').read_bytes(),craw)
    if reference is None:reference=values
    self.assertEqual(values,reference);self.assertIn(B.sha(ce).encode(),values['install.sh']);self.assertIn(B.sha(he).encode(),values['install.sh']);target=root/('actual-main'+str(index));target.mkdir();(target/'install.sh').write_bytes(values['install.sh']);(target/'install-controller.sh').write_bytes(ce);result=subprocess.run(['bash',str(target/'install.sh'),'--controller','--help'],capture_output=True,env=env,check=False);self.assertEqual(result.returncode,0,result.stderr);self.assertIn(b'Normal central controller install/update',result.stdout)
 def test_activated_rebuild_requires_explicit_peer_and_frozen_input_changes_refuse(self):
  hraw,craw,he,ce=self.selected()
  with tempfile.TemporaryDirectory()as tmp:
   root=Path(tmp).resolve()
   with self.assertRaisesRegex(ValueError,'explicit_selected_controller_entry'):HOST.write_candidate(root/'host',selected_host_release=hraw)
   with self.assertRaisesRegex(ValueError,'explicit_selected_host_entry'):B.write(root/'central',selected_controller_release=craw)
   self.assertFalse((root/'host').exists());self.assertFalse((root/'central').exists());bad=json.loads(craw);bad['controllerArchive']['sha256']='0'*64
   with self.assertRaisesRegex(ValueError,'changes_frozen_inputs'):B.write(root/'bad',selected_controller_release=json.dumps(bad).encode(),host_entry=he)
 def test_default_gate_derives_fresh_candidate_without_reading_worktree_peer_entry(self):
  original=Path.read_bytes
  def guarded(path):
   if path==ROOT/'install-controller.sh':raise AssertionError('stale peer worktree entry read')
   return original(path)
  with patch.object(Path,'read_bytes',guarded):value=HOST.main_gate(B.sha(HOST.entry_source(B.sha(HOST.candidate()[1]))))
  self.assertIn(B.sha(B.entry_source(B.sha(B.candidate()[1]))).encode(),value)
 def tools(self,root,successor=False):
  bin=root/'bin';bin.mkdir();sha=bin/'sha256sum';sha.write_text('#!/usr/bin/env python3\nimport hashlib,pathlib,sys\nfor line in sys.stdin:\n d,p=line.rstrip("\\n").split("  ",1)\n if hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()!=d:sys.exit(1)\n');sha.chmod(0o755)
  curl=bin/'curl'
  curl.write_text("""#!/usr/bin/env python3
import os,pathlib,sys
args=sys.argv[1:]
urls=[arg for arg in args if arg.startswith("https://")]
if urls!=[os.environ["EXPECTED_CONTROLLER_URL"]]:sys.exit(43)
pathlib.Path(args[args.index("-o")+1]).write_bytes(pathlib.Path(os.environ["CONTROLLER_FILE"]).read_bytes())
""")
  curl.chmod(0o755)
  return {**os.environ,'PATH':str(bin)+os.pathsep+os.environ['PATH'],
          'EXPECTED_CONTROLLER_URL':dispatch.entry_url(successor,controller=True),
          'CONTROLLER_FILE':str(legacy_entrypoint('install-controller.sh'))}
 def test_actual_main_and_stdin_controller_help_dispatch_without_host_or_network(self):
  with tempfile.TemporaryDirectory()as tmp:
   successor=dispatch.selected_successor() is not None
   expected=b'Install the successor controller reader' if successor else b'Normal central controller install/update'
   env=self.tools(Path(tmp),successor)
   a=subprocess.run(['bash',str(legacy_entrypoint('install.sh')),'--controller','--help'],capture_output=True,env=env,check=False);self.assertEqual(a.returncode,0,a.stderr);self.assertIn(expected,a.stdout);self.assertNotIn(b'Normal install: pinned',a.stdout)
   b=subprocess.run(['bash','-s','--','--controller','--help'],input=legacy_entrypoint('install.sh').read_bytes(),capture_output=True,env=env,check=False);self.assertEqual(b.returncode,0,b.stderr);self.assertEqual(a.stdout,b.stdout)
   host=subprocess.run(['bash',str(legacy_entrypoint('install.sh')),'--help'],capture_output=True,env=env,check=False);self.assertEqual(host.returncode,0,host.stderr);self.assertIn(b'Normal install: pinned',host.stdout)
if __name__=='__main__':unittest.main()
