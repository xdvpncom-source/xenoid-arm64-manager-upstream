"""Finite new normal lifecycle; original source/SDK owners stay unchanged."""
import contextlib
import ast
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
from legacy_entrypoints import legacy_entrypoint, legacy_root
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/'addons/rootfs-graphics/functional-default'
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
I=load('_normal_default_install_tests',D/'install.py')
B=load('_normal_default_distribution_tests',D/'build_release.py')
P=load('_normal_default_preservation_tests',D/'preservation.py')
def observed():return {'ok':True,'readOnly':True,'state':'committed','manifestSha256':I.SDK,
 'nativeFilesVerified':128,'sdkSha256':I.WORKER,'sdkChanges':0,'registrationChanges':0}
def checked_in_host_release():
 raw=(D/'release.json').read_bytes();candidate=B.candidate()
 # An exact held candidate or an explicitly qualified selection is valid;
 # selected_release still refuses altered archives and incomplete qualification.
 return candidate if raw==candidate[1] else B.selected_release(raw)

def selected_successor():
 # Keep the v3 roots until the two exact v4 descriptors are selected together.
 folder=D.parent/'functional-successor'
 host=(folder/'normal/release.json').read_bytes()
 controller=(folder/'normal-controller/release.json').read_bytes()
 flags=[record[key] for record in (json.loads(host),json.loads(controller))
        for key in ('runtimeQualified','defaultActivation')]
 if all(flag is False for flag in flags):return None
 if not all(flag is True for flag in flags):
  raise ValueError('inconsistent_successor_activation')
 builder=load('_paired_successor_dispatch_tests',folder/'normal/build_release.py')
 pair=builder.outputs(host,controller)
 for name,entry in (('normal','xenoid-functional-successor-install.sh'),
                    ('normal-controller','xenoid-functional-successor-controller-install.sh')):
  if (folder/name/'normal-entry.sh').read_bytes()!=pair[entry]:
   raise ValueError('successor_dispatch_entry_mismatch')
 return {'install.sh':checked_host_entry(pair['install.sh']), 'install-controller.sh':pair['install-controller.sh']}

DS_URL='https://github.com/xdvpncom-source/xenoid-arm64-manager/releases/download/rootfs-graphics-cpu-vulkan-ds/xenoid-cpu-vulkan-ds-install.sh'
YUV_URL='https://raw.githubusercontent.com/xdvpncom-source/xenoid-arm64-manager/main/addons/rootfs-graphics/mesa-yuv/defaults/entry.sh'
YUV=D.parent/'mesa-yuv/defaults'

def checked_host_entry(v4):
 # Rebuild the selected entry from the exact v4 bytes and the separate CPU descriptor.
 folder=D.parent/'cpu-pair'
 descriptor=folder/'cpu-pair-release.json'
 if not descriptor.is_file():return v4
 builder=load('_cpu_pair_dispatch',folder/'build_release.py')
 raw=descriptor.read_bytes()
 active=builder.cpu.release(raw,builder.sha(raw),checking=False)
 if active['sources']!=builder.SOURCES:raise ValueError('cpu_source_pin')
 entry=(folder/'entry.sh.in').read_bytes().replace(b'@RELEASE@',builder.sha(raw).encode())
 entry=entry.replace(b'@PROGRAM@',active['program'].encode())
 if entry!=(folder/'entry.sh').read_bytes():raise ValueError('cpu_entry_pin')
 v1=builder.entrypoint(v4,entry)
 vk=folder.parent/'cpu-vulkan-v2'
 if not (vk/'entry.sh').is_file():return v1
 release=load('_cpu_vulkan_public_dispatch',vk/'public_release.py')
 previous=(vk/'entry.sh').read_bytes()
 v2=release.entrypoint(v1,previous)
 ds=folder.parent/'cpu-vulkan-ds'
 if not (ds/'entry.sh').is_file():return v2
 builder=load('_cpu_vulkan_ds_dispatch',ds/'build.py')
 entry=(ds/'entry.sh').read_bytes()
 root,expected=builder.build(v2,previous,builder.unpack(entry))
 if expected!=entry:raise ValueError('ds_entry_pin')
 # The DS gate is frozen. Verify the current YUV wrapper independently,
 # then reproduce the exact changes to the dispatcher and QA manifest pin.
 if (YUV/'entry.sh').is_file():
  yuv=load('_mesa_yuv_dispatch',YUV/'build.py').build()
  if yuv!=(YUV/'entry.sh').read_bytes():raise ValueError('yuv_entry_pin')
  root=root.replace(b'CPU Vulkan DS for new devices',b'prebuilt Mesa YUV for new devices')
  root=root.replace(b'Vulkan DS: --status-ds-default',
                    b'Mesa YUV: --status-yuv-default, --stage-yuv-default, --select-yuv-default, --recover-yuv-default, --rollback-yuv-default.\n'
                    b'Vulkan DS: --status-ds-default')
  root=root.replace(DS_URL.encode(),YUV_URL.encode()).replace(b'--max-filesize 524288',b'--max-filesize 1048576')
  root=root.replace(b'cpu-vulkan-ds/entry.sh',b'mesa-yuv/defaults/entry.sh')
  root=root.replace(b'xenoid-cpu-vulkan-ds-install.sh',b'xenoid-mesa-yuv-install.sh')
  root=root.replace(I.sha(entry).encode(),I.sha(yuv).encode())
 # These expected entry bytes belong to the frozen legacy snapshot, including
 # its QA manifest. Active release manifest validation uses the current tree.
 return root.replace(b'qa_manifest_sha256=63456918a9bacef14bf7ad255023271280bbd19f64343609043259af6df3f40d',
                     b'qa_manifest_sha256='+I.sha((legacy_root()/'qa/manifest.sha256').read_bytes()).encode())

def entry_url(successor,controller=False):
 if successor and not controller and (YUV/'entry.sh').is_file():
  return YUV_URL
 if successor and not controller and (D.parent/'cpu-vulkan-ds/entry.sh').is_file():
  return DS_URL
 if successor and not controller and (D.parent/'cpu-vulkan-v2/entry.sh').is_file():
  return 'https://github.com/xdvpncom-source/xenoid-arm64-manager/releases/download/rootfs-graphics-cpu-vulkan-v2/xenoid-cpu-vulkan-v2-install.sh'
 if successor and not controller and (D.parent/'cpu-pair/cpu-pair-release.json').is_file():
  return 'https://github.com/xdvpncom-source/xenoid-arm64-manager/releases/download/rootfs-graphics-cpu-pair-v1/xenoid-cpu-pair-install.sh'
 release='v4/xenoid-functional-successor' if successor else 'v3/xenoid-functional'
 suffix='-controller-install.sh' if controller else '-install.sh'
 return 'https://github.com/xdvpncom-source/xenoid-arm64-manager/releases/download/rootfs-graphics-addon-'+release+suffix

class FixtureHost:
 def __init__(self,state='base',fail=False,drift=False):
  self.state=state;self.events=[];self.fail=fail;self.drift=drift;self.promoted=False
 def inspect(self):self.events.append('inspect:'+self.state);return self.state
 def snapshot(self):
  self.events.append('snapshot');return {'dataUuid':'same-data','touch':'official',
   'sdkEnablement':['enabled','disabled'],'changed':self.drift and self.promoted}
 def compare(self,a,b):
  if a!=b:raise RuntimeError('preservation_changed')
 def observe(self):self.events.append('normal128-observe');return observed()
 def record(self,name,value):self.events.append('record:'+name)
 @contextlib.contextmanager
 def drained(self):
  self.events.append('drain-hold')
  try:yield
  finally:self.events.append('drain-release')
 def quiescent(self):self.events.append('quiescent')
 def bootstrap(self):self.events.append('original113-bootstrap');self.state='113'
 def promote(self,**guards):
  self.events.append('typed128-promote');guards['assert_quiescent']();guards['assert_preserved']()
  if self.fail:self.state='partial';raise RuntimeError('owned_failure')
  self.state='128';self.promoted=True;guards['assert_preserved']();return {'phase':'committed','fixtureOnly':True}
 def recover(self,**guards):
  self.events.append('original-owned-recover');guards['assert_quiescent']();guards['assert_preserved']();self.state='113';return {'phase':'prior-source-restored-sdk-held'}
 def restore(self):self.events.append('restore-owned-readers')
 def after_restore(self,before):self.events.append('check-restored-flags')

class Tests(unittest.TestCase):
 def test_fresh_bootstrap_then_typed128_commit_precedes_restore_and_ready(self):
  h=FixtureHost();v=I.transaction(h)
  self.assertTrue(v['hostSourceReady']);self.assertFalse(v['newDeviceCreated'])
  self.assertLess(h.events.index('original113-bootstrap'),h.events.index('typed128-promote'))
  self.assertLess(h.events.index('record:source128-committed'),h.events.index('restore-owned-readers'))
  self.assertLess(h.events.index('restore-owned-readers'),h.events.index('record:complete'))
 def test_existing113_skips_bootstrap_and_current128_is_readonly_reuse(self):
  h=FixtureHost('113');I.transaction(h);self.assertNotIn('original113-bootstrap',h.events)
  h=FixtureHost('128');v=I.transaction(h)
  self.assertTrue(v['reused']);self.assertNotIn('drain-hold',h.events)
  self.assertNotIn('restore-owned-readers',h.events);self.assertNotIn('typed128-promote',h.events)
 def test_failed_or_drifted_promotion_never_restores_or_marks_ready(self):
  for option in ('fail','drift'):
   h=FixtureHost('113',**{option:True})
   with self.subTest(option=option),self.assertRaises(RuntimeError):I.transaction(h)
   self.assertNotIn('restore-owned-readers',h.events);self.assertNotIn('record:complete',h.events)
 def test_partial_requires_explicit_original_recovery_and_stays_held(self):
  h=FixtureHost('partial')
  with self.assertRaisesRegex(RuntimeError,'explicit_recovery'):I.transaction(h)
  self.assertNotIn('drain-hold',h.events)
  v=I.transaction(h,recover=True);self.assertFalse(v['hostSourceReady'])
  self.assertIn('original-owned-recover',h.events);self.assertNotIn('typed128-promote',h.events)
  self.assertNotIn('restore-owned-readers',h.events)
 def test_pending_owned_readers_need_explicit_recovery_after_source_commit(self):
  h=FixtureHost('readers-held-128')
  with self.assertRaisesRegex(RuntimeError,'reader_restoration_requires_explicit_recovery'):I.transaction(h)
  v=I.transaction(h,recover=True)
  self.assertTrue(v['hostSourceReady']);self.assertNotIn('typed128-promote',h.events)
  self.assertIn('restore-owned-readers',h.events)
 def test_candidate_metadata_refuses_before_host_or_asset_actions(self):
  m,raw,_=B.candidate()
  with patch.object(subprocess,'run',side_effect=AssertionError('unexpected host control')):
   with self.assertRaisesRegex(RuntimeError,'candidate_not_activated'):I.release(raw,I.sha(raw))
  self.assertFalse(I.release(raw,I.sha(raw),check=True)['defaultActivation'])
  m['target']['sdk']=I.LEGACY_SDK;bad=json.dumps(m).encode()
  with self.assertRaisesRegex(RuntimeError,'coherent_final_source_sdk'):I.release(bad,I.sha(bad),check=True)
 def test_deterministic_code_archive_keeps_old_owners_and_base_byte_exact(self):
  m,raw,code=B.candidate();self.assertEqual((raw,code),B.candidate()[1:])
  self.assertFalse(m['runtimeQualified']);self.assertFalse(m['defaultActivation']);self.assertIsNone(m['qualification'])
  with tarfile.open(fileobj=io.BytesIO(code),mode='r:gz')as t:
   self.assertEqual(set(t.getnames()),set(m['codeFiles']))
   self.assertEqual(I.sha(t.extractfile('legacy-install-addon.py').read()),'f7ba1691f3cba5a708fb048b376d2ae039ca152b1152ab3d88a648a852423d9b')
   self.assertEqual(I.sha(t.extractfile('base-install-v54.sh').read()),'c2c2360479a159072c060be1d80746d80a58d8fbfadc5a1571f337d30ce50a7d')
   self.assertNotIn('.apk',str(t.getnames()));self.assertNotIn('.so',str(t.getnames()))
  self.assertEqual(m['target']['graphicsManifestSha256'],'d22029150723e45cd336d3d7e909605ce38f329c14e7b139ad9991f0359913c8')
  for row in [m['codeArchive'],*m['archives'].values()]:self.assertEqual(row['url'],B.BASE_URL+row['file'])
 def test_original_frozen_source_and_sdk_archive_pins_remain_coherent(self):
  path=D.parent/'functional-source/build_distribution.py';old=load('_unchanged_frozen_source_archive_tests',path)
  archives=old.build_archives();m,_,_=B.candidate()
  for role in ('bootstrapSource','bootstrapSdk','functional128'):
   row=m['archives'][role];self.assertEqual((I.sha(archives[row['file']]),len(archives[row['file']])),(row['sha256'],row['bytes']))
 def test_entry_chain_is_pinned_before_execution_and_shell_syntax_valid(self):
  m,raw,_=B.candidate();entry=B.entry_source(I.sha(raw));gate=B.main_gate(I.sha(entry))
  self.assertIn(I.sha(raw).encode(),entry);self.assertIn(I.sha(entry).encode(),gate)
  self.assertNotIn(b'releases/latest',entry+gate)
  self.assertLess(entry.index(b'Candidate normal128 default is not activated'),entry.index(b'python3 -B "$stage/code/install.py"'))
  for source in (entry,b'#!/usr/bin/env bash\nset -euo pipefail\n'+gate):
   result=subprocess.run(['bash','-n'],input=source,capture_output=True,check=False)
   self.assertEqual(result.returncode,0,result.stderr)
  _,selected_raw,_=checked_in_host_release();selected_entry=B.entry_source(I.sha(selected_raw))
  central=B.central_builder();_,held_central_raw,_,_=central.candidate()
  self.assertEqual((central.HERE/'release.json').read_bytes(),held_central_raw)
  held_central_entry=central.entry_source(I.sha(held_central_raw))
  self.assertEqual(I.sha(held_central_entry),'1b3a53f394711b0853c04160bea718d95a47e220165f19064d9f7cabb0ee5900')
  self.assertEqual(I.sha(selected_entry),'b9af7b47a2b6c049a56b6b3fa90d96467ff54a820a8df7e2530881fd78240d1b')
  self.assertEqual((D/'install-entry.sh').read_bytes(),selected_entry)
  selected_gate=B.main_gate(I.sha(selected_entry),I.sha(held_central_entry))
  base=(D/'base-install-v54.sh').read_bytes();needle=b'set -euo pipefail\n'
  legacy=base.replace(needle,needle+b'\n'+selected_gate+b'\n',1)
  self.assertEqual(I.sha(legacy),'29f26ba98b612203fc3d7f2f3429f7cb28bca3e103461588fe762c091f9414e5')
  expected=selected_successor() or {'install.sh':legacy,'install-controller.sh':held_central_entry}
  for name in ('install.sh','install-controller.sh'):
   self.assertEqual(legacy_entrypoint(name).read_bytes(),expected[name])
  result=subprocess.run(['bash',str(legacy_entrypoint('install.sh')),'--help'],capture_output=True,check=False)
  self.assertEqual(result.returncode,0,result.stderr);self.assertIn(b'source128',result.stdout)
  with tempfile.TemporaryDirectory()as tmp:
   output=Path(tmp).resolve()/'candidate';result=B.write_candidate(output)
   self.assertFalse(result['defaultActivation']);self.assertFalse(result['runtimeQualified'])
   # The default build stays held even after the checked-in host is selected.
   self.assertEqual((output/'install.sh').read_bytes(),base.replace(needle,needle+b'\n'+gate+b'\n',1))
   for line in(output/'SHA256SUMS').read_text().splitlines():
    digest,name=line.split('  ');self.assertEqual(I.sha((output/name).read_bytes()),digest)
   with self.assertRaisesRegex(ValueError,'new_absolute_candidate_output_required'):B.write_candidate(output)
 def test_reader_complete_record_joins_current_plan_hash(self):
  O=load('_real_original_atomic_reader_records',D.parent/'install-addon.py')
  with tempfile.TemporaryDirectory()as tmp:
   host=I.Host.__new__(I.Host);host.O=O;host.state=Path(tmp);host.own_reader_plan=False
   O.atomic(host.state/'reader-plan.json',{'owner':'first'})
   self.assertTrue(host.readers_pending());host.record('complete',{'source':'fixture'})
   self.assertFalse(host.readers_pending());O.atomic(host.state/'reader-plan.json',{'owner':'next'})
   self.assertTrue(host.readers_pending())
 def test_stdin_normal_entry_uses_pinned_fallback_without_unbound_source_or_network(self):
  with tempfile.TemporaryDirectory()as tmp:
   fake=Path(tmp)/'curl'
   fake.write_text("""#!/usr/bin/env python3
import os,sys
urls=[arg for arg in sys.argv[1:] if arg.startswith("https://")]
if urls!=[os.environ["EXPECTED_HOST_URL"]]:sys.exit(43)
print("CURL_STDIN_FALLBACK_REACHED",file=sys.stderr)
sys.exit(42)
""")
   fake.chmod(0o755)
   env={**os.environ,'PATH':str(Path(tmp))+os.pathsep+os.environ['PATH'],
        'EXPECTED_HOST_URL':entry_url(selected_successor() is not None)}
   result=subprocess.run(['bash','-s'],input=legacy_entrypoint('install.sh').read_bytes(),capture_output=True,env=env,check=False)
   self.assertEqual(result.returncode,42,result.stderr);self.assertIn(b'CURL_STDIN_FALLBACK_REACHED',result.stderr)
   self.assertNotIn(b'unbound',result.stderr)
 def test_preservation_reuses_exact_original_readers_and_never_touches_stopped_guests(self):
  source=(D/'preservation.py').read_text()
  self.assertIn('Temporary join index is not a Panel/SDK ID',source)
  self.assertIn('stoppedOwnedMetadataOnly',source)
  before={'ownedContainerMetadata':[{'running':False}],'dataUuid':'same'}
  self.assertTrue(P.compare(before,copy.deepcopy(before)))
  with self.assertRaisesRegex(ValueError,'base_data_ids_touch_or_sdk_enablement_changed'):
   P.compare(before,{**before,'dataUuid':'changed'})
 def test_closed_reader_check_requires_no_pid_or_pending_job(self):
  name='xenoid-panel-script@1.service'
  raw=('Id='+name+'\nActiveState=inactive\nMainPID=0\nControlPID=0\nJob=\n').encode()
  with patch.object(P,'command',return_value=raw):self.assertTrue(P.closed_units([name]))
  for bad in (raw.replace(b'MainPID=0',b'MainPID=123'),raw.replace(b'Job=\n',b'Job=123\n'),raw.replace(b'inactive',b'activating')):
   with patch.object(P,'command',return_value=bad),self.assertRaisesRegex(ValueError,'reader_pid_or_job_not_closed'):
    P.closed_units([name])
 def test_current128_reuse_requires_closed_source_publisher_except_this_owned_transaction(self):
  owner={'pid':123,'startTicks':'456'}
  with patch.object(I,'process',return_value=owner),patch.object(I.os,'getpid',return_value=123):
   with self.assertRaisesRegex(RuntimeError,'source_publisher_still_active'):I.admit_source_owner(owner)
   I.admit_source_owner(owner,own_transaction=True)
  with patch.object(I,'process',return_value={'pid':123,'startTicks':'789'}):I.admit_source_owner(owner)
 def test_exact991_initializer_and_inactive_lifecycle_keep_original_guards(self):
  O=load('_original_outer_for991_gate',D.parent/'install-addon.py');H=I.normal_host_class(O)
  original=O.Host._graphics_gate_initializer;modified=H._graphics_gate_initializer
  self.assertEqual(original.__code__.co_names,modified.__code__.co_names)
  self.assertIn('991e57fc5c43b07eea6c3f82611100f8989a36a82a61ed6f0015e07baae46bab',modified.__code__.co_consts)
  for name in ('_initialize_inactive_worker_gate','hold_worker_gates','worker_snapshot'):
   self.assertIs(getattr(H,name),getattr(O.Host,name))
  def function(path):return next(n for n in ast.parse(path.read_bytes()).body if isinstance(n,ast.FunctionDef)and n.name=='lifecycle_gate')
  old=function(D.parent/'manager-qa/qa_graphics.py');new=function(D.parent/'functional-source/manager-qa/qa_graphics.py');removed=[]
  class Inactive(ast.NodeTransformer):
   def visit_If(self,node):
    if isinstance(node.test,ast.Name)and node.test.id=='worker':
     self.assert_inactive(node);return None
    return self.generic_visit(node)
   def assert_inactive(self,node):
    assert not node.orelse and len(node.body)==1 and isinstance(node.body[0],ast.Expr)
    call=node.body[0].value;assert isinstance(call,ast.Call)and isinstance(call.func,ast.Name)
    removed.append(call.func.id)
  fixed=Inactive().visit(new)
  self.assertEqual(removed,['_component_track_worker','_component_untrack_worker'])
  self.assertEqual(ast.dump(old,include_attributes=False),ast.dump(fixed,include_attributes=False))
 def test_real_frozen_packages_validate_and_typed128_modules_load_without_runtime(self):
  payload_path=os.environ.get('XENOID_CANONICAL25_PAYLOAD')
  if not payload_path:self.skipTest('Set XENOID_CANONICAL25_PAYLOAD to the original hash-pinned canonical25 archive')
  fresh_path=os.environ.get('XENOID_FRESH27_PAYLOAD')
  if not fresh_path:self.skipTest('Set XENOID_FRESH27_PAYLOAD to the exact future-only27 archive')
  m,manifest_raw,code_raw=B.candidate();payload=Path(payload_path).read_bytes();row=m['archives']['canonical25Payload']
  self.assertEqual((I.sha(payload),len(payload)),(row['sha256'],row['bytes']))
  old=load('_real_frozen_source_packages',D.parent/'functional-source/build_distribution.py');archives=old.build_archives()
  O=load('_unchanged_normal113_real_package_validation',D.parent/'install-addon.py')
  with tempfile.TemporaryDirectory()as tmp:
   package=Path(tmp).resolve()/'bootstrap';family=Path(tmp).resolve()/'family';package.mkdir(mode=0o700)
   for role,name,bound in (('bootstrapSource','source',32),('bootstrapSdk','sdk',3)):
    O.extract(archives[m['archives'][role]['file']],package/name,maximum=bound*1024**2)
   O.extract(payload,package/'payload',maximum=192*1024**2)
   O.extract(archives[m['archives']['functional128']['file']],family,maximum=32*1024**2)
   info=json.loads((package/'source/distribution.json').read_bytes())
   metadata={'nativeManifestSha256':I.LEGACY_NATIVE,'sourceBaseTree':info['sourceBaseTree']}
   self.assertEqual(O.validate_package(package,metadata)['sourceFiles'],113)
   source,sdk=O.functional_source_components(package/'source',package/'sdk',owner=os.geteuid())
   _,registry,transition,owner=source.functional_source_modules(sdk_root=package/'sdk',owner=os.geteuid())
   manifest=owner.load_bundle(family/'nativebundle',I.NATIVE)
   self.assertEqual(len(manifest['files']),128)
   self.assertEqual(I.sha((family/'sdk-manifest.json').read_bytes()),I.SDK)
   self.assertEqual(registry.family(I.SDK),{'native':I.NATIVE,'manifest':I.SDK})
   self.assertEqual(next(r['sha256']for r in manifest['files']if r['path']=='data/graphics/rootfs-patch.json'),m['target']['graphicsManifestSha256'])
   code=Path(tmp).resolve()/'code';code.mkdir(mode=0o700)
   with tarfile.open(fileobj=io.BytesIO(code_raw),mode='r:gz')as t:
    for member in t.getmembers():
     path=code/member.name;path.parent.mkdir(parents=True,exist_ok=True)
     path.write_bytes(t.extractfile(member).read());path.chmod(member.mode)
   assets=Path(tmp).resolve()/'assets';assets.mkdir(mode=0o700)
   for role,item in m['archives'].items():
    (assets/item['file']).write_bytes(payload if role=='canonical25Payload'else Path(fresh_path).read_bytes()if role=='fresh27Payload'else archives[item['file']])
   mp=Path(tmp).resolve()/'release.json';mp.write_bytes(manifest_raw)
   original_lstat=Path.lstat;original_fstat=os.fstat
   class RootOwned:
    def __init__(self,value):self.value=value
    def __getattr__(self,key):return 0 if key=='st_uid'else getattr(self.value,key)
   with patch.object(Path,'lstat',lambda p:RootOwned(original_lstat(p))),patch.object(os,'fstat',lambda fd:RootOwned(original_fstat(fd))),patch.object(I,'HERE',code),patch.object(I.os,'geteuid',return_value=0), \
        patch.object(I.subprocess,'run',side_effect=AssertionError('check launched host command')), \
        patch.object(sys,'argv',['install.py','--manifest',str(mp),'--manifest-sha256',I.sha(manifest_raw),'--asset-root',str(assets),'--check']):
    checked=I.main()
   self.assertTrue(checked['ok']);self.assertFalse(checked['sourcePublicationOrDeviceCreationPerformed'])

if __name__=='__main__':unittest.main()
