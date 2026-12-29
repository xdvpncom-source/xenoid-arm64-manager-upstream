"""Rebuild reviewed Next sources locally from an exact operator-supplied F88 controller.

No network, installation, service operation, queue or enrollment is performed.
"""
import argparse,hashlib,importlib.util,json,os
from pathlib import Path
HERE=Path(__file__).parent
F88=Path(os.environ.get('XENOID_F88_ADDON',str(HERE.parent/'system-anr-close')))
def local(name,path=None):
 spec=importlib.util.spec_from_file_location('portable_orphan_'+name,path or HERE/(name+'.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
patch=local('controller_patch');companion=local('companion');publisher=local('publisher');worker=local('worker_builder')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def need(ok,why):
 if not ok:raise ValueError(why)
def checked(path,pin):
 value=Path(path).read_bytes();need(sha(value)==pin,'orphan_public_source_changed');return value
def f88_publisher(controller):
 release=json.loads((F88/'release.json').read_bytes())
 need(release['controller_after']==patch.F88_CONTROLLER_SHA and release['package_sha256']==patch.F88_PACKAGE,'orphan_public_f88_release_changed')
 pins=patch.F88_PINS
 sources={'worker_distribution.py':checked(F88/'distribution.py','e7a7b26131f46518f24fd3a45f326f33c6b2b804ed8adbb0158a1be4e6fdad79'),
  'device_scripts.py':controller,'system_anr_close.py':checked(F88/'system_anr_close.py',pins['system_anr_close.py']),
  'system_contract.py':checked(F88/'system_contract.py',pins['system_contract.py']),
  'system_worker_input.py':checked(F88/'system_worker_input.py',pins['worker_input.py']),
  'compatibility.py':checked(HERE/'bases/f88-compatibility.py.txt',companion.BEFORE['compatibility.py']),
  'host.py':checked(HERE/'bases/f88-host.py.txt',companion.BEFORE['host.py'])}
 tool=local('f88_publisher',F88/'publisher.py');base=checked(F88/'installer_base.py',tool.BASE_SHA).decode()
 out=tool.render(base,release,sources);need(sha(out.encode())==publisher.BASE_SHA and out.encode()==checked(HERE/'bases/f88-publisher.py.txt',publisher.BASE_SHA),'orphan_public_f88_publisher_changed');return out

def build(controller_source,worker_source=None):
 release=json.loads((HERE/'release.json').read_bytes());need(release['schema']=='dev.xenoid.orphan-permission-public-release/v1','orphan_public_release_changed')
 pins={n:release['worker_pins'][n]for n in('script_host.py','worker_input.py','system_anr_close.py','system_contract.py','waiting_input.py')}
 old=controller_source.decode('utf-8','strict')if type(controller_source)is bytes else controller_source
 need(type(old)is str and sha(old.encode())==release['controller_before']==patch.F88_CONTROLLER_SHA,'orphan_public_controller_unreviewed')
 patch.F88=F88
 controller=patch.controller(old,pins).encode();need(sha(controller)==release['controller_after'],'orphan_public_controller_changed')
 contract=checked(F88/'system_contract.py',pins['system_contract.py'])
 if worker_source is not None:
  before=worker_source.decode('utf-8','strict')if type(worker_source)is bytes else worker_source
  rebuilt=worker.build(before,checked(F88/'system_worker_input.py',patch.F88_PINS['worker_input.py']).decode(),contract.decode())
  need(sha(rebuilt['script_host.py'].encode())==pins['script_host.py'],'orphan_public_worker_changed')
 sources={'device_scripts.py':controller,'worker_distribution.py':checked(HERE/'distribution.py',release['distribution_sha256']),
  'orphan_system_anr_close.py':checked(HERE/'system_anr_close.py',pins['system_anr_close.py']),
  'orphan_system_contract.py':contract,'orphan_worker_input.py':checked(HERE/'orphan_worker_input.py',pins['worker_input.py'])}
 overlay,receipt=companion.build(pins,release);sources.update(overlay)
 need(receipt['after']==release['companion'],'orphan_public_companion_changed')
 sources['controller_install.py']=publisher.render(f88_publisher(old.encode()),release,sources).encode()
 need(sha(sources['controller_install.py'])==release['publisher_sha256'],'orphan_public_publisher_changed')
 manifest={'schema':'dev.xenoid.generic-source-release/v1','package_sha256':release['package_sha256'],
  'controller_before':release['controller_before'],'controller_after':release['controller_after'],
  'files':{n:sha(v)for n,v in sources.items()},'runtime_actions':False}
 need(manifest==json.loads((HERE/'expected-source-release.json').read_bytes()),'orphan_public_manifest_changed')
 sources['source-release.json']=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode();return sources,manifest

def write(output,sources):
 output=Path(output);output.mkdir(mode=0o700)
 for name,value in sources.items():
  need(Path(name).name==name,'orphan_public_output_name_invalid')
  fd=os.open(output/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
  with os.fdopen(fd,'wb')as f:os.fchmod(f.fileno(),0o600);f.write(value);f.flush();os.fsync(f.fileno())
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--controller-source',type=Path,required=True);p.add_argument('--worker-source',type=Path);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 files,manifest=build(a.controller_source.read_bytes(),a.worker_source.read_bytes()if a.worker_source else None);write(a.output,files);print(json.dumps(manifest,sort_keys=True))
if __name__=='__main__':main()
