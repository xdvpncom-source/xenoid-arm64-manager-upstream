"""Build the exact optional source package from a caller-supplied fd2 controller.

This command creates a new local directory only. It never connects, installs,
queues workers or changes a service. Enrollment remains off until explicitly
planned/applied by the generated source-only installer.
"""
import argparse,hashlib,json,os
from pathlib import Path
import controller_patch as patch
import publisher
HERE=Path(__file__).parent

def sha(raw):return hashlib.sha256(raw).hexdigest()
def need(ok,why):
    if not ok:raise ValueError(why)
def checked(path,pin):
    value=Path(path).read_bytes();need(sha(value)==pin,'system_anr_release_source_changed');return value

# Reproduce this historical stage from its frozen inputs. The active
# companion also recognizes the later orphan and failed-round stages.
BASES = HERE.parent / 'orphan-permission-task' / 'bases'


def build(controller_source):
    release=json.loads((HERE/'release.json').read_bytes())
    need(release['schema']=='dev.xenoid.system-anr-public-release/v1'and release['worker_after']==patch.PINS['script_host.py']and release['worker_pins']==patch.PINS,'system_anr_release_changed')
    old=controller_source.decode('utf-8','strict')if type(controller_source)is bytes else controller_source
    controller=patch.patch(old).encode();need(sha(controller)==release['controller_after'],'system_anr_controller_changed')
    # This insertion order also reproduces the reviewed publisher bytes.
    sources={'worker_distribution.py':checked(HERE/'distribution.py',release['distribution_sha256']),
        'device_scripts.py':controller,
        'system_anr_close.py':checked(HERE/'system_anr_close.py',patch.PINS['system_anr_close.py']),
        'system_contract.py':checked(HERE/'system_contract.py',patch.PINS['system_contract.py']),
        'system_worker_input.py':checked(HERE/'system_worker_input.py',patch.PINS['worker_input.py']),
        'compatibility.py':checked(BASES/'f88-compatibility.py.txt',release['companion']['compatibility.py']),
        'host.py':checked(BASES/'f88-host.py.txt',release['companion']['host.py'])}
    base=checked(HERE/'installer_base.py',publisher.BASE_SHA).decode()
    sources['controller_install.py']=publisher.render(base,release,sources).encode()
    need(sha(sources['controller_install.py'])==release['publisher_sha256'],'system_anr_publisher_changed')
    manifest={'schema':'dev.xenoid.generic-source-release/v1','package_sha256':release['package_sha256'],
        'controller_before':release['controller_before'],'controller_after':release['controller_after'],
        'files':{name:sha(raw)for name,raw in sources.items()},'runtime_actions':False}
    expected=json.loads((HERE/'expected-source-release.json').read_bytes())
    need(manifest==expected,'system_anr_source_manifest_changed')
    sources['source-release.json']=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    return sources,manifest

def write(output,sources):
    output=Path(output);output.mkdir(mode=0o700)
    for name,value in sources.items():
        fd=os.open(output/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb')as stream:os.fchmod(stream.fileno(),0o600);stream.write(value);stream.flush();os.fsync(stream.fileno())

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--controller-source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    sources,manifest=build(a.controller_source.read_bytes());write(a.output,sources);print(json.dumps(manifest,sort_keys=True))
if __name__=='__main__':main()
