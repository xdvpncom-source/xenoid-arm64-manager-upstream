"""Append a source-only Next publisher to the exact reviewed F88 publisher."""
import hashlib
from pathlib import Path
HERE=Path(__file__).parent
BASE_SHA='87fac48146092318137cefc23ac3a8e13c2928c77f72e35b01893d47192890e7'
BEFORE={'device_scripts.py':'dafe365e2c7392a92fc1949c2b61da1350a536b29a843de9904c776ce44a6696','worker_distribution.py':'e7a7b26131f46518f24fd3a45f326f33c6b2b804ed8adbb0158a1be4e6fdad79','system_anr_close.py':'0b95a3c7d4efa36a84853a5263c274edd25d6489818600191173388ce488dbc9','system_contract.py':'586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4','system_worker_input.py':'4b88ca605e5d4e996ba08af343d915043873e2b1a9bdba8909e59dc63e65545f','worker_input.py':'f5c1c5d26c42f300ac49653e1a6befae93a043604fb8c15a9350fecca50804bd'}
COMPANION={'host.py':'cfb023ab434eb26e039e727f2149dc5e15af54f3752344288e7650f776b3646a','compatibility.py':'e50b5276adac4f15cb82294f8791542ab1065dd84b35afc7963db8274b37d93e'}
F88_PACKAGE='f88b6feb3907d984b4f2abfe06779d07964fb6b856e3b67be6310272d38d4fea'
F88_REGISTRY_SHA='6a3b3063059d1c132dbfd20f2a18fe12157d126ac16c320aacfad440289d3844'
ALIASES=('orphan_system_anr_close.py','orphan_system_contract.py','orphan_worker_input.py')

ADDITION=r'''
# Separate Next selector and aliases; F88 remains the complete predecessor.
PACKAGE_ID=@PACKAGE@
REGISTRY='.orphan-permission-config.json'
SOURCE_PINS=@SOURCE_PINS@
CONTROLLER_BEFORE=@BEFORE@
CONTROLLER_AFTER=@AFTER@
F88_PANEL=@F88_PANEL@
F88_COMPANION=@COMPANION@
F88_REGISTRY='.stale-system-close-config.json'
F88_REGISTRY_SHA=@F88_REGISTRY_SHA@
NEXT_FILES=('worker_distribution.py','orphan_system_anr_close.py','orphan_system_contract.py','orphan_worker_input.py')
distribution=SimpleNamespace(BUNDLE_ID=PACKAGE_ID,REGISTRY=REGISTRY)

def registry(hosts):
    need(type(hosts)is list and len(hosts)<=4096 and len(hosts)==len(set(hosts))
         and all(type(v)is int and v>0 for v in hosts),'source_install_hosts_invalid')
    return encoded({'schema':'dev.xenoid.orphan-permission-distribution/v1','package_sha256':PACKAGE_ID,'hosts':sorted(hosts)})+b'\n'

def validate_registry(raw,package=PACKAGE_ID):
    value=json.loads(raw)
    need(type(value)is dict and set(value)=={'schema','package_sha256','hosts'}
         and value['schema']=='dev.xenoid.orphan-permission-distribution/v1'and value['package_sha256']==package
         and type(value['hosts'])is list and len(value['hosts'])<=4096
         and len(value['hosts'])==len(set(value['hosts']))and all(type(v)is int and v>0 for v in value['hosts'])
         and value['hosts']==[19],
         'source_install_registry_changed')
    return value

def plan(panel,companion,hosts,*,owner=0):
    verify_release(owner)
    root,guard=panel_path(panel,owner);companion=Path(companion).absolute();companion_id=directory(companion,owner)
    compatibility.validate_panel(root,owner=owner)
    current,_=read(root/'device_scripts.py',owner=owner);current_sha=sha(current)
    need(current_sha in(CONTROLLER_BEFORE,CONTROLLER_AFTER),'source_install_controller_changed')
    initial=current_sha==CONTROLLER_BEFORE
    f88_raw,_=read(root/F88_REGISTRY,owner=owner)
    need(sha(f88_raw)==F88_REGISTRY_SHA,'source_install_f88_registry_changed')
    f88=json.loads(f88_raw)
    need(f88.get('schema')=='dev.xenoid.stale-system-close-distribution/v1'
         and f88.get('package_sha256')==@F88_PACKAGE@,'source_install_f88_registry_changed')
    # All original aliases and the bootstrap F5 stay byte-identical.
    for name,pin in F88_PANEL.items():
        if name in('device_scripts.py','worker_distribution.py'):continue
        need(sha(read(root/name,owner=owner)[0])==pin,'source_install_f88_alias_changed')
    configured,_=read(root/REGISTRY,owner=owner,missing=True)
    if initial:
        need(configured is None,'source_install_initial_registry_present')
        selected=registry([19]if hosts is None else hosts)
        need(validate_registry(selected)['hosts']==[19],'source_install_initial_canary_scope')
    else:
        need(configured is not None,'source_install_existing_registry_missing')
        previous=validate_registry(configured)
        selected=registry(previous['hosts']if hosts is None else hosts)
    need(set(validate_registry(selected)['hosts'])<=set(f88['hosts']),'source_install_hosts_outside_f88')
    desired={root/'device_scripts.py':read(HERE/'device_scripts.py',owner=owner)[0],root/REGISTRY:selected}
    for name in NEXT_FILES:desired[root/name]=read(HERE/name,owner=owner)[0]
    for name in F88_COMPANION:desired[companion/name]=read(HERE/name,owner=owner)[0]
    pair={name:sha(read(companion/name,owner=owner)[0])for name in F88_COMPANION}
    desired_pair={name:sha(desired[companion/name])for name in F88_COMPANION}
    need(pair in((F88_COMPANION,desired_pair)if initial else(desired_pair,)),'source_install_companion_changed')
    before={}
    for path,wanted in desired.items():
        present,meta=read(path,owner=owner,missing=True)
        if path.parent==companion:
            need(present is not None and sha(present)==pair[path.name],'source_install_companion_changed')
        elif path.name not in('device_scripts.py',REGISTRY):
            expected=F88_PANEL.get(path.name)if initial else sha(wanted)
            need((present is None and expected is None)or(present is not None and expected is not None and sha(present)==expected),
                 'source_install_existing_file_changed')
        before[str(path)]={'sha256':sha(present)if present is not None else None,'metadata':meta}
    panel_skip={path.name for path in desired if path.parent==root}
    companion_skip={path.name for path in desired if path.parent==companion}
    saved=(protected(root,panel_skip,owner),protected(companion,companion_skip,owner))
    def unchanged():
        guard();need(directory(companion,owner)==companion_id,'source_install_companion_directory_changed')
        need((protected(root,panel_skip,owner),protected(companion,companion_skip,owner))==saved,'source_install_unrelated_changed')
    unchanged()
    return {'root':root,'companion':companion,'desired':desired,'before':before,'guard':unchanged,'owner':owner}

def public_plan(value):
    return {'schema':'dev.xenoid.orphan-permission-controller-source-plan/v1','package_sha256':PACKAGE_ID,
        'panel':str(value['root']),'companion':str(value['companion']),'before':value['before'],
        'after':{str(path):sha(raw)for path,raw in value['desired'].items()},
        'registry':validate_registry(value['desired'][value['root']/REGISTRY]),'runtime_actions':False}
'''

def sha(raw):return hashlib.sha256(raw).hexdigest()
def render(base,manifest,sources):
    raw=base.encode()if type(base)is str else base
    if sha(raw)!=BASE_SHA:raise ValueError('orphan_publisher_base_changed')
    source=raw.decode();marker="if __name__=='__main__':main()"
    if source.count(marker)!=1:raise ValueError('orphan_publisher_main_changed')
    values={'PACKAGE':manifest['package_sha256'],'SOURCE_PINS':{n:sha(v)for n,v in sources.items()},
            'BEFORE':BEFORE['device_scripts.py'],'AFTER':manifest['controller_after'],
            'F88_PANEL':BEFORE,'COMPANION':COMPANION,'F88_REGISTRY_SHA':F88_REGISTRY_SHA,'F88_PACKAGE':F88_PACKAGE}
    addition=ADDITION
    for key,value in values.items():addition=addition.replace('@'+key+'@',repr(value))
    if '@'in addition:raise ValueError('orphan_publisher_unexpanded')
    result=source.replace(marker,addition+'\n\n'+marker,1)
    compile(result,'<orphan-source-publisher>','exec');return result
