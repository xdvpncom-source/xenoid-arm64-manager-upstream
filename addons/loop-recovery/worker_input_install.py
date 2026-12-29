"""Install the optional worker-owned hook on an exact compatible controller.

Default is read-only planning. Apply requires quiet controller/companion/timer
units and changes only the seven named source/config files. It never stops or
starts services, queues devices, replaces an SDK, or touches a running worker.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

import compatibility
import worker_controller_patch as patch
import worker_distribution as distribution

HERE=Path(__file__).parent
FILES=('worker_distribution.py','worker_input.py','waiting_input.py')
RELEASE_FILES=(*FILES,'worker_controller_patch.py','worker_input_install.py','host.py','compatibility.py')
UNITS=('xenoid-fleet-control.service','xenoid-qa-recovery.service','xenoid-qa-recovery.timer')
OLD_COMPANION={'host.py':'20a8b6f9e92ad6437fd7800700731d2e772490006da40a55f332ea5d368e1a20',
               'compatibility.py':'0f1437578e5bad3ef1fe555baa9a0998e44f1449da2e017e1ae4bea5d0429f40'}

PREVIOUS_COMPANION={'host.py':'1c4e8696c0fc23162460b28d1829e36957f7b1690e3dcb1310cacc186628cdf7','compatibility.py':'9367fcc994b61f06cd8173511c826fd3587b073d48354aa1b523067ce5bda5b4'}


def need(value,reason):
    if not value:raise RuntimeError(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def fingerprint(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]


def read(path,*,owner=0,missing=False,maximum=268435456):
    path=Path(path)
    try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        if missing:return None,None
        raise
    with os.fdopen(fd,'rb')as stream:
        a=os.fstat(stream.fileno());raw=stream.read(maximum+1);b=os.fstat(stream.fileno())
    need(stat.S_ISREG(a.st_mode)and a.st_uid==owner and a.st_nlink==1 and not a.st_mode&0o022
         and len(raw)==a.st_size<=maximum and fingerprint(a)==fingerprint(b)==fingerprint(path.lstat()),'worker_install_file_changed')
    return raw,fingerprint(a)


def directory(path,owner=0):
    s=Path(path).lstat();need(stat.S_ISDIR(s.st_mode)and s.st_uid==owner and not s.st_mode&0o022,'worker_install_directory')
    return [s.st_dev,s.st_ino,s.st_mode,s.st_uid]


def panel_path(path,owner=0):
    path=Path(path).absolute();alias=path.lstat()
    need(alias.st_uid==owner and(stat.S_ISDIR(alias.st_mode)or stat.S_ISLNK(alias.st_mode)),'worker_install_panel_alias')
    root=path.resolve(strict=True);identity=directory(root,owner)
    alias_key=lambda value:fingerprint(value)if stat.S_ISLNK(value.st_mode)else[value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid]
    alias_identity=alias_key(alias)
    def guard():
        need(alias_key(path.lstat())==alias_identity and path.resolve(strict=True)==root
             and directory(root,owner)==identity,'worker_install_panel_changed')
    return root,guard


def quiet_services(runner=subprocess.run,cgroups=Path('/sys/fs/cgroup')):
    def unit(name):
        p=runner(['systemctl','show',name,'--property=ActiveState,SubState,MainPID,ControlPID,Job,ControlGroup'],
                 capture_output=True,text=True,timeout=5)
        need(p.returncode==0 and not p.stderr and len(p.stdout)<16384,'worker_install_unit_unknown')
        value=dict(line.split('=',1)for line in p.stdout.splitlines())
        # A timer has no process cgroup or PID properties. Services must still
        # report those fields; the canonical cgroup is checked for every unit.
        timer=name=='xenoid-qa-recovery.timer'
        need(timer or 'ControlGroup'in value,'worker_install_unit_unknown')
        absent_pid='0'if timer else None
        need(value.get('ActiveState')in('inactive','failed')and value.get('MainPID',absent_pid)=='0'
             and value.get('ControlPID',absent_pid)=='0'and value.get('Job')=='','worker_install_unit_active')
        return value
    for name in UNITS:
        before=unit(name);groups={cgroups/'system.slice'/name}
        group=before.get('ControlGroup','')
        if group:
            need(group.startswith('/system.slice/')and group.endswith('/'+name)and'..'not in Path(group).parts,'worker_install_cgroup_invalid')
            groups.add(cgroups/group.lstrip('/'))
        for path in groups:
            if not path.exists():continue
            need(path.is_dir()and not path.is_symlink(),'worker_install_cgroup_invalid')
            events=(path/'cgroup.events').read_text();need(len(events)<8192 and re.search(r'^populated 0$',events,re.M),'worker_install_cgroup_populated')
            files=[path/'cgroup.procs',*path.rglob('*/cgroup.procs')]
            need(len(files)<=128,'worker_install_cgroup_large')
            for file in files:
                need(not file.is_symlink()and file.is_file(),'worker_install_cgroup_invalid')
                raw=file.read_text();need(len(raw)<65536 and not raw.strip(),'worker_install_cgroup_populated')
        need(unit(name)==before,'worker_install_unit_changed')


def registry(hosts):
    need(all(type(v)is int and v>0 for v in hosts)and len(hosts)<=4096,'worker_install_hosts_invalid')
    return encoded({'schema':'dev.xenoid.worker-input-distribution/v1','bundle_id':distribution.BUNDLE_ID,'hosts':sorted(set(hosts))})+b'\n'


def validate_registry(raw):
    value=json.loads(raw)
    need(set(value)=={'schema','bundle_id','hosts'}and value['schema']=='dev.xenoid.worker-input-distribution/v1'
         and value['bundle_id']==distribution.BUNDLE_ID and isinstance(value['hosts'],list)
         and len(value['hosts'])<=4096 and len(value['hosts'])==len(set(value['hosts']))
         and all(type(v)is int and v>0 for v in value['hosts']),'worker_install_registry_variant')
    return value


def verify_release():
    value=json.loads((HERE/'worker-input-release.json').read_text())
    need(value.get('schema')=='dev.xenoid.worker-input-release/v1'and value.get('bundle_id')==distribution.BUNDLE_ID
         and value.get('helpers')==distribution.HELPERS and value.get('workers')==distribution.WORKERS
         and value.get('controller')=={'before':patch.BEFORE,'after':patch.AFTER}
         and set(value.get('files',{}))==set(RELEASE_FILES),'worker_install_release_changed')
    for name,pin in value['files'].items():
        need(sha((HERE/name).read_bytes())==pin,'worker_install_release_source_changed')
    return value


def protected(root,excluded,owner):
    out={}
    for path in sorted(root.iterdir()):
        if path.name in excluded or path.name=='__pycache__':continue
        meta=path.lstat()
        if stat.S_ISREG(meta.st_mode):
            raw,fp=read(path,owner=owner);out[path.name]=[sha(raw),fp]
        else:out[path.name]=[meta.st_dev,meta.st_ino,meta.st_mode,meta.st_uid]
    return out


def plan(panel,companion,hosts,*,owner=0):
    verify_release()
    root,guard=panel_path(panel,owner);companion=Path(companion).absolute();companion_id=directory(companion,owner)
    compatibility.validate_panel(root,owner=owner)
    current,_=read(root/'device_scripts.py',owner=owner)
    configured,_=read(root/distribution.REGISTRY,owner=owner,missing=True)
    selected=configured if hosts is None and configured is not None else registry(hosts or [])
    desired={root/'device_scripts.py':patch.patch(current.decode()).encode(),root/distribution.REGISTRY:selected}
    for name in FILES:
        raw=HERE.joinpath(name).read_bytes();compile(raw,str(name),'exec');desired[root/name]=raw
    for name in OLD_COMPANION:desired[companion/name]=(HERE/name).read_bytes()
    need(sha(desired[root/'worker_input.py'])==distribution.HELPERS['worker_input.py']
         and sha(desired[root/'waiting_input.py'])==distribution.HELPERS['waiting_input.py'],'worker_install_helper_source_changed')
    need(sha(desired[root/'worker_distribution.py'])==compatibility.WORKER_INPUT_BRIDGE_DEPENDENCIES['worker_distribution.py'],
         'worker_install_distribution_source_changed')
    before={}
    for path,wanted in desired.items():
        raw,meta=read(path,owner=owner,missing=True)
        if path.name in OLD_COMPANION:
            need(raw is not None and sha(raw)in(OLD_COMPANION[path.name],PREVIOUS_COMPANION[path.name],sha(wanted)),'worker_install_companion_variant')
        elif path.name==distribution.REGISTRY and raw is not None:
            validate_registry(raw)
        elif path.name!='device_scripts.py'and raw is not None:
            need(raw==wanted,'worker_install_existing_helper_changed')
        before[str(path)]={'sha256':sha(raw)if raw is not None else None,'metadata':meta}
    panel_skip={path.name for path in desired if path.parent==root}
    companion_skip={path.name for path in desired if path.parent==companion}
    saved=(protected(root,panel_skip,owner),protected(companion,companion_skip,owner))
    def unchanged():
        guard();need(directory(companion,owner)==companion_id,'worker_install_companion_changed')
        need((protected(root,panel_skip,owner),protected(companion,companion_skip,owner))==saved,'worker_install_unrelated_changed')
    unchanged()
    return {'root':root,'companion':companion,'desired':desired,'before':before,'guard':unchanged,'owner':owner}


def atomic(path,raw,owner,mode=0o644):
    temp=path.with_name('.'+path.name+'.worker-input-'+str(os.getpid())+'-'+str(time.monotonic_ns()))
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
    try:
        with os.fdopen(fd,'wb')as stream:
            os.fchmod(stream.fileno(),mode);stream.write(raw);stream.flush();os.fsync(stream.fileno())
        os.replace(temp,path)
        parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(parent)
        finally:os.close(parent)
        need(read(path,owner=owner)[0]==raw,'worker_install_readback_changed')
    finally:
        if os.path.lexists(temp):temp.unlink()


def apply(value,archive,*,quiet=quiet_services):
    owner=value['owner'];desired=value['desired'];before=value['before'];guard=value['guard']
    quiet();guard()
    changed=[]
    for path,raw in desired.items():
        present,meta=read(path,owner=owner,missing=True)
        if present!=raw or meta is None or stat.S_IMODE(meta[2])!=0o644:changed.append(path)
    if not changed:return {'changed':False,'files':0,'registry_sha256':sha(desired[value['root']/distribution.REGISTRY])}
    archive=Path(archive);archive.mkdir(mode=0o700,parents=True,exist_ok=True)
    archive_meta=archive.lstat()
    need(stat.S_ISDIR(archive_meta.st_mode)and stat.S_IMODE(archive_meta.st_mode)==0o700
         and archive_meta.st_uid==owner,'worker_install_archive')
    key=distribution.BUNDLE_ID+'-'+sha(desired[value['root']/distribution.REGISTRY]);folder=archive/key
    folder.mkdir(mode=0o700);directory(folder,owner)
    # Claim and original preimages are retained even if a later write fails.
    record={'bundle_id':distribution.BUNDLE_ID,'before':before,'after':{str(k):sha(v)for k,v in desired.items()}}
    fd=os.open(folder/'operation.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb')as stream:stream.write(encoded(record));stream.flush();os.fsync(stream.fileno())
    for index,path in enumerate(changed):
        raw,meta=read(path,owner=owner,missing=True)
        need(meta==before[str(path)]['metadata'],'worker_install_target_changed')
        if raw is not None:
            fd=os.open(folder/(str(index)+'-'+path.name),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb')as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    # Publish dependencies first and the controller last.
    for path in sorted(changed,key=lambda p:(p.name=='device_scripts.py',str(p))):
        quiet();guard();need(read(path,owner=owner,missing=True)[1]==before[str(path)]['metadata'],'worker_install_target_changed')
        atomic(path,desired[path],owner)
    guard();compatibility.validate_panel(value['root'],owner=owner)
    atomic(folder/'complete.json',encoded({'bundle_id':distribution.BUNDLE_ID,'files':record['after']}),owner,0o600)
    return {'changed':True,'files':len(changed),'archive':str(folder),'registry_sha256':sha(desired[value['root']/distribution.REGISTRY])}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--panel',type=Path,default=Path('/opt/xenoid-fleet-panel/current'))
    parser.add_argument('--companion',type=Path,default=Path('/opt/xenoid-fleet-panel/loop-recovery'))
    parser.add_argument('--archive',type=Path,default=Path('/opt/xenoid-fleet-panel/worker-input-backups'))
    enabled=parser.add_mutually_exclusive_group()
    enabled.add_argument('--enable-host',type=int,action='append')
    enabled.add_argument('--disable-all',action='store_true')
    parser.add_argument('--apply',action='store_true');args=parser.parse_args()
    need(os.geteuid()==0,'worker_install_root_required')
    hosts=[]if args.disable_all else args.enable_host
    value=plan(args.panel,args.companion,hosts)
    if not args.apply:
        selected=json.loads(value['desired'][value['root']/distribution.REGISTRY])['hosts']
        print(json.dumps({'read_only':True,'bundle_id':distribution.BUNDLE_ID,'enabled_host_count':len(selected),
          'changes':[str(p)for p,v in value['desired'].items()if read(p,missing=True)[0]!=v]}));return
    args.archive.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(args.archive/'.install.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode)and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'worker_install_lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        value=plan(args.panel,args.companion,hosts);print(json.dumps(apply(value,args.archive)))
    finally:os.close(fd)


if __name__=='__main__':main()
