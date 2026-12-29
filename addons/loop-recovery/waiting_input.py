"""One owned input-HAL recovery at an idle, current waiting-run boundary.

No controller Stop/requeue, lifecycle, package installation or profile write.
The caller supplies reviewed host helpers; JSON cannot enable mutation.
"""
import contextlib
import dataclasses
import fcntl
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time

INPUT_SHA='ffff4a68fec0602617a1d9f9da04764c717a9f488376e67cb73474e999f6ce66'
OVERLAY_SHA='f6ffee0aa37172921937cb4e44154e0d099da5f4345d292269660e13d75806bd'
SOURCES={'fd45292b7012e15063593aaf59aa887ca9876c7f1311a5012b92a8ecd7158b02',
         '27b08361c098a227d6abe2339aade5c9121dd2456869c35b5103c62e66a137cd'}
BUNDLES=(
 {'script_host.py':'e6e3980c8d91179b0c10fcb3caf6f9629d531e1d7100b81c7eced5f6b7ddad6f',
  'identity_reservations.py':'dbb5349342a3a886bfe4528c565f1f210195815961f13b2d1a301bd8a95d3f8e',
  'qa_ui_reader.py':'e88c59ad3555aaadb28c061e2eb8d486c3ba3a4d5a108a3a4842eb5dba07354e',
  'qa_resource_runtime.py':'b00078798f85f54c9935bf0f9acc4be2a371e1e0f1285ed0a7e60c19d849f7b7'},
 {'script_host.py':'b220ebf4e754f3dcae3cf9d3349ac9a8d050434eae8a28e99a8fff06dd7c56fa',
  'identity_reservations.py':'b4b0944680183267e7568730c5f4feb755d538eddaf2ab37b60d56cc00ec2011',
  'qa_ui_reader.py':'1e8637dc5cfdbff9d61fa6af96ad2843012d4a82b7fabf0314e71f209d0ed8c2',
  'qa_resource_runtime.py':'46b04f40c06dbedaf138cb3593c7f1403fe506e5b291bb86aeb9e968f67bd5dd'})
METHODS={'instance_operation_lock':'fee5d2c6cfde478db8393456a43485c9fa0d18f62b7c9aabf1f9f546130ee0dc',
 '_owned_container_record':'27d8679b204a5d636ba196b0ba771c5e203fad4e3674224eeb74cf1306e0dd71',
 '_container_matches_lease':'8d1b1b97884ace4b7633d332a9ec7776ae22dc307b7e675701825c44cc082cde',
 '_observe_pending_operations':'e2f42e06731f292f4b37e73b271c17853b043ea2853d9c08a46d209eb02ce92f',
 'docker_base_cmd':'62fac58cee0efe2bac437db1b7844615a620898b83175ccfd2ba5ccab2ff6920',
 'docker_env':'1ef558a6724e186691f673ad8c955048ff6a577cfd07465a523723c809d4038b'}
PROFILE_FILES=('effective.json','input_name','input_busType','input_vendorId','input_productId','input_version',
 'input_x_minimum','input_x_maximum','input_y_minimum','input_y_maximum','input_pressure_minimum',
 'input_pressure_maximum','input_trackingId_minimum','input_trackingId_maximum')
MARKER='XENOID_WAITING_INPUT_RESTARTED'
CLAIM_PREFIX='.waiting-input-generation-'


def need(value,reason):
    if not value:raise RuntimeError(reason)


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def private_inode(path,directory=False):
    info=Path(path).lstat()
    need((stat.S_ISDIR(info.st_mode)if directory else stat.S_ISREG(info.st_mode))and info.st_uid==0
         and stat.S_IMODE(info.st_mode)==(0o700 if directory else 0o600)
         and (directory or info.st_nlink==1),'waiting_input_private_path_changed')
    return info.st_dev,info.st_ino


def no_sandboxes(number,run=subprocess.run,cgroup_root=Path('/sys/fs/cgroup')):
    result=run(['systemctl','list-units','--all','--plain','--no-legend','--no-pager',
                f'xenoid-script-sandbox-{number}-*.service'],capture_output=True,timeout=2)
    need(result.returncode==0 and len(result.stdout)<=65536,'waiting_input_sandbox_unknown')
    lines=result.stdout.decode().splitlines();need(len(lines)<=32,'waiting_input_sandbox_unknown')
    for line in lines:
        fields=line.split();need(fields and re.fullmatch(f'xenoid-script-sandbox-{number}-[a-f0-9]+\\.service',fields[0]),
                                 'waiting_input_sandbox_unknown')
        unit=fields[0]
        reply=run(['systemctl','show',unit,'--property=ActiveState,SubState,MainPID,ControlPID,ControlGroup'],
                  capture_output=True,timeout=2)
        need(reply.returncode==0 and len(reply.stdout)<=8192,'waiting_input_sandbox_unknown')
        values=dict(v.split('=',1)for v in reply.stdout.decode().splitlines()if '='in v)
        need((values.get('ActiveState'),values.get('SubState'))in {('inactive','dead'),('failed','failed')}
             and values.get('MainPID')==values.get('ControlPID')=='0','waiting_input_sandbox_active')
        group=values.get('ControlGroup');need(group is not None,'waiting_input_sandbox_unknown')
        if group:
            need(group.startswith('/system.slice/')and group.endswith('/'+unit)and '..'not in Path(group).parts,
                 'waiting_input_sandbox_unknown')
            root=cgroup_root/group.lstrip('/')
            if root.exists():
                need(root.is_dir()and not root.is_symlink(),'waiting_input_sandbox_unknown')
                files=[root/'cgroup.procs',*root.rglob('*/cgroup.procs')]
                need(len(files)<=128 and all(not p.read_text().strip()for p in files),'waiting_input_sandbox_active')
    return True


def parse_proc(raw,name=None):
    head,sep,tail=raw.rpartition(')');fields=tail.split()
    need(sep and len(fields)>=20 and (name is None or head.endswith('('+name)), 'waiting_input_proc_invalid')
    pid=head.split(' ',1)[0];need(pid.isdigit() and fields[1].isdigit() and fields[19].isdigit(),'waiting_input_proc_invalid')
    return {'pid':int(pid),'parent':int(fields[1]),'state':fields[0],'start_ticks':int(fields[19]),
            'exit_code':int(fields[49]) if len(fields)>49 and fields[49].isdigit() else None}


def parse_pairs(raw):
    lines=raw.splitlines()
    need(len(lines)==2 and all(re.fullmatch(r'event[0-9]+ input[0-9]+',s) for s in lines),'waiting_input_manifest_invalid')
    pairs=[tuple(s.split()) for s in lines]
    need(len({p[0]for p in pairs})==len({p[1]for p in pairs})==2,'waiting_input_manifest_invalid')
    return pairs


def records(raw,pairs):
    blocks=raw.strip().split('\n\n')
    for event,source in pairs:
        need(sum(bool(re.search(r'^S: Sysfs=/devices/virtual/input/'+re.escape(source)+r'$',b,re.M)
                      and re.search(r'^H: Handlers=(?:[^\n]* )?'+re.escape(event)+r'(?: |$)',b,re.M))for b in blocks)==1,
             'waiting_input_kernel_record_invalid')


def assigned_package(raw,path,configured=None):
    matches=[]
    for line in raw.splitlines():
        value,separator,package=line.rpartition('=')
        if separator and value=='package:'+path:
            need(re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+',package),
                 'waiting_input_package_invalid')
            matches.append(package)
    need(len(matches)==1 and (configured is None or configured==matches[0]),'waiting_input_apk_not_registered')
    return matches[0]


def validate_sample(s,runtime,*,fault):
    need(s['runtime']==runtime and s['input_sha256']==INPUT_SHA and s['overlay_sha256']==OVERLAY_SHA,
         'waiting_input_binary_or_runtime_changed')
    need(s['service']['pid']>1 and s['service']['start_ticks']>runtime['start_ticks']
         and s['service']['state'] not in ('Z','X') and s['uid']==[0,0,0,0]
         and s['fds']==['/dev/uinput','/dev/uinput'] and s['uinput']=='a:df','waiting_input_service_unproven')
    pairs=parse_pairs(s['events']);need(set(s['sysfs'])=={p[0]for p in pairs},'waiting_input_sysfs_invalid')
    numbers=list(s['sysfs'].values())
    need(len(set(numbers))==2 and all(re.fullmatch(r'13:[0-9]{1,7}',v)for v in numbers),'waiting_input_sysfs_invalid')
    present=s['directory'];need(len(present)==len(set(present)) and set(present).issubset({p[0]for p in pairs}),
                               'waiting_input_foreign_node')
    for event,source in pairs:
        node=s['nodes'][event]
        if event not in present:need(node is None,'waiting_input_node_ambiguous');continue
        need(isinstance(node,str) and re.fullmatch(r'character device\|660\|0\|1004\|1\|[0-9]+\|[0-9]+\|d:[a-f0-9]+',node)
             and node.split('|')[-1]=='d:%x'%int(s['sysfs'][event].split(':')[1]),'waiting_input_node_invalid')
    records(s['real_input'],pairs)
    need(s['service_state']=='running','waiting_input_service_not_running')
    if fault:
        need(s['boot'] in ('','0') and s['zygote']=='restarting' and len(present)==1 and s['visible_input']=='',
             'waiting_input_fault_not_current')
        need(s['package_service']=='Service package: not found' and s['activity_service']=='Service activity: not found',
             'waiting_input_framework_already_present')
    else:
        need(s['boot']=='1' and s['zygote']=='running' and len(present)==2,'waiting_input_not_recovered')
        records(s['visible_input'],pairs)
    return {'service':s['service'],'events':s['events'],'sysfs':s['sysfs'],'nodes':s['nodes'],'directory':present}


def fault_pair(a,b,runtime):
    first=validate_sample(a,runtime,fault=True);last=validate_sample(b,runtime,fault=True)
    need(first==last and 2<=b['monotonic']-a['monotonic']<=45,'waiting_input_fault_changed')
    exits=a['exits']+b['exits'];seen=set()
    for p in exits:
        need(p['parent']==runtime['pid'] and p['start_ticks']>runtime['start_ticks'] and p['state']=='Z'
             and p['exit_code']==32512 and p['namespace']==runtime['namespace']
             and 0<=b['wall']-p['observed_at']<=45,'waiting_input_exit_unproven')
        seen.add((p['pid'],p['start_ticks']))
    need(len(seen)>=2,'waiting_input_repeated_exit_unproven')
    return {'runtime':runtime,'binding':last,'exit_count':len(seen),'observed_at':b['wall']}


def dispatch_script(proof,deadline):
    need(type(deadline)is int and deadline>0,'waiting_input_dispatch_deadline')
    b=proof['binding'];service=b['service'];pid=service['pid'];ticks=service['start_ticks'];pairs=parse_pairs(b['events'])
    need(type(pid)is int and pid>1 and type(ticks)is int and ticks>0,'waiting_input_service_unproven')
    need(len(b['directory'])==1 and b['directory'][0]in {p[0]for p in pairs},'waiting_input_node_ambiguous')
    checks=['case "$(getprop sys.boot_completed)" in ""|0) ;; *) exit 1 ;; esac',
            '[ "$(getprop init.svc.zygote)" = restarting ]','[ "$(getprop init.svc.vendor.inputflinger-hal)" = running ]',
            f'[ "$(getprop init.svc_debug_pid.vendor.inputflinger-hal)" = {pid} ]',
            f'[ "$(awk \'{{print $22}}\' /proc/{pid}/stat)" = {ticks} ]',
            f'[ "$(awk \'/^Uid:/{{print $2,$3,$4,$5}}\' /proc/{pid}/status)" = \'0 0 0 0\' ]',
            f'[ "$(readlink /proc/{pid}/exe)" = /system/bin/xenoid-input ]',
            f'[ "$(sha256sum /proc/{pid}/exe)" = "{INPUT_SHA}  /proc/{pid}/exe" ]',
            f'[ "$(sha256sum /system/bin/xenoid-overlay-helper)" = "{OVERLAY_SHA}  /system/bin/xenoid-overlay-helper" ]',
            f'[ "$(readlink /proc/{pid}/fd/3)" = /dev/uinput ]',f'[ "$(readlink /proc/{pid}/fd/4)" = /dev/uinput ]',
            '[ "$(cat /mnt/vendor/persist_staging/input_events)" = "'+b['events']+'" ]',
            '[ "$(ls -1 /dev/input)" = '+b['directory'][0]+' ]','[ ! -s /proc/bus/input/devices ]']
    for event,source in pairs:
        device=b['sysfs'][event];need(re.fullmatch('13:[0-9]{1,7}',device),'waiting_input_sysfs_invalid')
        checks.append(f'[ "$(cat /sys/class/input/{source}/{event}/dev)" = {device} ]')
        node=b['nodes'][event]
        if node is None:checks.append(f'[ ! -e /dev/input/{event} ] && [ ! -L /dev/input/{event} ]')
        else:
            need(re.fullmatch(r'character device\|660\|0\|1004\|1\|[0-9]+\|[0-9]+\|d:[a-f0-9]+',node),'waiting_input_node_invalid')
            checks.append(f'[ "$(stat -c \'%F|%a|%u|%g|%h|%d|%i|%t:%T\' /dev/input/{event})" = \'{node}\' ]')
    return 'set -eu\n'+'\n'.join(checks+checks+[f'[ "$(date +%s)" -le {deadline} ]',
                         'setprop ctl.restart vendor.inputflinger-hal',f"printf '%s\\n' {MARKER}"])


def execute(adapter,*,allow_apply=False):
    consumed=False
    try:
        adapter.guard();a=adapter.sample();adapter.sleep(2);b=adapter.sample()
        proof=fault_pair(a,b,adapter.runtime);adapter.guard()
        if not allow_apply:return {'ok':True,'read_only':True,'eligible':True,'proof_sha256':digest(proof)}
        # Current pinned workers update waiting->running outside both locks.
        # A future reviewed cooperative worker boundary is required before
        # this adapter can dispatch. Neither controller JSON nor its enable
        # flag can assert that boundary on behalf of the worker.
        need(adapter.waiting_boundary_proven is True,'waiting_input_cooperative_boundary_missing')
        adapter.consume(proof);consumed=True;adapter.guard()
        need(adapter.dispatch(proof)==MARKER,'waiting_input_dispatch_unconfirmed')
        previous=None
        while adapter.monotonic()<adapter.deadline:
            adapter.guard()
            try:
                sample=adapter.sample(post=True);current=validate_sample(sample,adapter.runtime,fault=False)
                need(current['service']!=proof['binding']['service'],'waiting_input_service_not_restarted')
                current['framework']=adapter.post_ready(sample)
                need(current['framework'],'waiting_input_postcondition_failed')
            except RuntimeError:
                previous=None;adapter.sleep(2);continue
            if previous and previous[0]==current and adapter.monotonic()-previous[1]>=2:
                adapter.guard(deep=True)
                return {'ok':True,'status':'input_recovered','consumed':True,'runtime':adapter.runtime,
                        'run_id':adapter.row[0],'iteration':adapter.row[2],'round_success':False}
            previous=(current,adapter.monotonic());adapter.sleep(2)
        raise RuntimeError('waiting_input_postcondition_timeout')
    except Exception as error:
        reason=str(error)
        if not re.fullmatch('[a-z_]{1,100}',reason):reason=type(error).__name__
        return {'ok':False,'status':'unconfirmed_no_replay'if consumed else'blocked','reason':reason,'consumed':consumed}


class WaitingNative:
    waiting_boundary_proven=False
    def __init__(self,target,scope):
        self.scope=scope;self.target=target;self.stack=contextlib.ExitStack();self.deadline=time.monotonic()+210
        directory=scope['SCRIPTS']
        for name in BUNDLES[0]:
            meta=(directory/name).lstat()
            need(stat.S_ISREG(meta.st_mode)and meta.st_uid==0 and not meta.st_mode&0o022,'waiting_input_worker_file_changed')
        actual={name:hashlib.sha256((directory/name).read_bytes()).hexdigest()for name in BUNDLES[0]}
        need(actual in BUNDLES,'waiting_input_worker_bundle_changed');scope['validate_helpers']()
        sys.path.insert(0,str(directory));import script_host as h;import identity_reservations as identity
        self.h=h;self.identity=identity;self.number=target['device_id']
        need(type(self.number)is int and self.number>0,'waiting_input_device_invalid')
        h.adopt_native_environment();self.folder=Path(h.STATE)/str(self.number);identity.directory(self.folder)
        self.folder_inode=private_inode(self.folder,True);self.host_lock_inode=private_inode(self.folder/'operation.lock')
        self.db_inode=private_inode(self.folder/'runs.db')
        descriptor=os.open(self.folder/'operation.lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        self.lock=self.stack.enter_context(os.fdopen(descriptor,'rb'))
        fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.db=self.stack.enter_context(contextlib.closing(sqlite3.connect((self.folder/'runs.db').as_uri()+'?mode=ro',uri=True,timeout=2)))
        self.db.execute('PRAGMA query_only=ON');rows=self.db.execute('SELECT id,state,iteration,config FROM runs WHERE current=1').fetchall()
        need(len(rows)==1,'waiting_input_row_unknown');self.row=rows[0];self.config=json.loads(self.row[3])
        need(self.row[:3]==(target['run_id'],'waiting',target['iteration']),'waiting_input_row_changed')
        need(hashlib.sha256(self.config['source'].encode()).hexdigest()==target['source_sha']in SOURCES,
             'waiting_input_source_changed')
        need(all(self.config.get(k)is True for k in ('verify_apk','identity_reservations','shared_app'))
             and self.config['repeat_count']==0 and self.config.get('android_user')in (None,0),'waiting_input_options_changed')
        need(all(self.config.get(k)==target[k]for k in ('instance_id','resource_tag','run_id','script_id','version'))
             and self.config['expected_container_id']==target['container_id'],'waiting_input_assignment_changed')
        need(self.config.get('assigned_apk')==target['assigned_apk']
             and self.config.get('assigned_apk_size')==target['assigned_apk_size'],'waiting_input_apk_assignment_changed')
        self.manager=h.trusted_device(self.number,self.config)
        for name,expected in METHODS.items():need(hashlib.sha256(inspect.getsource(getattr(self.manager,name)).encode()).hexdigest()==expected,'waiting_input_native_method_changed')
        self.native_lock_inode=private_inode(self.manager.context.state_root/'operation.lock')
        self.stack.enter_context(self.manager.instance_operation_lock(timeout_seconds=.25))
        self.worker=identity._recovery_worker(self.folder);self.runtime=self.observe_runtime()
        self.native_config=digest([dataclasses.asdict(self.manager.cfg),dataclasses.asdict(self.manager.lease)])
        self.profile=None;self.apk=None;self.guard();self.profile=self.profile_digest();self.apk=self.assigned_file()
        self.guard(deep=True)
    def __enter__(self):return self
    def __exit__(self,*args):return self.stack.__exit__(*args)
    def monotonic(self):return time.monotonic()
    def sleep(self,n):time.sleep(min(n,max(0,self.deadline-time.monotonic())))
    def observe_runtime(self):
        r,_=self.manager._owned_container_record(timeout=3);need(r and r['State']['Running']is True and not r['State'].get('Paused'),'waiting_input_runtime_not_running')
        need(r['Id']==self.config['expected_container_id'] and r['Config']['Labels']['dev.xenoid.instance_id']==self.config['instance_id']
             and r['Config']['Labels']['dev.xenoid.resource_tag']==self.config['resource_tag'],'waiting_input_owner_changed')
        need(self.manager._container_matches_lease(r,image_identity={'ok':True}),'waiting_input_lease_changed')
        pid=r['State']['Pid'];process=parse_proc(Path('/proc',str(pid),'stat').read_text(),'init')
        mounts=[m for m in r['Mounts']if m.get('Destination')=='/data'];need(len(mounts)==1 and mounts[0].get('RW')is True,'waiting_input_data_unknown')
        return {'pid':pid,'start_ticks':process['start_ticks'],'cid':r['Id'],'image':r['Image'],
                'started_at':r['State']['StartedAt'],'namespace':os.readlink('/proc/'+str(pid)+'/ns/pid'),
                'data':mounts[0],'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
    def guard(self,*,deep=False):
        from xenoid.operation_lock import operation_lock_is_held
        from qa_resource_runtime import pending_profile
        need(time.monotonic()<self.deadline and operation_lock_is_held(self.config['instance_id']),'waiting_input_lock_or_deadline')
        need(private_inode(self.folder,True)==self.folder_inode
             and private_inode(self.folder/'operation.lock')==self.host_lock_inode
             and (os.fstat(self.lock.fileno()).st_dev,os.fstat(self.lock.fileno()).st_ino)==self.host_lock_inode
             and private_inode(self.folder/'runs.db')==self.db_inode
             and private_inode(self.manager.context.state_root/'operation.lock')==self.native_lock_inode,
             'waiting_input_lock_or_database_changed')
        need(self.db.execute('SELECT id,state,iteration,config FROM runs WHERE current=1').fetchall()==[self.row],'waiting_input_row_changed')
        need(self.identity._recovery_worker(self.folder)==self.worker,'waiting_input_worker_changed')
        groups=(Path('/proc')/str(self.worker['pid'])/'cgroup').read_text().splitlines()
        paths=[v.split(':',2)[2]for v in groups if v.count(':')==2 and v.split(':',2)[2].endswith('/'+self.worker['unit'])]
        need(len(paths)==1 and '..'not in Path(paths[0]).parts,'waiting_input_cgroup_unknown')
        root=Path('/sys/fs/cgroup')/paths[0].lstrip('/')
        members={int(p)for f in [root/'cgroup.procs',*root.rglob('*/cgroup.procs')]for p in f.read_text().split()}
        need(members=={self.worker['pid']},'waiting_input_worker_has_children')
        no_sandboxes(self.number)
        need(not self.db.execute("SELECT 1 FROM regeneration_receipts WHERE json_extract(document,'$.status') IS NOT 'committed'").fetchone(),'waiting_input_pending_receipt')
        need(not self.db.execute("SELECT 1 FROM events WHERE run_id=? AND (message LIKE 'QA blocked:%' OR message LIKE 'Iteration % exited with status 78 %')",(self.row[0],)).fetchone(),'waiting_input_nonretryable')
        need(self.manager._observe_pending_operations()=={'regeneration':None,'convergence':None}
             and self.manager._pending_proxy_restore is None,'waiting_input_native_pending')
        r,_=self.manager._owned_container_record(timeout=3)
        need(not pending_profile(self.manager,r) and self.observe_runtime()==self.runtime,'waiting_input_runtime_changed')
        need(digest([dataclasses.asdict(self.manager.cfg),dataclasses.asdict(self.manager.lease)])==self.native_config,'waiting_input_config_changed')
        active=self.identity.run_folder(self.folder,self.row[0])
        if active and os.path.lexists(active/'active.json'):
            document,request=self.identity.active_request(active,self.row[0])
            ack=self.identity._recovery_ack((active/document['path']).with_suffix('.ack.json'),request)
            need(ack and ack['decision']=='finalized','waiting_input_request_pending')
        self.scope['check_readers'](self.manager,r)
        if deep:need(self.profile_digest()==self.profile and self.assigned_file()==self.apk,'waiting_input_profile_or_apk_changed')
    def command(self,args,maximum=262144):
        left=self.deadline-time.monotonic();need(left>0,'waiting_input_deadline')
        p=subprocess.run([*self.manager.docker_base_cmd(),'exec','--user','0:0',self.runtime['cid'],'timeout','-s','KILL','3',*args],
                         capture_output=True,timeout=min(4,left),env=self.manager.docker_env(),stdin=subprocess.DEVNULL)
        need(len(p.stdout)<=maximum and len(p.stderr)<=8192,'waiting_input_output_large')
        return p.returncode,p.stdout,p.stderr
    def read(self,args,maximum=262144):
        code,raw,err=self.command(args,maximum);need(code==0 and not err,'waiting_input_read_failed');return raw.decode().strip()
    def profile_digest(self):
        paths=['/data/local/tmp/xenoid-profile/'+p for p in PROFILE_FILES]
        raw=self.read(['sha256sum',*paths]);lines=raw.splitlines()
        need(len(lines)==len(paths) and all(re.fullmatch('[a-f0-9]{64}  '+re.escape(p),line)for p,line in zip(paths,lines)),
             'waiting_input_profile_unproven');return digest(lines)
    def assigned_file(self):
        expected=self.config['assigned_apk']['sha256'];size=self.config['assigned_apk_size'];need(re.fullmatch('[a-f0-9]{64}',expected),'waiting_input_apk_invalid')
        base=Path('/proc')/str(self.runtime['pid'])/'root/data/app';paths=list(base.glob('*/*/base.apk'))
        need(len(paths)<=512,'waiting_input_apk_scan_large');matches=[]
        for path in paths:
            a=path.lstat()
            if not stat.S_ISREG(a.st_mode)or a.st_nlink!=1 or a.st_size!=size:continue
            hasher=hashlib.sha256()
            with path.open('rb')as f:
                for block in iter(lambda:f.read(1048576),b''):
                    need(time.monotonic()<self.deadline,'waiting_input_deadline');hasher.update(block)
            actual=hasher.hexdigest()
            b=path.lstat();need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns),'waiting_input_apk_changed')
            if actual==expected:matches.append((str(path.relative_to(base)),a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,actual))
        need(len(matches)==1,'waiting_input_apk_unproven');return matches[0]
    def exits(self):
        root=Path('/proc')/str(self.runtime['pid']);found={};end=min(self.deadline,time.monotonic()+7)
        while time.monotonic()<end:
            children=(root/'task'/str(self.runtime['pid'])/'children').read_text().split();need(len(children)<=512,'waiting_input_children_large')
            for value in children:
                need(value.isdigit(),'waiting_input_child_invalid');path=Path('/proc')/value
                try:
                    raw=(path/'stat').read_text()
                    if not raw.rpartition(')')[0].endswith('(app_process64'):continue
                    p=parse_proc(raw,'app_process64')
                    if p['state']=='Z'and p['exit_code']==32512:
                        p.update(namespace=os.readlink(path/'ns/pid'),observed_at=time.time());found[(p['pid'],p['start_ticks'])]=p
                except FileNotFoundError:continue
            time.sleep(.05)
        return list(found.values())
    def sample(self,post=False):
        self.guard();pid=self.read(['getprop','init.svc_debug_pid.vendor.inputflinger-hal']);need(re.fullmatch('[1-9][0-9]{0,8}',pid),'waiting_input_pid_unknown')
        service=parse_proc(self.read(['cat','/proc/'+pid+'/stat']),'xenoid-input');need(service['pid']==int(pid),'waiting_input_pid_changed')
        need(self.read(['readlink','/proc/'+pid+'/exe'])=='/system/bin/xenoid-input','waiting_input_exe_changed')
        uid=re.findall(r'^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$',self.read(['cat','/proc/'+pid+'/status']),re.M);need(len(uid)==1,'waiting_input_uid_unknown')
        events=self.read(['cat','/mnt/vendor/persist_staging/input_events']);pairs=parse_pairs(events);nodes={};sysfs={}
        for event,source in pairs:
            sysfs[event]=self.read(['cat',f'/sys/class/input/{source}/{event}/dev'])
            value=self.read(['sh','-c','if [ -e "$1" ] || [ -L "$1" ]; then stat -c "%F|%a|%u|%g|%h|%d|%i|%t:%T" "$1"; else printf ABSENT; fi','node','/dev/input/'+event])
            nodes[event]=None if value=='ABSENT'else value
        s={'runtime':self.runtime,'service':service,'events':events,'sysfs':sysfs,'nodes':nodes,
           'directory':self.read(['ls','-1','/dev/input']).splitlines(),'uid':list(map(int,uid[0])),
           'fds':[self.read(['readlink',f'/proc/{pid}/fd/{f}'])for f in(3,4)],'uinput':self.read(['stat','-c','%t:%T','/dev/uinput']),
           'boot':self.read(['getprop','sys.boot_completed']),'zygote':self.read(['getprop','init.svc.zygote']),
           'service_state':self.read(['getprop','init.svc.vendor.inputflinger-hal']),
           'input_sha256':self.read(['sha256sum','/proc/'+pid+'/exe']).split()[0],
           'overlay_sha256':self.read(['sha256sum','/system/bin/xenoid-overlay-helper']).split()[0],
           'real_input':self.read(['cat','/mnt/vendor/persist_staging/overlay.d/real_proc_input_devices']),
           'visible_input':self.read(['cat','/proc/bus/input/devices']),
           'package_service':self.read(['service','check','package']),'activity_service':self.read(['service','check','activity']),
           'exits':[]if post else self.exits(),'wall':time.time(),'monotonic':time.monotonic()}
        need(self.read(['getprop','init.svc_debug_pid.vendor.inputflinger-hal'])==pid
             and parse_proc(self.read(['cat','/proc/'+pid+'/stat']),'xenoid-input')==service,'waiting_input_service_changed')
        return s
    def consume(self,proof):
        name=CLAIM_PREFIX+digest(self.runtime);folder=os.open(self.folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            opened=os.fstat(folder);need((opened.st_dev,opened.st_ino)==self.folder_inode,'waiting_input_claim_directory_changed')
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=folder)
            with os.fdopen(fd,'w')as f:json.dump({'proof':proof,'run_id':self.row[0],'config_sha256':digest(self.config)},f,sort_keys=True);f.flush();os.fsync(f.fileno())
            os.fsync(folder)
        finally:os.close(folder)
    def dispatch(self,proof):
        self.guard(deep=True);need(time.time()-proof['observed_at']<=45,'waiting_input_proof_expired')
        self.action_time=time.time()
        code,raw,err=self.command(['sh','-c',dispatch_script(proof,int(time.time()+3))],4096)
        need(code==0 and not err,'waiting_input_dispatch_unconfirmed');return raw.decode().strip()
    def post_ready(self,s):
        need(s['package_service']=='Service package: found'and s['activity_service']=='Service activity: found','waiting_input_pms_unready')
        packages=self.read(['pm','list','packages','--user','0','android']).splitlines();need(packages.count('package:android')==1,'waiting_input_android_missing')
        need(self.read(['cmd','package','path','--user','0','com.android.permissioncontroller']).startswith('package:/apex/'),'waiting_input_permissioncontroller_missing')
        services=self.read(['sh','-c','service check SurfaceFlinger; service check window; service check activity; service check display'])
        need(services.splitlines()==['Service '+name+': found'for name in ('SurfaceFlinger','window','activity','display')],
             'waiting_input_framework_unready')
        processes=[]
        for name in ('system_server','surfaceflinger'):
            pid=self.read(['pidof',name]);need(re.fullmatch('[1-9][0-9]{0,8}',pid),'waiting_input_framework_pid_unknown')
            process=parse_proc(self.read(['cat','/proc/'+pid+'/stat']),name)
            need(process['state']not in ('Z','X') and process['start_ticks']>self.runtime['start_ticks'],'waiting_input_framework_process_bad')
            processes.append((process['pid'],process['start_ticks']))
        need(bool(self.read(['dumpsys','SurfaceFlinger'],maximum=2097152)),'waiting_input_graphics_unready')
        crash=self.read(['logcat','-d','-b','crash','--uid=1000','-v','epoch','-t','200'])
        need(not any(float(t)>=self.action_time for t in re.findall(r'^\s*([0-9]+\.[0-9]+)\s+.*FATAL EXCEPTION IN SYSTEM PROCESS',crash,re.M)),
             'waiting_input_framework_crashed')
        apk_path='/data/app/'+self.apk[0]
        package=assigned_package(self.read(['pm','list','packages','-f','--user','0']),apk_path,self.config.get('package'))
        need(self.read(['pm','path','--user','0',package])=='package:'+apk_path,'waiting_input_apk_changed')
        need(self.assigned_file()==self.apk,'waiting_input_apk_changed')
        return processes


def inspect_waiting(target,scope,*,allow_apply=False):
    adapter=None
    try:
        adapter=WaitingNative.__new__(WaitingNative)
        adapter.__init__(target,scope)
        with adapter:return execute(adapter,allow_apply=allow_apply)
    except Exception as error:
        if adapter is not None and hasattr(adapter,'stack'):adapter.stack.close()
        reason=str(error)
        if not re.fullmatch('[a-z_]{1,100}',reason):reason=type(error).__name__
        return {'ok':False,'status':'blocked','reason':reason,'consumed':False}
