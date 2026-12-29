"""Offline generic stale System Close candidate; activation is blocked by default.

This module is an offline candidate. It never force-stops a process or edits
Android data/configuration. Field XML/routing proof is required before input.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
import types

SOURCE_SHA='27b08361c098a227d6abe2339aade5c9121dd2456869c35b5103c62e66a137cd'
SCHEMA='dev.xenoid.generic-stale-system-close/v1'
# Source-bound mechanism proof only. New generic-worker field canary and
# separately reviewed publication/admission are still required before rollout.
RELEASE_GATE={'schema':'dev.xenoid.stale-system-close-release/v1','field_full_and_later_open_sha256':'7608368464367eee85cfb0dd6b64711119cc5482c08bba352b0b573c912352fd','source_audit_sha256':'8ed0cb897fce719302a0bfa47770834f5ef94cb9e3da7249c8df6e2b584283f7'}
CODE_BINDING={'schema': 'dev.xenoid.installed-stale-close-code/v1', 'services_sha256': '04f25cd6d15a8381faed4ef2c9078610aa74914e48953820d5ccb72ee29d42bc', 'services_bytes': 9279919, 'framework_res_sha256': '9ce7b5b397d0a3b3bc24dbcef4b678e2a99fc719a5c34540157b4ed1541db312', 'framework_res_bytes': 36931800, 'close_id': 16908777, 'close_resource': 'android:id/aerr_close', 'services_execution_sha256': 'd45c3e7888f93c8ed40058707d9ca81845e37e2ac0d6b9166a6a64bba9f7f5e2', 'resource_execution_sha256': '69c274bedae9d999d7a6dd6d02ab10372d0656daac679c4630938931f4aa316e', 'resource_table_sha256': '4d7ae0f008d88ead787be1eef5d93b81374a5f567b49cb48431d28f52348bb4f'}
MAX_SECONDS=15
PRODUCER_FILES={
 '/system/bin/uiautomator':('588f4e89975e626c1ae185c350389e4fad005b2cb9525834a42dfa7dfd548545',4173),
 '/system/framework/uiautomator.jar':('fe028aec2965a4c30b99f022e8bef1c41a4779ea6f74db095a3fe40ab90f2a87',412918),
 '/system/bin/app_process64':('e7c86a568aab01a378068e05f3922b07e11901af9492b8120a45e16ab9e3ffed',51760),
 '/system/bin/toybox':('fb5a77aa38085884bfe991af49a9d7dfd40f53727e506e71d82085c535675bf8',591464),
}
PRODUCER_FILES.update({'/system/framework/services.jar':(CODE_BINDING['services_sha256'],CODE_BINDING['services_bytes']),'/system/framework/framework-res.apk':(CODE_BINDING['framework_res_sha256'],CODE_BINDING['framework_res_bytes'])})
PRODUCER_LINKS={'/system/bin/app_process':'app_process64','/system/bin/timeout':'toybox'}


def need(ok,why):
    if not ok:raise RuntimeError(why)


def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(value):return hashlib.sha256(encoded(value)).hexdigest()


def producer(broker,manager,deadline):
    """Pin the installed legacy dumper and its exec/timeout generation. Read only."""
    def left():
        value=deadline-time.monotonic();need(value>0,'system_anr_producer_deadline');return value
    def stamp(s):return(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    def metadata(s):return {'device':s.st_dev,'inode':s.st_ino,'mode':oct(stat.S_IMODE(s.st_mode)),
        'uid':s.st_uid,'gid':s.st_gid,'links':s.st_nlink,'bytes':s.st_size,'mtime_ns':s.st_mtime_ns,'ctime_ns':s.st_ctime_ns}
    def owned():
        value,reason=manager._owned_container_record(timeout=min(3,left()))
        need(isinstance(value,dict)and value.get('Id')==broker.container_id
             and(value.get('State')or{}).get('Running')is True,'system_anr_producer_owner_changed')
        pid=(value.get('State')or{}).get('Pid')
        need(type(pid)is int and pid>1,'system_anr_producer_owner_changed');return pid
    def process(pid):
        path=Path('/proc')/str(pid)/'stat'
        with path.open('rb')as f:raw=f.read(16385)
        need(len(raw)<=16384,'system_anr_producer_process_changed')
        text=raw.decode('utf-8','strict');fields=text.rpartition(')')[2].split()
        need(text.startswith(str(pid)+' (')and len(fields)>19 and fields[0]not in('Z','X')and fields[19].isdigit(),
             'system_anr_producer_process_changed');return int(fields[19])
    pid=owned();start=process(pid);root=Path('/proc')/str(pid)/'root'
    parents=[root/'system',root/'system/bin',root/'system/framework'];parent_stamps=[]
    for path in parents:
        left();s=path.lstat();need(stat.S_ISDIR(s.st_mode)and s.st_uid==0 and not s.st_mode&0o022,'system_anr_producer_parent_untrusted')
        parent_stamps.append(stamp(s))
    files={};links={}
    for name,(expected,size)in PRODUCER_FILES.items():
        left();path=root/name.lstrip('/');a=path.lstat()
        need(stat.S_ISREG(a.st_mode)and a.st_uid==0 and a.st_nlink==1 and not a.st_mode&0o022 and a.st_size==size,'system_anr_producer_file_untrusted')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb')as stream:
            b=os.fstat(stream.fileno());value=stream.read(size+1);c=os.fstat(stream.fileno())
        need(stamp(a)==stamp(b)==stamp(c)==stamp(path.lstat())and len(value)==size and hashlib.sha256(value).hexdigest()==expected,
             'system_anr_producer_file_changed')
        files[name]=metadata(a)|{'sha256':expected}
    for name,expected in PRODUCER_LINKS.items():
        left();path=root/name.lstrip('/');a=path.lstat()
        need(stat.S_ISLNK(a.st_mode)and a.st_uid==0 and a.st_nlink==1 and os.readlink(path)==expected
             and stamp(a)==stamp(path.lstat()),'system_anr_producer_link_changed')
        links[name]=metadata(a)|{'target':expected}
    need([stamp(p.lstat())for p in parents]==parent_stamps and process(pid)==start and owned()==pid,'system_anr_producer_generation_changed')
    left()
    return {'schema':'dev.xenoid.legacy-ui-producer/v1','container_id':broker.container_id,'init_pid':pid,
            'init_start_ticks':start,'files':files,'links':links}


def eligible(config):
    gate=RELEASE_GATE
    if not(type(gate)is dict and set(gate)=={'schema','field_full_and_later_open_sha256','source_audit_sha256'}
           and gate['schema']=='dev.xenoid.stale-system-close-release/v1'
           and all(type(gate[k])is str and re.fullmatch('[a-f0-9]{64}',gate[k])for k in('field_full_and_later_open_sha256','source_audit_sha256'))):return False
    assigned=config.get('assigned_apk');package=config.get('package');user=config.get('android_user')
    return (config.get('shared_app')is True and config.get('verify_apk')is True
        and config.get('read_only_window')is not True and(package is None or type(package)is str
        and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+',package)is not None and len(package)<=255)
        and(user is None or type(user)in(int,str)and user in(0,'0'))
        and type(config.get('source'))is str and hashlib.sha256(config['source'].encode()).hexdigest()==SOURCE_SHA
        and type(assigned)is dict and set(assigned)=={'id','sha256'}and type(assigned['id'])is int and 0<assigned['id']<2**53
        and type(assigned['sha256'])is str and re.fullmatch('[a-f0-9]{64}',assigned['sha256'])is not None
        and type(config.get('assigned_apk_size'))is int and 0<config['assigned_apk_size']<=512*1024*1024
        and type(config.get('expected_container_id'))is str and re.fullmatch('[a-f0-9]{64}',config['expected_container_id'])is not None)


def current(folder,config,broker,deadline,iteration):
    need(not broker.stopping.is_set()and time.monotonic()<deadline,'system_anr_stopped_or_expired')
    path=Path(folder)/'runs.db';before=path.lstat()
    need(stat.S_ISREG(before.st_mode)and before.st_uid==0 and not before.st_mode&0o022 and not path.is_symlink(),'system_anr_run_db_untrusted')
    with contextlib.closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=1))as db:
        db.execute('PRAGMA query_only=ON')
        rows=db.execute('SELECT id,state,iteration,config FROM runs WHERE current=1').fetchall()
    after=path.lstat();need((before.st_dev,before.st_ino)==(after.st_dev,after.st_ino),'system_anr_run_db_changed')
    need(len(rows)==1 and rows[0][0]==config['run_id']and rows[0][1]=='running'and type(rows[0][2])is int and rows[0][2]==iteration
         and encoded(json.loads(rows[0][3]))==encoded(config),'system_anr_current_run_changed')
    need(not broker.stopping.is_set()and time.monotonic()<deadline,'system_anr_stopped_or_expired')


def read(broker,manager,args,deadline):
    need(time.monotonic()<deadline,'system_anr_deadline')
    result=broker.native_display_exec(manager,args,deadline=deadline)
    need(result.returncode==0 and len(result.stdout)<=1024*1024,'system_anr_read_failed')
    text=result.stdout.decode('utf-8','strict')
    need(time.monotonic()<deadline,'system_anr_deadline')
    return text


def owner(broker,manager,deadline):
    script='''set -eu
p=$(pidof system_server)
case "$p" in ''|*[!0-9]*) exit 1;; esac
printf '%s\n' "$p"
cat "/proc/$p/comm"
awk '/^Uid:/ {print $2,$3,$4,$5}' "/proc/$p/status"
cat "/proc/$p/stat"
'''
    lines=read(broker,manager,['sh','-c',script],deadline).splitlines()
    need(len(lines)==4 and re.fullmatch('[1-9][0-9]*',lines[0])and lines[1]=='system_server'
         and lines[2].split()==['1000']*4,'system_anr_owner_unproven')
    fields=lines[3].rpartition(')')[2].split()
    need(lines[3].startswith(lines[0]+' (')and len(fields)>19 and fields[0]not in('Z','X')
         and fields[19].isdigit(),'system_anr_owner_unproven')
    return {'pid':int(lines[0]),'start_ticks':int(fields[19])}


def resolve_package(h,broker,manager,deadline,config):
    package=config.get('package')
    if package is None:
        cache=getattr(broker,'app_cache',{})
        cached=cache.get('resolution')if type(cache)is dict else None
        expected=(broker.container_id,config.get('instance_id'),config.get('resource_tag'),'current'if config.get('android_user')is None else str(config['android_user']),config['assigned_apk']['id'],config['assigned_apk']['sha256'],config['assigned_apk_size'])
        if(type(cached)is tuple and len(cached)==2 and type(cached[0])is tuple and len(cached[0])==len(expected)
           and all(type(a)is type(b)and a==b for a,b in zip(cached[0],expected))):package=cached[1]
        if package is None:
            need(h is not None,'stale_close_assignment_unresolved')
            listing=read(broker,manager,['cmd','package','list','packages','--user','0','-f'],deadline)
            paths=h.shared_policy('apk_candidates',listing=listing)
            need(type(paths)is dict and 0<len(paths)<=512 and sum(len(x)for x in paths)<=131072,'stale_close_apk_scan_unproved')
            script='''set -eu
size=$1
digest=$2
shift 2
for apk do
    actual=$(stat -c %s "$apk" 2>/dev/null) || continue
    [ "$actual" = "$size" ] || continue
    value=$(/system/bin/timeout -s KILL 2 sha256sum "$apk" 2>/dev/null) || continue
    if [ "${value%% *}" = "$digest" ]; then printf '%s\\n' "$apk"; fi
done
'''
            scan_seconds=min(10,int(deadline-time.monotonic())-4)
            need(scan_seconds>=1,'stale_close_apk_scan_deadline')
            matching=read(broker,manager,['/system/bin/timeout','-s','KILL',str(scan_seconds),'sh','-c',script,'stale-close-assigned-apk-scan',str(config['assigned_apk_size']),config['assigned_apk']['sha256'],*sorted(paths)],deadline).splitlines()
            package=h.shared_policy('apk_match',paths=paths,matching=matching)
    need(type(package)is str and len(package)<=255 and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+',package),'stale_close_assignment_unresolved')
    return package


def apk(broker,manager,deadline,config,h=None,package=None):
    package=package or resolve_package(h,broker,manager,deadline,config);expected=config['assigned_apk']['sha256'];size=config['assigned_apk_size']
    script='''set -eu
u=$(am get-current-user)
[ "$u" = 0 ]
p=$(cmd package path --user 0 "$1")
case "$p" in package:/data/app/*/base.apk) ;; *) exit 1;; esac
f=${p#package:}
case "$f" in *..*) exit 1;; esac
printf '%s\n%s\n' "$u" "$p"
cmd package list packages -U --show-versioncode --user 0 "$1"
stat -c %s "$f"
sha256sum "$f"
'''
    # Keep one fixed package argument; no UI or app lifecycle command is used.
    lines=read(broker,manager,['sh','-c',script,'system-anr-apk',package],deadline).splitlines()
    need(5<=len(lines)<=4096 and lines[0]=='0','system_anr_apk_unproven')
    path=re.fullmatch(r'package:(/data/app/[A-Za-z0-9._+=~/-]+/base\.apk)',lines[1])
    target=[line for line in lines[2:-2]if re.match(re.escape('package:'+package)+r'(?:\s|$)',line)]
    need(len(target)==1,'system_anr_apk_unproven')
    listing=re.fullmatch(re.escape('package:'+package)+r' versionCode:([0-9]+) uid:([0-9]+)',target[0])
    need(path is not None and '..'not in path[1].split('/')and listing is not None
         and lines[-2]==str(size)and lines[-1].split()==[expected,path[1]],'system_anr_apk_unproven')
    need(10000<=int(listing[2])<100000 and 0<=int(listing[1])<=2**63-1,'system_anr_apk_uid_unproven')
    return {'package':package,'assignment_id':config['assigned_apk']['id'],'path':path[1],'uid':int(listing[2]),'version':int(listing[1]),'sha256':expected,'size':size,'user':0}


def absence(guest,identity,deadline):
    root=Path('/proc')/str(guest['init_pid'])/'root/proc';seen=0;package=identity['package'];uid=str(identity['uid']).encode()
    with os.scandir(root)as entries:
        for entry in entries:
            if not entry.name.isdecimal():continue
            need(time.monotonic()<deadline,'system_anr_deadline');seen+=1;need(seen<=8192,'stale_close_proc_scan_limit')
            path=root/entry.name
            try:
                with(path/'stat').open('rb')as f:before=f.read(8193)
                with(path/'cmdline').open('rb')as f:cmd=f.read(16385)
                with(path/'status').open('rb')as f:status=f.read(12001)
                with(path/'stat').open('rb')as f:after=f.read(8193)
            except FileNotFoundError:continue
            need(len(cmd)<=16384 and len(before)<=8192 and len(after)<=8192 and len(status)<=12000,'stale_close_proc_unproved')
            a=before.decode().rpartition(')')[2].split();b=after.decode().rpartition(')')[2].split()
            need(len(a)>19 and len(b)>19 and a[19]==b[19],'stale_close_proc_changed')
            uids=re.search(rb'(?m)^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$',status)
            need(uids is not None,'stale_close_proc_uid_unproved');need(uid not in uids.groups(),'stale_close_app_uid_process_present')
            name=cmd.split(b'\0',1)[0].decode('utf-8','strict')
            need(name!=package and not name.startswith(package+':'),'stale_close_app_process_present')
    return {'package':package,'uid':identity['uid'],'main_pid_count':0,'child_pid_count':0,'assigned_uid_process_count':0,'complete_proc_scan':True}



def process_record(text,owned):
    headers=list(re.finditer(r'(?m)^\s*\*(?:APP|PERS)\*\s+UID\s+[0-9]+\s+ProcessRecord\{[^\n]+\}\s*$',text));selected=[]
    for i,header in enumerate(headers):
        match=re.fullmatch(r'\s*\*PERS\*\s+UID\s+1000\s+ProcessRecord\{([a-f0-9]+)\s+'+str(owned['pid'])+r':system/1000\}\s*',header[0])
        if match is None:continue
        body=text[header.end():headers[i+1].start()if i+1<len(headers)else len(text)]
        line=re.findall(r'(?m)^\s*mCrashing=(true|false)\s+null\s+mNotResponding=(true|false)\s+\[com\.android\.server\.am\.AppNotRespondingDialog@([a-f0-9]+)\]\s+bad=(true|false)\s*$',body)
        need(len(line)==1 and line[0][0]=='false'and line[0][1]in('false','true')and line[0][3]=='false','stale_close_error_state_unproved')
        selected.append({'pid':owned['pid'],'uid':1000,'process_name':'system','process_record':match[1],
            'crashing':False,'not_responding':line[0][1]=='true','bad':False,'anr_dialog_count':1,'anr_dialog':line[0][2]})
    need(len(selected)==1,'stale_close_process_record_unproved');return selected[0]


def loaded_services(guest,owned):
    root=Path('/proc')/str(guest['init_pid'])/'root/proc'/str(owned['pid'])
    def identity():
        with(root/'stat').open('rb')as f:raw=f.read(8193)
        with(root/'cmdline').open('rb')as f:cmd=f.read(16385)
        fields=raw.decode('utf-8','strict').rpartition(')')[2].split()
        need(len(raw)<=8192 and len(cmd)<=16384 and raw.startswith((str(owned['pid'])+' (').encode())and len(fields)>19 and int(fields[19])==owned['start_ticks']
             and fields[0]not in('Z','X')and cmd.split(b'\0',1)[0]==b'system_server','stale_close_system_process_changed')
        return int(fields[19]),hashlib.sha256(cmd).hexdigest()
    before=identity();fd=os.open(root/'maps',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb')as f:maps=f.read(2*1024*1024+1)
    need(len(maps)<=2*1024*1024,'stale_close_maps_oversize');paths=[]
    for line in maps.decode('utf-8','strict').splitlines():
        fields=line.split(None,5)
        if len(fields)!=6:continue
        path=fields[5]
        if path=='/system/framework/services.jar'or re.fullmatch(r'/system/framework/oat/(?:arm64|arm)/services\.(?:odex|vdex|art)',path)or re.fullmatch(r'/data/dalvik-cache/(?:arm64|arm)/system@framework@services\.jar@classes\.(?:dex|vdex|art)',path):
            need(re.fullmatch(r'[0-9a-f]+:[0-9a-f]+',fields[3])and fields[4].isdigit(),'stale_close_maps_unproved')
            value={'path':path,'device':fields[3],'inode':int(fields[4])}
            if value not in paths:paths.append(value)
    cp=None
    try:
        fd=os.open(root/'environ',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb')as f:env=f.read(131073)
        need(len(env)<=131072,'stale_close_classpath_oversize')
        values=[x.split(b'=',1)[1]for x in env.split(b'\0')if x.startswith(b'SYSTEMSERVERCLASSPATH=')]
        need(len(values)<=1,'stale_close_classpath_ambiguous')
        if values and b'/system/framework/services.jar'in values[0].split(b':'):cp=hashlib.sha256(values[0]).hexdigest()
    except (OSError,FileNotFoundError):pass
    need(identity()==before and(paths or cp is not None),'stale_close_services_provenance_unproved')
    return {'scope':'allowlisted_proc_maps_or_systemserver_classpath_only','mapped_services':sorted(paths,key=lambda v:v['path']),
            'classpath_services_present':cp is not None,'classpath_value_sha256':cp}


def stale_state_proof(broker,manager,deadline,guest,owned):
    text=read(broker,manager,['dumpsys','activity','processes'],deadline)
    return {'process_record':process_record(text,owned),'services_loaded':loaded_services(guest,owned)}


ADMISSION_SOURCE=b'"""Pure failed-predecessor and same-binding proofs. No I/O, claims or actions."""\nimport datetime as dt\nimport hashlib\nimport json\nimport math\nimport re\n\nSCHEMA=\'dev.xenoid.system-anr-failed-predecessor/v1\'\nMAX_EVENTS=2000\nMAX_BINDING_BYTES=2*1024*1024\nSTARTED=re.compile(r\'Iteration ([1-9][0-9]*) started\')\nFINISHED=re.compile(r\'Iteration ([1-9][0-9]*) finished; (?:next in [0-9]+s|run complete)\')\n\n\ndef need(ok,reason):\n    if not ok:raise ValueError(reason)\n\n\ndef sequence(event):\n    present=[event[key]for key in(\'id\',\'seq\')if key in event]\n    need(bool(present)and all(type(value)is int and value>0 for value in present)\n         and all(value==present[0]for value in present),\'assigned_cleanup_event_sequence_invalid\')\n    return present[0]\n\n\ndef stamp(value):\n    need(type(value)is str and 0<len(value)<=128,\'assigned_cleanup_event_time_invalid\')\n    try:parsed=dt.datetime.fromisoformat(value.replace(\'Z\',\'+00:00\'))\n    except ValueError:raise ValueError(\'assigned_cleanup_event_time_invalid\')from None\n    need(parsed.tzinfo is not None and parsed.utcoffset()is not None,\'assigned_cleanup_event_time_invalid\')\n    return value\n\n\ndef failed_predecessor(events,iteration,interval=10):\n    """Prove adjacent completed failed rounds ending at the admitted waiting row.\n\n    The caller binds the exact run/current row and obtains its native event\n    sequence. This function never invents historical PID/window evidence and\n    does not treat arbitrary errors, retry logs or timeout counters as terminals.\n    """\n    need(type(events)is list and 0<len(events)<=MAX_EVENTS,\'assigned_cleanup_history_unavailable\')\n    need(type(iteration)is int and iteration>=2 and type(interval)is int and 1<=interval<=86400,\n         \'assigned_cleanup_iteration_invalid\')\n    parsed=[]\n    for event in events:\n        need(type(event)is dict and type(event.get(\'iteration\'))is int and event[\'iteration\']>=0\n             and type(event.get(\'level\'))is str and type(event.get(\'message\'))is str,\'assigned_cleanup_event_invalid\')\n        parsed.append((sequence(event),stamp(event.get(\'time\')),event))\n    seqs=[value[0]for value in parsed]\n    need(seqs==sorted(set(seqs)),\'assigned_cleanup_history_order_ambiguous\')\n    chosen=[iteration-1,iteration];terminals={n:[]for n in chosen};completed=[];successes=[];starts=[]\n    retry=re.compile(r\'Iteration ([1-9][0-9]*) failed \\(retry requested\\); next attempt in \'+str(interval)+r\'s\')\n    for seq,time,event in parsed:\n        message=event[\'message\'];n=event[\'iteration\']\n        failed=retry.fullmatch(message);finished=FINISHED.fullmatch(message);started=STARTED.fullmatch(message)\n        if failed:\n            need(int(failed[1])==n and event[\'level\']==\'error\',\'assigned_cleanup_failed_terminal_invalid\')\n            completed.append(n)\n            if n in terminals:terminals[n].append({\'seq\':seq,\'time\':time,\'iteration\':n,\'level\':\'error\',\'kind\':\'failed_retry_terminal\'})\n        if finished:\n            need(int(finished[1])==n and event[\'level\']==\'info\',\'assigned_cleanup_finished_terminal_invalid\')\n            completed.append(n);successes.append((seq,n))\n        if message in(\'QA cycle completed successfully\',\'QA round handoff: completed\'):\n            successes.append((seq,n))\n        if started:\n            need(int(started[1])==n and event[\'level\']==\'info\',\'assigned_cleanup_started_invalid\')\n            starts.append((seq,n))\n    need(completed and completed[-1]==iteration and max(completed)==iteration,\'assigned_cleanup_latest_predecessor_changed\')\n    need(completed[-2:]==chosen,\'assigned_cleanup_completed_round_order_ambiguous\')\n    need(all(len(terminals[n])==1 for n in chosen),\'assigned_cleanup_adjacent_failed_rounds_unproved\')\n    first,last=(terminals[n][0]for n in chosen)\n    need(first[\'seq\']<last[\'seq\'],\'assigned_cleanup_failed_round_order_invalid\')\n    need(not any(n in chosen or seq>first[\'seq\']for seq,n in successes),\'assigned_cleanup_success_after_failed_cluster\')\n    need(not any(n>iteration or seq>last[\'seq\']for seq,n in starts),\'assigned_cleanup_newer_iteration_started\')\n    return {\'schema\':SCHEMA,\'iterations\':chosen,\'latest_completed_iteration\':iteration,\n            \'terminals\':[first,last],\'history_window\':{\'first_seq\':seqs[0],\'last_seq\':seqs[-1],\'event_count\':len(parsed)}}\n\n\ndef _json_value(value,depth=0):\n    need(depth<=32,\'assigned_cleanup_binding_depth\')\n    kind=type(value)\n    if kind is dict:\n        need(all(type(key)is str for key in value),\'assigned_cleanup_binding_key_invalid\')\n        for item in value.values():_json_value(item,depth+1)\n    elif kind is list:\n        for item in value:_json_value(item,depth+1)\n    elif kind is float:need(math.isfinite(value),\'assigned_cleanup_binding_number_invalid\')\n    else:need(kind in(str,int,bool,type(None)),\'assigned_cleanup_binding_value_invalid\')\n\n\ndef _encoded(value):\n    _json_value(value)\n    try:raw=json.dumps(value,sort_keys=True,separators=(\',\',\':\'),allow_nan=False).encode(\'utf-8\',\'strict\')\n    except (ValueError,TypeError,UnicodeError,OverflowError):raise ValueError(\'assigned_cleanup_binding_invalid\')from None\n    need(len(raw)<=MAX_BINDING_BYTES,\'assigned_cleanup_binding_oversize\')\n    return raw\n\n\ndef compare_two(first,second):\n    """Return a digest only when both full JSON dictionaries match exactly.\n\n    The caller supplies stable run/runtime/config/APK/PID-start/pair/drain data;\n    observation times and timing measurements must remain outside that binding.\n    Boolean/integer, integer/float, missing/extra-field and tuple/list differences\n    cannot disappear through Python\'s loose equality or JSON normalization.\n    """\n    need(type(first)is dict and type(second)is dict,\'assigned_cleanup_binding_invalid\')\n    a,b=_encoded(first),_encoded(second)\n    need(a==b,\'assigned_cleanup_binding_changed\')\n    return hashlib.sha256(a).hexdigest()\n'
ADMISSION_SHA='1e930338cea539f6a13a361b765fc4d0f6438d48eedf32b2b48a92f900b9ccff'
_admission=types.ModuleType('frozen_stale_close_admission')
need(hashlib.sha256(ADMISSION_SOURCE).hexdigest()==ADMISSION_SHA,'stale_close_admission_source_changed')
exec(compile(ADMISSION_SOURCE,'<frozen-stale-close-admission>','exec'),_admission.__dict__)


def history(folder,config,deadline):
    need(time.monotonic()<deadline,'system_anr_deadline')
    path=Path(folder)/'runs.db';before=path.lstat()
    need(stat.S_ISREG(before.st_mode)and before.st_uid==0 and not before.st_mode&0o022,'stale_close_history_untrusted')
    with contextlib.closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=min(1,max(.001,deadline-time.monotonic()))))as db:
        db.execute('PRAGMA query_only=ON')
        rows=db.execute('SELECT seq,time,iteration,level,message FROM events WHERE run_id=? ORDER BY seq DESC LIMIT 2000',(config['run_id'],)).fetchall()
    after=path.lstat();need((before.st_dev,before.st_ino)==(after.st_dev,after.st_ino),'stale_close_history_changed')
    need(time.monotonic()<deadline and sum(len(str(v))for r in rows for v in r)<=2*1024*1024,'stale_close_history_unavailable')
    return [{'seq':r[0],'time':r[1],'iteration':r[2],'level':r[3],'message':r[4]}for r in reversed(rows)]


def predecessor_before_round(events,iteration,interval):
    need(type(iteration)is int and iteration>=3 and type(events)is list and len(events)>=3,'stale_close_failed_predecessor_unavailable')
    start=events[-1];need(start.get('iteration')==iteration and type(start.get('iteration'))is int and start.get('level')=='info'
        and start.get('message')=='Iteration '+str(iteration)+' started','stale_close_round_start_unproved')
    _admission.sequence(start);_admission.stamp(start.get('time'))
    proof=_admission.failed_predecessor(events[:-1],iteration-1,interval=interval)
    suffix=[e for e in events if _admission.sequence(e)>=proof['terminals'][0]['seq']];seqs=[_admission.sequence(e)for e in suffix]
    need(seqs and seqs==sorted(set(seqs))and all(b==a+1 for a,b in zip(seqs,seqs[1:])),'stale_close_failed_history_gap')
    for e in suffix[1:-1]:
        if (_admission.sequence(e)<=proof['terminals'][-1]['seq']
                and e['iteration']==proof['latest_completed_iteration']):continue
        message=e['message']
        need(not(message.startswith('App opened: ')or re.fullmatch(r'VPN app connection attempt [1-3] of 3',message)
             or message in('QA cycle completed successfully','QA round handoff: completed')or _admission.FINISHED.fullmatch(message)),
             'stale_close_progress_after_failed_anchor')
    return {k:v for k,v in proof.items()if k!='history_window'}


def worker_drain(deadline):
    pid=os.getpid();count=0
    for task in(Path('/proc')/str(pid)/'task').iterdir():
        need(time.monotonic()<deadline,'system_anr_deadline');count+=1;need(count<=64,'stale_close_thread_scan_limited')
        with(task/'children').open('rb')as stream:value=stream.read(4097)
        need(len(value)<=4096 and not value.strip(),'stale_close_worker_child_present')
    need(count>0,'stale_close_worker_tasks_unproved');return {'worker_children':0}


def guest_record(broker,manager,deadline):
    need(time.monotonic()<deadline,'system_anr_deadline');value,reason=manager._owned_container_record(timeout=min(3,deadline-time.monotonic()))
    need(type(value)is dict and value.get('Id')==broker.container_id and value.get('State',{}).get('Running')is True,'stale_close_guest_changed')
    pid=value['State'].get('Pid');need(type(pid)is int and pid>1,'stale_close_guest_changed')
    with(Path('/proc')/str(pid)/'stat').open('rb')as f:raw=f.read(16385)
    fields=raw.decode('utf-8','strict').rpartition(')')[2].split()
    need(len(raw)<=16384 and raw.startswith((str(pid)+' (').encode())and len(fields)>19 and fields[0]not in('Z','X')and fields[19].isdigit(),'stale_close_guest_changed')
    return {'init_pid':pid,'init_start_ticks':int(fields[19])}


def no_reader(guest,deadline):
    root=Path('/proc')/str(guest['init_pid'])/'root/proc';seen=0
    with os.scandir(root)as entries:
        for entry in entries:
            if not entry.name.isdecimal():continue
            seen+=1;need(seen<=8192 and time.monotonic()<deadline,'stale_close_reader_scan_unproved')
            try:
                with(root/entry.name/'cmdline').open('rb')as f:cmd=f.read(16385)
            except FileNotFoundError:continue
            need(len(cmd)<=16384,'stale_close_reader_scan_unproved')
            need(not any(marker in cmd for marker in(b'org.xenoid.qa.StockUiServer',b'uiautomator',b'xenoid-ui-reader-')),'stale_close_external_ui_reader_present')
    return {'managed_ui_reader_processes':0}


def prior_window_claim(claims,system,owned,epoch,container_id,deadline):
    # Recognize the already-spent14-specific actor intent too. Changing the
    # helper/key must never replay a Close for the same real window generation.
    count=0
    for path in claims.folder.iterdir():
        need(time.monotonic()<deadline,'system_anr_claim_scan_deadline')
        count+=1;need(count<=8192,'stale_close_claim_scan_limited')
        if re.fullmatch(r'\.stale-system-close-[a-f0-9]{64}\.json',path.name)is None:continue
        before=path.lstat();need(stat.S_ISREG(before.st_mode)and before.st_uid==claims.owner_uid and before.st_nlink==1 and stat.S_IMODE(before.st_mode)==0o600 and before.st_size<=131072,'stale_close_claim_untrusted')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb')as f:raw=f.read(131073);after=os.fstat(f.fileno())
        key=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_gid,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        need(key(before)==key(after)==key(path.lstat())and len(raw)==before.st_size,'stale_close_claim_changed')
        value=json.loads(raw);need(type(value)is dict,'stale_close_claim_untrusted')
        old=value.get('system')or{}
        if(value.get('container_id')==container_id and value.get('runtime_epoch')==epoch and old.get('system_token')==system['system_token']
           and encoded(value.get('owner'))==encoded(owned)and value.get('action')=='android:id/aerr_close'):return True
    need((claims.folder.lstat().st_dev,claims.folder.lstat().st_ino)==claims.identity,'system_anr_claim_directory_changed');need(time.monotonic()<deadline,'system_anr_claim_scan_deadline');return False


class Claims:
    def __init__(self,folder,owner_uid=0):
        self.folder=Path(folder);self.owner_uid=owner_uid
        s=self.folder.lstat();need(stat.S_ISDIR(s.st_mode)and not stat.S_ISLNK(s.st_mode)
            and s.st_uid==owner_uid and not s.st_mode&0o022,'system_anr_claim_directory_untrusted')
        self.identity=(s.st_dev,s.st_ino)
    def exists(self,key):
        path=self.folder/('.stale-system-close-'+key+'.json')
        if not os.path.lexists(path):return False
        s=path.lstat();need(stat.S_ISREG(s.st_mode)and s.st_uid==self.owner_uid and s.st_nlink==1
                           and stat.S_IMODE(s.st_mode)==0o600,'system_anr_claim_untrusted')
        return True
    def write(self,name,value):
        fd=os.open(self.folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            need((os.fstat(fd).st_dev,os.fstat(fd).st_ino)==self.identity,'system_anr_claim_directory_changed')
            out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            raw=encoded(value)
            with os.fdopen(out,'wb')as stream:
                os.fchmod(stream.fileno(),0o600);stream.write(raw);stream.flush();os.fsync(stream.fileno());written=os.fstat(stream.fileno())
            os.fsync(fd)
            current=os.stat(name,dir_fd=fd,follow_symlinks=False)
            need((current.st_dev,current.st_ino,current.st_size)==(written.st_dev,written.st_ino,len(raw))
                 and stat.S_ISREG(current.st_mode)and current.st_uid==self.owner_uid and current.st_nlink==1
                 and stat.S_IMODE(current.st_mode)==0o600,'system_anr_claim_changed')
            after=self.folder.lstat()
            need((after.st_dev,after.st_ino)==self.identity and not stat.S_ISLNK(after.st_mode),'system_anr_claim_directory_changed')
        finally:os.close(fd)
    def consume(self,key,value):
        name='.stale-system-close-'+key+'.json'
        try:self.write(name,value)
        except FileExistsError:return None
        return name
    def result(self,name,value):self.write(name[:-5]+'.result.json',value)


def _system_close_stage(h,broker,folder,number,config,iteration,contract,*,clock=time.monotonic,current_check=current,claims_factory=Claims,recovery_end=None):
    need(type(CODE_BINDING)is dict and CODE_BINDING.get('close_id')==0x010201e9 and CODE_BINDING.get('close_resource')=='android:id/aerr_close','stale_close_code_unproved')
    if getattr(broker,'_ui_reader',None)is not None:
        return {'schema':SCHEMA,'status':'blocked','input_sent':False,'reason':'system_anr_existing_reader'}
    if not eligible(config):return {'schema':SCHEMA,'status':'not_eligible','input_sent':False}
    need(broker.container_id==config['expected_container_id'],'stale_close_configuration_changed')
    deadline=min(clock()+MAX_SECONDS,recovery_end if recovery_end is not None else float('inf'))
    try:predecessor_before_round(history(folder,config,deadline),iteration,config['interval'])
    except (ValueError,RuntimeError):return {'schema':SCHEMA,'status':'not_applicable','input_sent':False,'reason':'stale_close_failed_predecessor_not_present'}
    original_config=broker.config;claim=None;result=None;guard_passed=False;producer_proof=None
    broker.config={**original_config,'command_timeout':min(MAX_SECONDS,original_config.get('command_timeout')or MAX_SECONDS)}
    def check():current_check(folder,config,broker,deadline,iteration)
    def epoch(manager):
        value=manager._userspace_runtime_epoch(deadline=deadline)
        need(isinstance(value,str)and re.fullmatch('[a-f0-9]{64}',value),'system_anr_epoch_unproven')
        return value
    def observe(manager):
        check();display=read(broker,manager,['dumpsys','window','displays'],deadline)
        focus=h.foreground_window(display,0)
        if not focus or focus[1]!='0'or focus[2]!=''or focus[3]!='Application Not Responding: system':return None
        owned=owner(broker,manager,deadline)
        windows=read(broker,manager,['dumpsys','window','windows'],deadline)
        system=contract.system_only(display,windows,owned['pid'])
        if system is None:return None
        identity=apk(broker,manager,deadline,config,h);guest=guest_record(broker,manager,deadline)
        gone=absence(guest,identity,deadline)
        return system,owned,display,gone,identity,guest
    def hierarchy(manager,system,seconds=8):
        # original legacy->adb->owned_call normally acquires owned_manager.
        # Here that manager's native lock is already held, including during
        # official_tap's final input guard. Reuse it for this sole read command;
        # do not enter a second lock or change any public Broker method.
        nonlocal producer_proof
        check();need(broker._ui_reader is None,'system_anr_existing_reader')
        fresh_producer=producer(broker,manager,deadline)
        need(fresh_producer['init_pid']==guest['init_pid']and fresh_producer['init_start_ticks']==guest['init_start_ticks'],'stale_close_guest_changed')
        if producer_proof is None:producer_proof=fresh_producer
        else:need(fresh_producer==producer_proof,'system_anr_producer_changed')
        # Legacy embeds its budget in POSIX shell arithmetic; pass whole
        # seconds only, rounded down, and retain at least its two-second call.
        left=int(min(seconds,deadline-clock()));need(left>=2,'system_anr_deadline')
        class LockedLegacy:
            def __getattr__(self,name):return getattr(broker,name)
            @contextlib.contextmanager
            def owned_manager(self,*,deadline=None,allow_stopping=False):
                need(not allow_stopping,'system_anr_legacy_cleanup_forbidden')
                check();need(broker._ui_reader is None,'system_anr_existing_reader')
                need(deadline is not None and clock()<deadline,'system_anr_deadline')
                yield manager
                check();need(clock()<deadline,'system_anr_deadline')
        reader=LockedLegacy()
        for name in ('legacy_ui_hierarchy','adb','owned_call'):
            setattr(reader,name,types.MethodType(getattr(h.Broker,name),reader))
        xml=reader.legacy_ui_hierarchy(timeout=left,priority=None,windows=True)
        need(isinstance(xml,str)and len(xml.encode())<=1024*1024,'system_anr_legacy_output_invalid')
        need(reader._hierarchy_focus_observed is True,'system_anr_legacy_focus_missing')
        need(reader._hierarchy_focus==(system['system_token'],'0','','Application Not Responding: system') and reader._hierarchy_geometry==tuple(system['geometry']),
             'system_anr_legacy_focus_changed')
        need(broker._ui_reader is None,'system_anr_existing_reader')
        check();return xml
    try:
        with broker.owned_manager(deadline=deadline)as manager:
            initial=observe(manager)
            if initial is None:return {'schema':SCHEMA,'status':'not_applicable','input_sent':False}
            system,owned,_,gone,identity,guest=initial;runtime=epoch(manager)
            claims=claims_factory(folder)
            key=digest({'container_id':broker.container_id,'epoch':runtime,'system_token':system['system_token'],'owner':owned,'purpose':'stale_system_close_without_self_kill','code_binding_sha256':digest(CODE_BINDING)})
            if claims.exists(key)or prior_window_claim(claims,system,owned,runtime,broker.container_id,deadline):return {'schema':SCHEMA,'status':'already_consumed','input_sent':False,'reason':'system_anr_window_already_claimed'}
            def state_check(manager,deadline):
                check();worker=worker_drain(deadline);readers=no_reader(guest,deadline)
                proof=predecessor_before_round(history(folder,config,deadline),iteration,config['interval'])
                state=stale_state_proof(broker,manager,deadline,guest,owned);check()
                return {'process_state':state,'failed_predecessor':proof,'drain':{**worker,**readers}}
            stale_state=state_check(manager,deadline)
            offer=contract.close_binding(hierarchy(manager,system),system)
            need(offer is not None,'system_anr_close_control_unproven')
            check();need(clock()<deadline,'system_anr_deadline')
        intent={'schema':SCHEMA,'run_id':config['run_id'],'iteration':iteration,'runtime_epoch':runtime,
                'container_id':broker.container_id,'system':system,'owner':owned,'apk':identity,'offer':offer,'action':'android:id/aerr_close',
                'producer_sha256':digest(producer_proof),'absence':gone,'assignment':dict(config['assigned_apk']),'configuration_sha256':digest(config),'release_gate_sha256':digest(RELEASE_GATE),'code_binding_sha256':digest(CODE_BINDING),'stale_state':stale_state}
        @contextlib.contextmanager
        def guard(manager,state,native_deadline):
            nonlocal guard_passed,claim
            check();need(clock()<min(deadline,native_deadline or deadline),'system_anr_deadline')
            need(epoch(manager)==runtime and apk(broker,manager,deadline,config,h,package=identity['package'])==identity,'system_anr_identity_changed')
            fresh=observe(manager);need(fresh is not None and fresh[0]==system and fresh[1]==owned and fresh[3]==gone and fresh[4]==identity and fresh[5]==guest,'stale_close_system_changed')
            node_at=clock();xml=hierarchy(manager,system,6);new_offer=contract.close_binding(xml,system)
            need(new_offer==offer,'system_anr_close_control_changed')
            display=read(broker,manager,['dumpsys','window','displays'],deadline)
            windows=read(broker,manager,['dumpsys','window','windows'],deadline)
            routing=read(broker,manager,['dumpsys','input'],deadline)
            need(contract.system_only(display,windows,owned['pid'])==system and contract.route(routing,system,offer),'system_anr_routing_changed')
            need(absence(guest,identity,deadline)==gone,'postclosed_app_absence_changed')
            need(encoded(state_check(manager,deadline))==encoded(stale_state),'stale_close_state_changed')
            mapping=state.get('mapping')or{}
            need(mapping.get('display_id')==0 and list(mapping.get('logical_size',()))==system['geometry'][:2]
                 and mapping.get('orientation')==system['geometry'][2],'system_anr_mapping_changed')
            need(h.native_touch_point(routing,state['profile'],*offer['point'])==h.native_touch_point(state['dump'],state['profile'],*offer['point']),'system_anr_native_mapping_changed')
            check();need(clock()-node_at<=6 and clock()<deadline,'system_anr_close_proof_stale')
            # No durable once-claim is consumed for a known pre-dispatch failure.
            # After this point an interrupted/unknown input outcome cannot replay.
            need(not prior_window_claim(claims,system,owned,runtime,broker.container_id,deadline),'stale_close_prior_window_claim')
            check();need(clock()-node_at<=6 and clock()<deadline,'system_anr_close_proof_stale')
            claim=claims.consume(key,intent)
            need(claim is not None,'system_anr_window_already_claimed')
            result.update(claim=claim)
            # Claim durability may take time. Preserve the same freshness and
            # overall deadline at the actual yield boundary, without new reads.
            need(clock()-node_at<=6 and clock()<deadline,'system_anr_close_proof_stale')
            guard_passed=True;result.update(input_attempted=True)
            yield
        original_ready=broker.ensure_native_interaction;had_ready='ensure_native_interaction'in broker.__dict__
        def ready_only(manager,native_deadline,**kwargs):
            value=original_ready(manager,min(deadline,native_deadline or deadline),repair=False)
            need(value.get('ready')is True,'system_anr_native_input_not_ready');return value
        broker.ensure_native_interaction=ready_only
        result={'schema':SCHEMA,'status':'unconfirmed','input_attempted':False,'input_sent':None,'claim':None}
        try:
            check();left=deadline-clock();need(left>0,'system_anr_deadline')
            broker.config={**broker.config,'command_timeout':left}
            reply=broker.official_tap(*offer['point'],input_guard=guard)
            need(isinstance(reply,dict)and reply.get('ok')is True,'system_anr_close_unconfirmed')
            result.update(status='close_sent',input_sent=True)
        finally:
            if had_ready:broker.ensure_native_interaction=original_ready
            else:del broker.ensure_native_interaction
        return result
    except Exception as error:
        if isinstance(error,getattr(h,'RuntimeIdentityError',())):raise
        why=str(error);result=result or{'schema':SCHEMA,'status':'blocked','input_attempted':False,'input_sent':False,'claim':claim}
        if not guard_passed:result['input_sent']=False
        result['reason']=why if re.fullmatch('[a-z0-9_]{1,120}',why)else'close_proof_unavailable'
        return result
    finally:
        try:
            if result is not None and producer_proof is not None:
                result['producer']=producer_proof;result['producer_sha256']=digest(producer_proof)
            if claim is not None and result is not None:claims.result(claim,result)
        except Exception:
            if result is not None:result['result_record_error']='system_anr_result_record_unconfirmed'
        finally:broker.config=original_config



# Pure fixed-package shell factory is embedded only after its separate review.
CLEANUP_COMMAND_SOURCE=b'"""Pure dynamic assigned-package close command factory. No executor, I/O or import effects."""\nimport hashlib\nimport math\nimport re\nimport time\n\nSOURCE_SHA=\'27b08361c098a227d6abe2339aade5c9121dd2456869c35b5103c62e66a137cd\'\nORIGINAL_SCRIPT_SHA=\'19b4381c54750ba151bfbe45fd57a20664608e33748b06faac4dd4f2e9d6c9b0\'\nORIGINAL_SCRIPT=\'set -f\\nuntil=$7\\nchanged() { printf \\\'CLEANUP_CHANGED\\\\n\\\'; exit 0; }\\nskipped() { printf \\\'CLEANUP_SKIPPED\\\\n\\\'; exit 0; }\\nalive() { read uptime rest < /proc/uptime || return 1; [ "${uptime%%.*}" -lt "$until" ]; }\\npid_read() {\\n p=$(pidof "$1" 2>&1); status=$?\\n if [ "$status" -eq 1 ] && [ -z "$p" ]; then printf ABSENT\\n elif [ "$status" -eq 0 ] && [ -n "$p" ]; then case "$p" in 0*|*[!0-9]*) return 1;; *) printf \\\'%s\\\' "$p";; esac\\n else return 1; fi\\n}\\nidentity() {\\n u=$(am get-current-user) || return 2\\n case "$u" in \\\'\\\'|*[!0-9]*) return 2;; esac\\n [ "$u" = 0 ] || return 1\\n p=$(cmd package path --user 0 "$1") || return 2\\n case "$p" in package:/*) ;; *) return 2;; esac\\n case "$p" in *\\\'\\n\\\'*) return 2;; esac\\n [ "$p" = "package:$2" ] || return 1\\n listing=$(cmd package list packages -U --show-versioncode --user 0 "$1") || return 2\\n row=$(printf \\\'%s\\\\n\\\' "$listing" | awk -v p="package:$1" \\\'$1==p {print}\\\') || return 2\\n valid=$(printf \\\'%s\\\\n\\\' "$row" | awk -v p="package:$1" \\\'$1==p && NF==3 && $2~/^versionCode:[0-9]+$/ && $3~/^uid:[0-9]+$/ {print "VALID"}\\\') || return 2\\n [ "$valid" = VALID ] || return 2\\n [ "$row" = "package:$1 versionCode:$4 uid:$3" ] || return 1\\n return 0\\n}\\ncheck_identity() {\\n identity "$@"; state=$?\\n case "$state" in 0) ;; 1) changed;; *) skipped;; esac\\n}\\nalive || skipped\\ncheck_identity "$@"\\npid=$(pid_read "$1") || skipped\\n[ -z "$6" ] || [ "$pid" = ABSENT ] || [ "$pid" = "$6" ] || skipped\\ndump=$(dumpsys window displays) || skipped\\ncase "$dump" in *com.pairip.licensecheck.LicenseActivity*) printf \\\'CLEANUP_LICENSE\\\\n\\\'; exit 0;; esac\\nfocus=$(printf \\\'%s\\\\n\\\' "$dump" | sed -n \\\'s/^[[:space:]]*mCurrentFocus=//p\\\' | sed \\\'s/[[:space:]]*$//\\\') || skipped\\ncase "$focus" in "Window{"*" u0 $1/"*"}"|"Window{"*" u0 Application Not Responding: $1}") ;; *) skipped;; esac\\ntoken=${focus#Window\\\\{}; token=${token%% *}\\ncase "$token" in \\\'\\\'|*[!0-9a-fA-F]*) skipped;; esac\\n[ "${#token}" -le 32 ] || skipped\\ncase "$focus" in *\\\'\\n\\\'*) skipped;; esac\\nactual=$(sha256sum "$2") || skipped\\nactual_hash=${actual%% *}\\ncase "$actual_hash" in \\\'\\\'|*[!0-9a-f]*) skipped;; esac\\n[ "${#actual_hash}" -eq 64 ] || skipped\\nactual_name=${actual#* }; actual_name=${actual_name# }\\n[ "$actual_name" = "$2" ] || skipped\\n[ "$actual_hash" = "$5" ] || changed\\ncheck_identity "$@"\\n[ "$(pid_read "$1")" = "$pid" ] || skipped\\ndump=$(dumpsys window displays) || skipped\\ncase "$dump" in *com.pairip.licensecheck.LicenseActivity*) printf \\\'CLEANUP_LICENSE\\\\n\\\'; exit 0;; esac\\nfresh=$(printf \\\'%s\\\\n\\\' "$dump" | sed -n \\\'s/^[[:space:]]*mCurrentFocus=//p\\\' | sed \\\'s/[[:space:]]*$//\\\') || skipped\\n[ "$fresh" = "$focus" ] || skipped\\nalive || skipped\\nam force-stop --user 0 "$1" || { printf \\\'CLEANUP_UNCONFIRMED\\\\n\\\'; exit 0; }\\n[ "$(pid_read "$1")" = ABSENT ] || { printf \\\'CLEANUP_UNCONFIRMED\\\\n\\\'; exit 0; }\\nprintf \\\'CLEANUP_CLOSED\\\\n\\\'\\n\'\n\nFOCUS_ANCHOR=\'case "$focus" in "Window{"*" u0 $1/"*"}"|"Window{"*" u0 Application Not Responding: $1}") ;; *) skipped;; esac\'\nFOCUS_GUARD=\'[ "$focus" = "$9" ] || skipped\'\nCLOSE_ANCHOR=\'alive || skipped\\nam force-stop --user 0 "$1"\'\nCLOSE_GUARD=r\'\'\'alive || skipped\n[ "$(pid_read "$1")" = "$6" ] || skipped\nprocess_stat=$(cat "/proc/$6/stat") || skipped\ncase "$process_stat" in "$6 ("*") "*) ;; *) skipped;; esac\nprocess_tail=${process_stat##*) }\nprocess_start=$(printf \'%s\\n\' "$process_tail" | awk \'{print $20}\') || skipped\n[ "$process_start" = "$8" ] || skipped\nalive || skipped\nam force-stop --user 0 "$1"\'\'\'\nif (hashlib.sha256(ORIGINAL_SCRIPT.encode()).hexdigest()!=ORIGINAL_SCRIPT_SHA\n        or ORIGINAL_SCRIPT.count(FOCUS_ANCHOR)!=1 or ORIGINAL_SCRIPT.count(CLOSE_ANCHOR)!=1):\n    raise ValueError(\'assigned_close_source_projection_invalid\')\nSCRIPT=ORIGINAL_SCRIPT.replace(FOCUS_ANCHOR,FOCUS_GUARD,1).replace(CLOSE_ANCHOR,CLOSE_GUARD,1)\nSCRIPT_SHA=hashlib.sha256(SCRIPT.encode()).hexdigest()\n\n# The fixed wrapper supplies the existing $7 deadline from guest uptime. It\n# invokes exactly one bounded copy of SCRIPT, with every supplied value quoted.\nWRAPPER=\'\'\'set -eu\nscript=$1\nbudget=$2\nshift 2\nread uptime rest < /proc/uptime || exit 1\nwhole=${uptime%%.*}\ncase "$whole" in \'\'|*[!0-9]*) exit 1;; esac\nuntil=$((whole + budget))\nexec timeout -s KILL "$budget" sh -c "$script" xenoid-assigned-anr-close "$1" "$2" "$3" "$4" "$5" "$6" "$until" "$7" "$8"\n\'\'\'\n\n\ndef need(ok,reason):\n    if not ok:raise ValueError(reason)\n\n\ndef integer(value,maximum=2**63-1):\n    return type(value)is int and 0<value<=maximum\n\n\ndef rectangle(value,geometry):\n    return (type(value)is list and len(value)==4 and all(type(v)is int for v in value)\n            and 0<=value[0]<value[2]<=geometry[0] and 0<=value[1]<value[3]<=geometry[1])\n\n\ndef command(proof,deadline,*,clock=time.monotonic):\n    """Format the original guarded close for one freshly proved assignment.\n\n    No process is executed and no claim is consumed. The caller must bind two\n    fresh identical paired proofs, the current assignment and failed predecessor,\n    then retain native ownership through the final row check, one durable claim\n    and sole executor call. The original shell\'s exact typed output still needs\n    the caller\'s strict return-code/stdout acknowledgement validation.\n    """\n    need(type(proof)is dict and proof.get(\'schema\')==\'dev.xenoid.generic-assigned-anr-current-proof/v1\',\n         \'assigned_close_proof_invalid\')\n    target=proof.get(\'target\')\n    need(type(target)is dict and set(target)=={\'device_id\',\'run_id\',\'container_id\'}\n         and integer(target.get(\'device_id\'),2**31-1)\n         and type(target.get(\'run_id\'))is str and re.fullmatch(\'[a-f0-9]{32}\',target[\'run_id\'])\n         and type(target.get(\'container_id\'))is str and re.fullmatch(\'[a-f0-9]{64}\',target[\'container_id\']),\n         \'assigned_close_target_invalid\')\n    package=proof.get(\'package\')\n    need(type(package)is str and len(package)<=255\n         and re.fullmatch(r\'[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*)+\',package)\n         and type(proof.get(\'runtime_epoch\'))is str and re.fullmatch(\'[a-f0-9]{64}\',proof[\'runtime_epoch\'])\n         and type(proof.get(\'config_sha256\'))is str and re.fullmatch(\'[a-f0-9]{64}\',proof[\'config_sha256\']),\n         \'assigned_close_identity_invalid\')\n    apk=proof.get(\'apk\');app=proof.get(\'app\');pair=proof.get(\'pair\')\n    owner=proof.get(\'system_owner\');drain=proof.get(\'drain\')\n    need(all(type(v)is dict for v in(apk,app,pair,owner,drain)), \'assigned_close_proof_invalid\')\n    path=apk.get(\'path\');apk_sha=apk.get(\'sha256\')\n    need(type(path)is str and len(path)<=4096\n         and re.fullmatch(r\'/data/app/[A-Za-z0-9._+=~/-]+/base\\.apk\',path)\n         and \'..\'not in path and all(path.split(\'/\')[1:])\n         and type(apk_sha)is str and re.fullmatch(\'[a-f0-9]{64}\',apk_sha)\n         and integer(apk.get(\'size\')) and type(apk.get(\'user\'))is int and apk[\'user\']==0\n         and integer(apk.get(\'uid\'),2**31-1)and apk[\'uid\']>=10000\n         and type(apk.get(\'version\'))is int and 0<=apk[\'version\']<=2**63-1,\n         \'assigned_close_apk_invalid\')\n    need(integer(app.get(\'pid\'),2**31-1)and integer(app.get(\'start_ticks\'))\n         and type(app.get(\'uid\'))is int and app[\'uid\']==apk[\'uid\']\n         and app.get(\'cmdline_package_match\')is True, \'assigned_close_process_invalid\')\n    need(integer(owner.get(\'pid\'),2**31-1)and integer(owner.get(\'start_ticks\'))\n         and owner[\'pid\']!=app[\'pid\'], \'assigned_close_system_owner_invalid\')\n    need(pair.get(\'schema\')==\'dev.xenoid.system-anr-pair/v1\'\n         and type(pair.get(\'system_pid\'))is int and pair[\'system_pid\']==owner[\'pid\']\n         and type(pair.get(\'system_uid\'))is int and pair[\'system_uid\']==1000\n         and type(pair.get(\'display_id\'))is int and pair[\'display_id\']==0\n         and type(pair.get(\'user\'))is int and pair[\'user\']==0, \'assigned_close_pair_invalid\')\n    tokens=[pair.get(\'system_token\'),pair.get(\'app_token\')]\n    need(all(type(v)is str and re.fullmatch(\'[a-fA-F0-9]{1,32}\',v)for v in tokens)\n         and tokens[0]!=tokens[1], \'assigned_close_pair_invalid\')\n    geometry=pair.get(\'geometry\')\n    need(type(geometry)is list and len(geometry)==3 and all(type(v)is int for v in geometry)\n         and 0<geometry[0]<=32768 and 0<geometry[1]<=32768 and 0<=geometry[2]<=3\n         and rectangle(pair.get(\'system_frame\'),geometry)\n         and rectangle(pair.get(\'app_frame\'),geometry), \'assigned_close_pair_invalid\')\n    need(type(drain.get(\'worker_children\'))is int and drain[\'worker_children\']==0\n         and type(drain.get(\'managed_ui_reader_processes\'))is int\n         and drain[\'managed_ui_reader_processes\']==0, \'assigned_close_drain_invalid\')\n    need(type(deadline)in(int,float)and math.isfinite(deadline), \'assigned_close_deadline_invalid\')\n    now=clock()\n    need(type(now)in(int,float)and math.isfinite(now)and now>=0, \'assigned_close_deadline_invalid\')\n    seconds=min(20,math.floor(deadline-now))\n    need(seconds>=5, \'assigned_close_deadline_invalid\')\n    focus=\'Window{\'+pair[\'system_token\']+\' u0 Application Not Responding: system}\'\n    values=[package,path,str(apk[\'uid\']),str(apk[\'version\']),apk_sha,\n            str(app[\'pid\']),str(app[\'start_ticks\']),focus]\n    return {\'args\':[\'sh\',\'-c\',WRAPPER,\'xenoid-assigned-anr-budget\',SCRIPT,str(seconds-2),*values],\n            \'timeout\':seconds,\'script_sha256\':SCRIPT_SHA}\n'
CLEANUP_COMMAND_SHA='5917a778fc8b5ce24efef440fcdbf6e05bc3d23670be982ae51fa3ceb36a94ef'


def cleanup_command_module():
    need(CLEANUP_COMMAND_SOURCE and hashlib.sha256(CLEANUP_COMMAND_SOURCE).hexdigest()==CLEANUP_COMMAND_SHA,'assigned_cleanup_command_source_unbound')
    value=types.ModuleType('frozen_generic_assigned_cleanup')
    exec(compile(CLEANUP_COMMAND_SOURCE,'<frozen-generic-assigned-cleanup>','exec'),value.__dict__);return value


class AssignedClaims(Claims):
    def exists(self,key):
        path=self.folder/('.assigned-anr-cleanup-'+key+'.json')
        if not os.path.lexists(path):return False
        s=path.lstat();need(stat.S_ISREG(s.st_mode)and s.st_uid==self.owner_uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'assigned_cleanup_claim_untrusted');return True
    def consume(self,key,value):
        name='.assigned-anr-cleanup-'+key+'.json'
        try:self.write(name,value)
        except FileExistsError:return None
        return name


def prior_app_claim(claims,proof,deadline):
    count=0
    for path in claims.folder.iterdir():
        need(time.monotonic()<deadline,'system_anr_claim_scan_deadline')
        count+=1;need(count<=8192,'assigned_cleanup_claim_scan_limited')
        if re.fullmatch(r'\.assigned-anr-cleanup-[a-f0-9]{64}\.json',path.name)is None:continue
        before=path.lstat();need(stat.S_ISREG(before.st_mode)and before.st_uid==claims.owner_uid and before.st_nlink==1 and stat.S_IMODE(before.st_mode)==0o600 and before.st_size<=131072,'assigned_cleanup_claim_untrusted')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb')as f:raw=f.read(131073);after=os.fstat(f.fileno())
        stamp=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_gid,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        need(stamp(before)==stamp(after)==stamp(path.lstat())and len(raw)==before.st_size,'assigned_cleanup_claim_changed')
        value=json.loads(raw);need(type(value)is dict and type(value.get('static'))is dict,'assigned_cleanup_claim_untrusted');old=value['static']
        if(old.get('target',{}).get('container_id')==proof['target']['container_id']and old.get('runtime_epoch')==proof['runtime_epoch']
           and old.get('package')==proof['package']and old.get('app',{}).get('pid')==proof['app']['pid']
           and old.get('app',{}).get('start_ticks')==proof['app']['start_ticks']):return True
    need((claims.folder.lstat().st_dev,claims.folder.lstat().st_ino)==claims.identity,'assigned_cleanup_claim_directory_changed');need(time.monotonic()<deadline,'system_anr_claim_scan_deadline');return False


def assigned_main(broker,manager,deadline,identity):
    script='''set -eu
p=$(pidof "$1")
case "$p" in ''|*[!0-9]*) exit 1;; esac
printf '%s\n' "$p"
tr '\000' '\n' < "/proc/$p/cmdline" | head -n 1
awk '/^Uid:/ {print $2,$3,$4,$5}' "/proc/$p/status"
cat "/proc/$p/stat"
'''
    lines=read(broker,manager,['sh','-c',script,'assigned-anr-main',identity['package']],deadline).splitlines()
    need(len(lines)==4 and re.fullmatch('[1-9][0-9]*',lines[0])and lines[1]==identity['package']and lines[2].split()==[str(identity['uid'])]*4,'assigned_cleanup_main_unproved')
    fields=lines[3].rpartition(')')[2].split()
    need(lines[3].startswith(lines[0]+' (')and len(fields)>19 and fields[0]not in('Z','X')and fields[19].isdigit(),'assigned_cleanup_main_unproved')
    return {'pid':int(lines[0]),'start_ticks':int(fields[19]),'uid':identity['uid'],'cmdline_package_match':True}


def _assigned_cleanup_stage(h,broker,folder,number,config,iteration,contract,*,clock=time.monotonic,current_check=current,claims_factory=AssignedClaims,recovery_end=None):
    deadline=min(clock()+MAX_SECONDS,recovery_end if recovery_end is not None else float('inf'));result=None;claim=None
    def check():current_check(folder,config,broker,deadline,iteration)
    try:
        with broker.owned_manager(deadline=deadline)as manager:
            def proof():
                check();display=read(broker,manager,['dumpsys','window','displays'],deadline)
                focus=h.foreground_window(display,0)
                if not focus or focus[1]!='0'or focus[2]!=''or focus[3]!='Application Not Responding: system':return None
                owned=owner(broker,manager,deadline);windows=read(broker,manager,['dumpsys','window','windows'],deadline)
                package=resolve_package(h,broker,manager,deadline,config)
                pair=contract.paired_assigned(display,windows,owned['pid'],package)
                if pair is None:return None
                identity=apk(broker,manager,deadline,config,h,package=package);app=assigned_main(broker,manager,deadline,identity);guest=guest_record(broker,manager,deadline)
                source=producer(broker,manager,deadline);need(source['init_pid']==guest['init_pid']and source['init_start_ticks']==guest['init_start_ticks'],'stale_close_guest_changed')
                epoch=manager._userspace_runtime_epoch(deadline=deadline);need(type(epoch)is str and re.fullmatch('[a-f0-9]{64}',epoch),'assigned_cleanup_epoch_unproved')
                failed=predecessor_before_round(history(folder,config,deadline),iteration,config['interval']);drain={**worker_drain(deadline),**no_reader(guest,deadline)};check()
                return {'schema':'dev.xenoid.generic-assigned-anr-current-proof/v1','target':{'device_id':number,'run_id':config['run_id'],'container_id':broker.container_id},
                    'package':identity['package'],'runtime_epoch':epoch,'config_sha256':digest(config),'apk':{k:v for k,v in identity.items()if k not in('package','assignment_id')},
                    'app':app,'pair':pair,'system_owner':owned,'guest':guest,'assignment':dict(config['assigned_apk']),
                    'failed_predecessor':failed,'drain':drain,'producer_sha256':digest(source),'release_gate_sha256':digest(RELEASE_GATE)}
            first=proof()
            if first is None:return {'schema':SCHEMA,'status':'not_applicable','input_sent':False}
            command=cleanup_command_module()
            claims=claims_factory(folder);key=digest({'purpose':'failed_assigned_package_cleanup_under_paired_anr','container_id':broker.container_id,
                'runtime_epoch':first['runtime_epoch'],'package':first['package'],'apk_sha256':first['apk']['sha256'],'app_pid':first['app']['pid'],'app_start_ticks':first['app']['start_ticks']})
            if claims.exists(key)or prior_app_claim(claims,first,deadline):return {'schema':SCHEMA,'status':'already_consumed','input_sent':False,'stage':'assigned_cleanup'}
            second=proof();need(second is not None and encoded(second)==encoded(first),'assigned_cleanup_current_proof_changed')
            plan=command.command(second,deadline,clock=clock);check()
            need(not prior_app_claim(claims,second,deadline),'assigned_cleanup_prior_lifetime_claim')
            intent={'schema':'dev.xenoid.generic-assigned-cleanup-intent/v1','purpose':'failed_assigned_package_cleanup_under_paired_anr',
                'static':{k:v for k,v in second.items()if k!='failed_predecessor'},'failed_predecessor':second['failed_predecessor'],
                'script_sha256':plan['script_sha256'],'maximum_budget_seconds':plan['timeout']}
            check();need(clock()<deadline,'assigned_cleanup_deadline')
            claim=claims.consume(key,intent)
            if claim is None:return {'schema':SCHEMA,'status':'already_consumed','input_sent':False,'stage':'assigned_cleanup'}
            result={'schema':SCHEMA,'stage':'assigned_cleanup','status':'unconfirmed','input_sent':False,'ui_input_sent':False,
                'claim':claim,'claim_consumed':True,'command_acknowledged':None,'dispatch_attempted':False}
            # After durability only pure budget arithmetic remains. Unknown
            # dispatch never causes another native read or a second command.
            need(clock()<deadline,'assigned_cleanup_deadline');actual=command.command(second,deadline,clock=clock)
            need(actual['script_sha256']==plan['script_sha256']and actual['timeout']<=plan['timeout'],'assigned_cleanup_dispatch_plan_changed')
            result.update(dispatch_attempted=True,input_sent=None)
            answer=broker.native_display_exec(manager,actual['args'],deadline=deadline)
            output=answer.stdout;need(type(output)is bytes and len(output)<=16384,'assigned_cleanup_reply_invalid');marker=output
            result.update(native_returncode=answer.returncode if type(answer.returncode)is int else None,stdout_sha256=hashlib.sha256(output).hexdigest(),stdout_bytes=len(output))
            if type(answer.returncode)is int and answer.returncode==0 and marker==b'CLEANUP_CLOSED\n':result.update(status='assigned_closed',input_sent=True,command_acknowledged=True)
            elif type(answer.returncode)is int and answer.returncode==0 and marker in(b'CLEANUP_CHANGED\n',b'CLEANUP_SKIPPED\n',b'CLEANUP_LICENSE\n'):
                result.update(status='not_closed',input_sent=False,command_acknowledged=False,guard_result=marker.decode('ascii').rstrip('\n'))
        return result
    except Exception as error:
        if isinstance(error,getattr(h,'RuntimeIdentityError',())):raise
        reason=str(error);reason=reason if re.fullmatch('[a-z0-9_]{1,120}',reason)else'assigned_cleanup_unavailable'
        if result is None:result={'schema':SCHEMA,'stage':'assigned_cleanup','status':'blocked','input_sent':False,'ui_input_sent':False,'claim':claim}
        if result.get('command_acknowledged')is True:result['post_ack_error']=reason
        else:result['reason']=reason
        return result
    finally:
        if claim is not None and result is not None:
            try:claims.result(claim,result)
            except Exception:result['result_record_error']='assigned_cleanup_result_record_unconfirmed'


def pre_round(h,broker,folder,number,config,iteration,contract,*,clock=time.monotonic,current_check=current,claims_factory=Claims,assigned_claims_factory=AssignedClaims):
    # One action stage per invocation; both stage implementations independently
    # cap15s. Classification/Stage1-decline + Stage2 can consume at most30s.
    if not eligible(config):return {'schema':SCHEMA,'status':'not_eligible','input_sent':False}
    if getattr(broker,'_ui_reader',None)is not None:return {'schema':SCHEMA,'status':'blocked','input_sent':False,'reason':'system_anr_existing_reader'}
    need(broker.container_id==config['expected_container_id'],'stale_close_configuration_changed')
    recovery_end=clock()+30
    try:predecessor_before_round(history(folder,config,min(clock()+1,recovery_end)),iteration,config['interval'])
    except (ValueError,RuntimeError):return {'schema':SCHEMA,'status':'not_applicable','input_sent':False,'reason':'stale_close_failed_predecessor_not_present'}
    result=_assigned_cleanup_stage(h,broker,folder,number,config,iteration,contract,clock=clock,current_check=current_check,claims_factory=assigned_claims_factory,recovery_end=recovery_end)
    if result.get('status')!='not_applicable':return result
    result=_system_close_stage(h,broker,folder,number,config,iteration,contract,clock=clock,current_check=current_check,claims_factory=claims_factory,recovery_end=recovery_end)
    if result.get('status')!='not_applicable':return result
    return _orphan_permission_stage(h,broker,folder,number,config,iteration,clock=clock,current_check=current_check,recovery_end=recovery_end)


# New orphan branch is source preparation only; transport/channel binding pending.
ORPHAN_CONTRACT_SOURCE=b'"""Pure orphan request parser projection. No I/O or transport capability."""\n\nimport re\n\nNOTICE = \'com.android.permissioncontroller\'\n\nNOTICE_COMPONENT = NOTICE + \'/\' + NOTICE + \'.permission.ui.GrantPermissionsActivity\'\n\nPACKAGE = re.compile(r\'[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*)+\')\n\nTOKEN = r\'[a-fA-F0-9]{1,32}\'\n\ndef integer(value, minimum=1, maximum=2**63 - 1):\n    return type(value) is int and minimum <= value <= maximum\n\ndef component(value):\n    if type(value) is not str or value.count(\'/\') != 1:\n        return None\n    package, name = value.split(\'/\')\n    if PACKAGE.fullmatch(package) is None or re.fullmatch(r\'[A-Za-z_.$][A-Za-z0-9_.$]*\', name) is None:\n        return None\n    return package + \'/\' + (package + name if name.startswith(\'.\') else name)\n\ndef parse_request(focus, activities, package, uid, main_component):\n    """Return only a current assigned orphan-chain, or None on unknown format."""\n    if not (type(focus) is str and type(activities) is str and len(focus.encode()) <= 1024 * 1024\n            and len(activities.encode()) <= 2 * 1024 * 1024 and type(package) is str\n            and PACKAGE.fullmatch(package) and integer(uid, 10000, 19999)\n            and type(main_component) is str and component(main_component) == main_component\n            and main_component.split(\'/\')[0] == package):\n        return None\n    windows = re.findall(r\'(?m)^\\s*mCurrentFocus=(.+?)\\s*$\', focus)\n    focused = re.findall(r\'(?m)^\\s*mFocusedApp=(.+?)\\s*$\', focus)\n    if len(windows) != 1 or len(focused) != 1:\n        return None\n    win = re.fullmatch(r\'Window\\{(\' + TOKEN + r\') u0 ([\\w.$]+/[\\w.$]+)\\}\', windows[0])\n    app = re.fullmatch(r\'ActivityRecord\\{(\' + TOKEN + r\') u0 ([\\w.$]+/[\\w.$]+) t([1-9][0-9]*)\\}\', focused[0])\n    if not win or not app or component(win[2]) != NOTICE_COMPONENT or component(app[2]) != NOTICE_COMPONENT:\n        return None\n    displays = re.split(r\'(?m)^Display #([0-9]+) \\(activities from top to bottom\\):[ \\t]*$\', activities)\n    if len(displays) != 3 or displays[1] != \'0\':\n        return None\n    body = displays[2]\n    resumed = re.findall(r\'(?m)^[ \\t]*topResumedActivity=(.+?)\\s*$\', body)\n    if resumed != focused:\n        return None\n    # Hist has two spaces in the actual installed dump, unlike the old parser.\n    headers = list(re.finditer(r\'(?m)^[ \\t]*\\* Hist[ \\t]+#([0-9]+):[ \\t]+(.+?)\\s*$\', body))\n    if not headers or headers[0][1] != \'0\' or headers[0][2] != focused[0]:\n        return None\n    tasks = re.findall(r\'(?m)^[ \\t]*\\* Task\\{([^\\n]+)\\}[ \\t]*$\', body[:headers[0].start()])\n    if not tasks:\n        return None\n    task = re.fullmatch(r\'(\' + TOKEN + r\') #([1-9][0-9]*) type=standard I=([\\w.$]+/[\\w.$]+) ([^\\n]+)\', tasks[-1])\n    if (task is None or task[2] != app[3] or component(task[3]) != main_component\n            or re.findall(r\'\\bU=(\\S+)\', task[4]) != [\'0\']\n            or re.findall(r\'\\bsz=(\\S+)\', task[4]) != [\'1\']):\n        return None\n    end = headers[1].start() if len(headers) > 1 else len(body)\n    # The next Task heading is outside the top permission ActivityRecord.\n    next_task = re.search(r\'(?m)^[ \\t]*\\* Task\\{\', body[headers[0].end():end])\n    if next_task:\n        end = headers[0].end() + next_task.start()\n    block = body[headers[0].end():end]\n    def fields(prefix):\n        return re.findall(r\'(?m)^[ \\t]*\' + prefix + r\'(.+?)[ \\t]*$\', block)\n    launch = fields(\'launchedFromUid=\')\n    intents = fields(\'Intent \')\n    results = fields(\'resultTo=\')\n    processes = fields(\'app=\')\n    states = fields(\'state=\')\n    roots = fields(\'rootOfTask=\')\n    if not all(len(v) == 1 for v in (launch, intents, results, processes, states, roots)):\n        return None\n    if re.fullmatch(str(uid) + r\' launchedFromPackage=\' + re.escape(package)\n                    + r\' launchedFromFeature=(?:null|[A-Za-z0-9_.]+) userId=0\', launch[0]) is None:\n        return None\n    intent = intents[0]\n    if (re.findall(r\'\\bact=([^\\s}]+)\', intent) != [\'android.content.pm.action.REQUEST_PERMISSIONS\']\n            or re.findall(r\'\\bpkg=([^\\s}]+)\', intent) != [NOTICE]\n            or [component(v) for v in re.findall(r\'\\bcmp=([^\\s}]+)\', intent)] != [NOTICE_COMPONENT]\n            or not intent.startswith(\'{ \') or not intent.endswith(\' }\')):\n        return None\n    result = re.fullmatch(r\'ActivityRecord\\{(\' + TOKEN + r\') u0 ([\\w.$]+/[\\w.$]+) t-1 f\\}\\}\'\n                          + r\' resultWho=@android:requestPermissions: resultCode=([0-9]+)\', results[0])\n    if result is None or component(result[2]) != main_component or int(result[3]) > 2**31 - 1:\n        return None\n    owner = re.fullmatch(r\'ProcessRecord\\{(\' + TOKEN + r\') ([1-9][0-9]*):\'\n                         + re.escape(NOTICE) + r\'/u0a([0-9]+)\\}\', processes[0])\n    if owner is None or re.match(r\'^RESUMED(?: |$)\', states[0]) is None or re.findall(r\'\\bfinishing=(\\S+)\', states[0]) != [\'false\']:\n        return None\n    root = re.fullmatch(r\'true task=Task\\{(\' + TOKEN + r\') #([1-9][0-9]*) type=standard I=([\\w.$]+/[\\w.$]+)\\}\', roots[0])\n    if root is None or root[1] != task[1] or root[2] != app[3] or component(root[3]) != main_component:\n        return None\n    # A requester already finished and detached from a task cannot also be\n    # retained as a live assigned ActivityRecord elsewhere in the active dump.\n    for header in headers[1:]:\n        if re.search(r\'\\bu[0-9]+ \' + re.escape(package) + r\'/\', header[2]):\n            return None\n    return {\'schema\': \'dev.xenoid.owned-orphan-permission-request/v1\',\n            \'display_id\': 0, \'user\': 0, \'window_token\': win[1], \'activity_record\': app[1],\n            \'task_id\': int(app[3]), \'component\': NOTICE_COMPONENT,\n            \'permission_process\': {\'pid\': int(owner[2]), \'uid\': 10000 + int(owner[3]), \'record\': owner[1]},\n            \'requester\': {\'package\': package, \'uid\': uid, \'main_component\': main_component},\n            \'result_to\': {\'record\': result[1], \'main_component\': main_component,\n                          \'task_id\': -1, \'finished\': True, \'result_who\': \'@android:requestPermissions:\',\n                          \'request_code_field\': int(result[3])},\n            \'permission_names\': \'unknown\', \'permission_grant_authorized\': False}\n'
ORPHAN_CONTRACT_SHA='187d713d580e999ab75c76945f9850f8affdc6c7e0a9322bf7f1f41c5d48e710'
ORPHAN_PARENT_CONTRACT_SHA='a22ca73fff37e0f4ff7f38ffb8349133222ad84ff0f69285c9f39616db10b5bd'
ORPHAN_RELEASE_GATE={'schema': 'dev.xenoid.orphan-task-mechanism-release/v1', 'field_outcome_sha256': '0e6943457e0780afaf94f32964ad084d00a34553fceb892b476c8fec599f8463', 'field_outcome_canonical_sha256': 'b6dee055c7924c5fbd5291ef79132ac9a94d2b1e1d829759816af77bd89728e9'}


def orphan_contract_module():
    need(hashlib.sha256(ORPHAN_CONTRACT_SOURCE).hexdigest()==ORPHAN_CONTRACT_SHA,'orphan_contract_changed')
    result=types.ModuleType('frozen_orphan_permission_contract')
    exec(compile(ORPHAN_CONTRACT_SOURCE,'<frozen-orphan-permission-contract>','exec'),result.__dict__)
    return result


class OrphanClaims(Claims):
    def exists(self,key):
        path=self.folder/('.orphan-leaf-task-remove-'+key+'.json')
        if not os.path.lexists(path):return False
        s=path.lstat();need(stat.S_ISREG(s.st_mode)and s.st_uid==self.owner_uid and s.st_nlink==1
                           and stat.S_IMODE(s.st_mode)==0o600,'orphan_claim_untrusted');return True
    def consume(self,key,value):
        name='.orphan-leaf-task-remove-'+key+'.json'
        try:self.write(name,value)
        except FileExistsError:return None
        return name


def orphan_main_component(broker,manager,deadline,identity):
    text=read(broker,manager,['cmd','package','resolve-activity','--brief','--user','0',
        '-a','android.intent.action.MAIN','-c','android.intent.category.LAUNCHER',identity['package']],deadline)
    components=[line.strip()for line in text.splitlines()if'/'in line]
    need(len(components)==1,'orphan_main_unproved')
    contract=orphan_contract_module();value=contract.component(components[0])
    need(value is not None and value.split('/')[0]==identity['package'],'orphan_main_unproved');return value


def orphan_read_broker(broker):
    """Only new proof reads use a finite guest command lifetime as well."""
    class ReadOnlyBudget:
        def __getattr__(self,name):return getattr(broker,name)
        def native_display_exec(self,manager,args,*,deadline):
            seconds=min(4,int(deadline-time.monotonic())-1)
            need(seconds>=1,'orphan_read_deadline')
            return broker.native_display_exec(manager,
                ['/system/bin/timeout','-s','KILL',str(seconds),*args],deadline=deadline)
    return ReadOnlyBudget()


def orphan_absence(guest,identity,permission,deadline):
    """Complete current all-UID/name scan; any vanished/unknown process rejects."""
    root=Path('/proc')/str(guest['init_pid'])/'root/proc';rows=[];seen=set();owner=None
    names={entry.name for entry in root.iterdir()if entry.name.isdecimal()}
    need(0<len(names)<=8192,'orphan_proc_scan_unknown')
    def bounded(path,limit):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb')as f:value=f.read(limit+1)
        need(len(value)<=limit,'orphan_proc_scan_unknown');return value
    for name in sorted(names,key=int):
        need(time.monotonic()<deadline,'system_anr_deadline');p=root/name
        try:
            a=bounded(p/'stat',16384);fields=a.decode('utf-8','strict').rpartition(')')[2].split()
            need(a.startswith((name+' (').encode())and len(fields)>19 and fields[19].isdigit(),'orphan_proc_scan_unknown')
            cmd=bounded(p/'cmdline',65536);status=bounded(p/'status',32768)
            uid=re.search(rb'(?m)^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$',status)
            need(uid is not None,'orphan_proc_scan_unknown');uids=list(map(int,uid.groups()))
            process_name=cmd.split(b'\0',1)[0].decode('utf-8','strict')
            need(identity['uid']not in uids and process_name!=identity['package']
                 and not process_name.startswith(identity['package']+':'),'orphan_assigned_process_present')
            b=bounded(p/'stat',16384);last=b.decode('utf-8','strict').rpartition(')')[2].split()
            again=bounded(p/'status',32768)
            last_uid=re.search(rb'(?m)^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$',again)
            need(len(last)>19 and last[19]==fields[19]and bounded(p/'cmdline',65536)==cmd
                 and last_uid is not None and list(map(int,last_uid.groups()))==uids,'orphan_proc_scan_changed')
            if int(name)==permission['pid']:
                need(process_name=='com.android.permissioncontroller'and uids==[permission['uid']]*4
                     and last[0]not in('Z','X'),'orphan_permission_owner_changed')
                owner={'pid':int(name),'uid':permission['uid'],'start_ticks':int(last[19])}
            seen.add(name)
        except (OSError,ValueError,UnicodeError)as error:
            raise RuntimeError('orphan_proc_scan_unknown')from error
    need(seen=={entry.name for entry in root.iterdir()if entry.name.isdecimal()}and owner is not None,
         'orphan_proc_scan_changed')
    return {'assigned_uid':identity['uid'],'main_child_count':0,'assigned_uid_process_count':0,
            'complete_proc_scan':True,'permission_owner':owner}


ORPHAN_TASK_CONTRACT_SOURCE=b'"""Pure current orphan leaf-task admission; no I/O, transport or claims."""\nimport re\n\nNOTICE = "com.android.permissioncontroller"\nNOTICE_COMPONENT = NOTICE + "/" + NOTICE + ".permission.ui.GrantPermissionsActivity"\nPACKAGE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*)+")\nTOKEN = r"[a-fA-F0-9]{1,32}"\n\ndef integer(value, minimum=1, maximum=2**63 - 1):\n    return type(value) is int and minimum <= value <= maximum\n\ndef component(value):\n    if type(value) is not str or value.count(\'/\') != 1:\n        return None\n    package, name = value.split(\'/\')\n    if PACKAGE.fullmatch(package) is None or re.fullmatch(r\'[A-Za-z_.$][A-Za-z0-9_.$]*\', name) is None:\n        return None\n    return package + \'/\' + (package + name if name.startswith(\'.\') else name)\n\ndef parse_request(focus, activities, package, uid, main_component):\n    """Return only a current assigned orphan-chain, or None on unknown format."""\n    if not (type(focus) is str and type(activities) is str and len(focus.encode()) <= 1024 * 1024\n            and len(activities.encode()) <= 2 * 1024 * 1024 and type(package) is str\n            and PACKAGE.fullmatch(package) and integer(uid, 10000, 19999)\n            and type(main_component) is str and component(main_component) == main_component\n            and main_component.split(\'/\')[0] == package):\n        return None\n    windows = re.findall(r\'(?m)^\\s*mCurrentFocus=(.+?)\\s*$\', focus)\n    focused = re.findall(r\'(?m)^\\s*mFocusedApp=(.+?)\\s*$\', focus)\n    if len(windows) != 1 or len(focused) != 1:\n        return None\n    win = re.fullmatch(r\'Window\\{(\' + TOKEN + r\') u0 ([\\w.$]+/[\\w.$]+)\\}\', windows[0])\n    app = re.fullmatch(r\'ActivityRecord\\{(\' + TOKEN + r\') u0 ([\\w.$]+/[\\w.$]+) t([1-9][0-9]*)\\}\', focused[0])\n    if not win or not app or component(win[2]) != NOTICE_COMPONENT or component(app[2]) != NOTICE_COMPONENT:\n        return None\n    displays = re.split(r\'(?m)^Display #([0-9]+) \\(activities from top to bottom\\):[ \\t]*$\', activities)\n    if len(displays) != 3 or displays[1] != \'0\':\n        return None\n    body = displays[2]\n    resumed = re.findall(r\'(?m)^[ \\t]*topResumedActivity=(.+?)\\s*$\', body)\n    if resumed != focused:\n        return None\n    # Hist has two spaces in the actual installed dump, unlike the old parser.\n    headers = list(re.finditer(r\'(?m)^[ \\t]*\\* Hist[ \\t]+#([0-9]+):[ \\t]+(.+?)\\s*$\', body))\n    if not headers or headers[0][1] != \'0\' or headers[0][2] != focused[0]:\n        return None\n    tasks = re.findall(r\'(?m)^[ \\t]*\\* Task\\{([^\\n]+)\\}[ \\t]*$\', body[:headers[0].start()])\n    if not tasks:\n        return None\n    task = re.fullmatch(r\'(\' + TOKEN + r\') #([1-9][0-9]*) type=standard I=([\\w.$]+/[\\w.$]+) ([^\\n]+)\', tasks[-1])\n    if (task is None or task[2] != app[3] or component(task[3]) != main_component\n            or re.findall(r\'\\bU=(\\S+)\', task[4]) != [\'0\']\n            or re.findall(r\'\\bsz=(\\S+)\', task[4]) != [\'1\']):\n        return None\n    end = headers[1].start() if len(headers) > 1 else len(body)\n    # The next Task heading is outside the top permission ActivityRecord.\n    next_task = re.search(r\'(?m)^[ \\t]*\\* Task\\{\', body[headers[0].end():end])\n    if next_task:\n        end = headers[0].end() + next_task.start()\n    block = body[headers[0].end():end]\n    def fields(prefix):\n        return re.findall(r\'(?m)^[ \\t]*\' + prefix + r\'(.+?)[ \\t]*$\', block)\n    launch = fields(\'launchedFromUid=\')\n    intents = fields(\'Intent \')\n    results = fields(\'resultTo=\')\n    processes = fields(\'app=\')\n    states = fields(\'state=\')\n    roots = fields(\'rootOfTask=\')\n    if not all(len(v) == 1 for v in (launch, intents, results, processes, states, roots)):\n        return None\n    if re.fullmatch(str(uid) + r\' launchedFromPackage=\' + re.escape(package)\n                    + r\' launchedFromFeature=(?:null|[A-Za-z0-9_.]+) userId=0\', launch[0]) is None:\n        return None\n    intent = intents[0]\n    if (re.findall(r\'\\bact=([^\\s}]+)\', intent) != [\'android.content.pm.action.REQUEST_PERMISSIONS\']\n            or re.findall(r\'\\bpkg=([^\\s}]+)\', intent) != [NOTICE]\n            or [component(v) for v in re.findall(r\'\\bcmp=([^\\s}]+)\', intent)] != [NOTICE_COMPONENT]\n            or not intent.startswith(\'{ \') or not intent.endswith(\' }\')):\n        return None\n    result = re.fullmatch(r\'ActivityRecord\\{(\' + TOKEN + r\') u0 ([\\w.$]+/[\\w.$]+) t-1 f\\}\\}\'\n                          + r\' resultWho=@android:requestPermissions: resultCode=([0-9]+)\', results[0])\n    if result is None or component(result[2]) != main_component or int(result[3]) > 2**31 - 1:\n        return None\n    owner = re.fullmatch(r\'ProcessRecord\\{(\' + TOKEN + r\') ([1-9][0-9]*):\'\n                         + re.escape(NOTICE) + r\'/u0a([0-9]+)\\}\', processes[0])\n    if owner is None or re.match(r\'^RESUMED(?: |$)\', states[0]) is None or re.findall(r\'\\bfinishing=(\\S+)\', states[0]) != [\'false\']:\n        return None\n    root = re.fullmatch(r\'true task=Task\\{(\' + TOKEN + r\') #([1-9][0-9]*) type=standard I=([\\w.$]+/[\\w.$]+)\\}\', roots[0])\n    if root is None or root[1] != task[1] or root[2] != app[3] or component(root[3]) != main_component:\n        return None\n    # A requester already finished and detached from a task cannot also be\n    # retained as a live assigned ActivityRecord elsewhere in the active dump.\n    for header in headers[1:]:\n        if re.search(r\'\\bu[0-9]+ \' + re.escape(package) + r\'/\', header[2]):\n            return None\n    return {\'schema\': \'dev.xenoid.owned-orphan-permission-request/v1\',\n            \'display_id\': 0, \'user\': 0, \'window_token\': win[1], \'activity_record\': app[1],\n            \'task_id\': int(app[3]), \'component\': NOTICE_COMPONENT,\n            \'permission_process\': {\'pid\': int(owner[2]), \'uid\': 10000 + int(owner[3]), \'record\': owner[1]},\n            \'requester\': {\'package\': package, \'uid\': uid, \'main_component\': main_component},\n            \'result_to\': {\'record\': result[1], \'main_component\': main_component,\n                          \'task_id\': -1, \'finished\': True, \'result_who\': \'@android:requestPermissions:\',\n                          \'request_code_field\': int(result[3])},\n            \'permission_names\': \'unknown\', \'permission_grant_authorized\': False}\n\n\ndef _one(pattern, text):\n    values = re.findall(pattern, text, re.M)\n    return values[0] if len(values) == 1 else None\n\n\ndef _resolved(raw, identity):\n    if not (type(raw) is str and len(raw.encode()) <= 65536):return None\n    if len(re.findall(r\'^ActivityInfo:[ \\t]*$\',raw,re.M)) != 1:return None\n    applications=list(re.finditer(r\'^  ApplicationInfo:[ \\t]*$\',raw,re.M))\n    if len(applications)!=1:return None\n    at=applications[0];activity=raw[:at.start()];app=raw[at.end():]\n    name=_one(r\'^  name=(\\S+)[ \\t]*$\',activity)\n    package=_one(r\'^  packageName=(\\S+)[ \\t]*$\',activity)\n    alias=_one(r\'(?<![A-Za-z0-9_.])targetActivity=(\\S+)\',activity)\n    enabled=_one(r\'^  enabled=(true|false) exported=(true|false)(?: .*)?$\',activity)\n    uid=_one(r\'^    uid=([0-9]+)(?: .*)?$\',app)\n    version=_one(r\'(?<![A-Za-z0-9_.])versionCode=([0-9]+)(?:\\s|$)\',app)\n    path=_one(r\'^    sourceDir=(\\S+)[ \\t]*$\',app)\n    app_package=_one(r\'^    packageName=(\\S+)[ \\t]*$\',app)\n    main=component(package+\'/\'+name) if type(package)is str and type(name)is str else None\n    if (main is None or package!=identity[\'package\'] or app_package!=package or alias!=\'null\'\n            or enabled!=(\'true\',\'true\') or uid is None or int(uid)!=identity[\'uid\']\n            or version is None or int(version)!=identity[\'version\'] or path!=identity[\'path\']):return None\n    for key in (\'splitSourceDirs\',\'splitNames\'):\n        values=re.findall(r\'(?<![A-Za-z0-9_.])\'+key+r\'=(\\S+)\',app)\n        if any(v not in (\'null\',\'[]\') for v in values):return None\n    return {\'component\':main,\'package\':package,\'uid\':int(uid),\'version\':int(version),\n            \'source_dir\':path,\'target_activity\':None}\n\n\ndef _uid(value):\n    if re.fullmatch(r\'[0-9]+\',value):return int(value)\n    match=re.fullmatch(r\'u0a([0-9]+)\',value)\n    return 10000+int(match[1]) if match else None\n\n\ndef _records(raw):\n    if len(re.findall(r\'^ACTIVITY MANAGER RECENT TASKS \\(dumpsys activity recents\\)[ \\t]*$\',raw,re.M))!=1:return None\n    headers=list(re.finditer(r\'(?m)^([ \\t]*)\\* Recent #([0-9]+): Task\\{(\'+TOKEN+r\') #([1-9][0-9]*) ([^\\n]+)\\}[ \\t]*$\',raw))\n    if not headers or len(headers)>128 or len(re.findall(r\'(?m)^\\s*\\* Recent #\',raw))!=len(headers):return None\n    if [int(x[2]) for x in headers] != list(range(len(headers))):return None\n    records={}\n    for at,h in enumerate(headers):\n        task=int(h[4]);end=headers[at+1].start() if at+1<len(headers) else len(raw)\n        lines=[]\n        for line in raw[h.end():end].splitlines():\n            if line.strip() and len(line)-len(line.lstrip()) <= len(h[1]):break\n            lines.append(line)\n        body=\'\\n\'.join(lines)\n        user=_one(r\'^\\s*userId=([0-9]+) effectiveUid=(\\S+)(?: .*)?$\',body)\n        ids=_one(r\'^\\s*taskId=([0-9]+) rootTaskId=([0-9]+)[ \\t]*$\',body)\n        activity_line=_one(r\'^\\s*Activities=\\[([^\\n]*)\\][ \\t]*$\',body)\n        intent=_one(r\'^\\s*intent=\\{([^\\n]*)\\}[ \\t]*$\',body)\n        main=_one(r\'(?<![A-Za-z0-9_.])cmp=([^\\s}]+)\',intent) if intent is not None else None\n        initial=_one(r\'(?<![A-Za-z0-9_.])I=([^\\s}]+)\',h[5])\n        kind=_one(r\'(?<![A-Za-z0-9_.])type=([A-Za-z_]+)\',h[5])\n        if task in records or user is None or ids is None or activity_line is None:return None\n        activities=re.findall(r\'ActivityRecord\\{(\'+TOKEN+r\') u([0-9]+) ([\\w.$]+/[\\w.$]+) t([0-9]+)\\}\',activity_line)\n        remainder=re.sub(r\'ActivityRecord\\{\'+TOKEN+r\' u[0-9]+ [\\w.$]+/[\\w.$]+ t[0-9]+\\}\',\'\',activity_line)\n        if remainder.strip(\' ,\'):return None\n        records[task]={\'object\':h[3],\'kind\':kind,\'user\':int(user[0]),\'effective_uid\':_uid(user[1]),\n                       \'task_id\':int(ids[0]),\'root_task_id\':int(ids[1]),\'initial\':component(initial) if initial else None,\n                       \'base_component\':component(main) if main else None,\n                       \'activities\':[{\'record\':a,\'user\':int(u),\'component\':component(c),\'task_id\':int(t)} for a,u,c,t in activities]}\n    return records\n\n\ndef _infos(raw):\n    headers=list(re.finditer(r\'(?m)^\\s*id=([1-9][0-9]*) userId=([0-9]+) hasTask=(true|false)(?: .*)?$\',raw))\n    labels=re.findall(r\'^\\s*\\* RecentTaskInfo #([0-9]+):[ \\t]*$\',raw,re.M)\n    if (len(labels)!=len(headers) or len(labels)>128 or list(map(int,labels))!=list(range(len(labels)))\n            or len(re.findall(r\'^[ \\t]*Visible recent tasks \\(most recent first\\):[ \\t]*$\',raw,re.M))!=1):return None\n    result={}\n    for at,h in enumerate(headers):\n        task=int(h[1]);body=raw[h.end():headers[at+1].start() if at+1<len(headers) else len(raw)]\n        base=_one(r\'^\\s*baseIntent=Intent \\{([^\\n]*)\\}[ \\t]*$\',body)\n        cmp=_one(r\'(?<![A-Za-z0-9_.])cmp=([^\\s}]+)\',base) if base is not None else None\n        real=_one(r\'^\\s*realActivity=\\{([^}\\n]+)\\}[ \\t]*$\',body)\n        if task in result:return None\n        result[task]={\'user\':int(h[2]),\'has_task\':h[3]==\'true\',\'base_component\':component(cmp) if cmp else None,\n                      \'real_activity\':component(real) if real else None}\n    return result\n\n\ndef owned_leaf_task(recents,resolved_main,activities,focus,identity):\n    """Prove only the exact currently owned orphan leaf task; unknown declines.\n\n    Complete/truncation/exit/runtime/lock/row/age proofs remain the caller\'s\n    responsibility. This pure function grants no transport or action authority.\n    """\n    if not (type(identity)is dict and type(identity.get(\'package\'))is str and len(identity[\'package\'])<=255 and PACKAGE.fullmatch(identity[\'package\'])\n            and integer(identity.get(\'uid\'),10000,19999) and integer(identity.get(\'version\'),0)\n            and type(identity.get(\'user\'))is int and identity[\'user\']==0\n            and type(identity.get(\'path\'))is str and len(identity[\'path\'])<=4096 and re.fullmatch(r\'/data/app/[A-Za-z0-9._+=~/-]+/base\\.apk\',identity[\'path\'])\n            and \'..\'not in identity[\'path\'] and all(identity[\'path\'].split(\'/\')[1:])\n            and type(recents)is str and len(recents.encode())<=262144):return None\n    resolved=_resolved(resolved_main,identity)\n    if resolved is None:return None\n    request=parse_request(focus,activities,identity[\'package\'],identity[\'uid\'],resolved[\'component\'])\n    if request is None:return None\n    records=_records(recents);infos=_infos(recents)\n    if records is None or infos is None:return None\n    task=request[\'task_id\'];record=records.get(task);info=infos.get(task)\n    activity={\'record\':request[\'activity_record\'],\'user\':0,\'component\':NOTICE_COMPONENT,\'task_id\':task}\n    if (record is None or info is None or record[\'kind\']!=\'standard\' or record[\'user\']!=0\n            or record[\'effective_uid\']!=identity[\'uid\'] or record[\'task_id\']!=task or record[\'root_task_id\']!=task\n            or record[\'initial\']!=resolved[\'component\'] or record[\'base_component\']!=resolved[\'component\']\n            or record[\'activities\']!=[activity] or info!={\'user\':0,\'has_task\':True,\n                \'base_component\':resolved[\'component\'],\'real_activity\':resolved[\'component\']}):return None\n    historical=[]\n    for number,other in records.items():\n        if number==task:continue\n        owned=(other[\'effective_uid\']==identity[\'uid\']\n               or any(type(other.get(k))is str and other[k].split(\'/\')[0]==identity[\'package\'] for k in (\'initial\',\'base_component\'))\n               or any(a[\'component\'] and a[\'component\'].split(\'/\')[0]==identity[\'package\'] for a in other[\'activities\']))\n        if owned:\n            prior=infos.get(number)\n            if (other[\'user\']!=0 or other[\'effective_uid\']!=identity[\'uid\'] or other[\'activities\']\n                    or prior is None or prior[\'has_task\']is not False or prior[\'user\']!=0\n                    or prior[\'base_component\']!=resolved[\'component\'] or prior[\'real_activity\']!=resolved[\'component\']):return None\n            historical.append(number)\n    # A summary-only additional live assigned task must not be hidden by a\n    # missing Recent record or a foreign-prefix record.\n    for number,other in infos.items():\n        if number!=task and other[\'has_task\'] and any(type(other.get(k))is str and other[k].split(\'/\')[0]==identity[\'package\'] for k in (\'base_component\',\'real_activity\')):return None\n    return {\'schema\':\'dev.xenoid.owned-orphan-leaf-task/v1\',\n            \'task\':{\'task_id\':task,\'root_task_id\':task,\'leaf\':True,\'user\':0,\'effective_uid\':identity[\'uid\'],\n                    \'base_component\':resolved[\'component\'],\'only_activity_record\':request[\'activity_record\']},\n            \'request\':request,\'resolved_main\':resolved,\'historical_empty_assigned_tasks\':sorted(historical)}\n'
ORPHAN_TASK_CONTRACT_SHA='2fe2b58fa1a7def78ded33a6f849b9d90d959f4f0eac67789a6e4139ac247bdf'
ORPHAN_TASK_COMMAND_SOURCE=b'"""Pure command formatter for one freshly proved owned orphan leaf task.\n\nNo executor, I/O, claims or import side effects. An exit-zero SDK reply is only\na request acknowledgement; the caller must separately prove task/window absence.\n"""\nimport hashlib\nimport math\nimport re\nimport time\n\nSCHEMA=\'dev.xenoid.worker-orphan-leaf-task-current-proof/v1\'\nSTOPPED_SCHEMA=\'dev.xenoid.stopped-orphan-leaf-task-current-proof/v1\'\nTASK_KEYS={\'task_id\',\'root_task_id\',\'leaf\',\'user\',\'effective_uid\',\'base_component\',\'only_activity_record\'}\nPACKAGE=re.compile(r\'[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*)+\')\nTEMPLATE=\'exec /system/bin/timeout -s KILL {guest} /system/bin/cmd activity stack remove {task}\'\n\ndef need(ok,reason):\n    if not ok:raise ValueError(reason)\n\ndef positive(value,maximum=2**31-1):\n    return type(value)is int and 0<value<=maximum\n\ndef command(proof,deadline,*,clock=time.monotonic):\n    """Return a fixed string for official SDK root_exec(command, timeout=...).\n\n    The caller validates two identical full current proofs, retains native\n    ownership, checks the row and deadline, durably claims this task purpose,\n    then recomputes this bounded command immediately before its sole SDK call.\n    For STOPPED_SCHEMA the caller instead proves actual native stopped row, unit/cgroup and old PID generation drain. This formatter never asserts a worker pre-round boundary and does not replace either physical admission.\n    """\n    need(type(proof)is dict and proof.get(\'schema\')in(SCHEMA,STOPPED_SCHEMA),\'orphan_remove_proof_invalid\')\n    target=proof.get(\'target\');apk=proof.get(\'apk\');task=proof.get(\'task\')\n    need(type(target)is dict and set(target)=={\'device_id\',\'run_id\',\'container_id\'}\n         and positive(target.get(\'device_id\'))\n         and type(target.get(\'run_id\'))is str and re.fullmatch(\'[a-f0-9]{32}\',target[\'run_id\'])\n         and type(target.get(\'container_id\'))is str and re.fullmatch(\'[a-f0-9]{64}\',target[\'container_id\']),\n         \'orphan_remove_target_invalid\')\n    need(type(apk)is dict and type(task)is dict and set(task)==TASK_KEYS\n         and type(proof.get(\'request\'))is dict and bool(proof[\'request\']), \'orphan_remove_proof_invalid\')\n    package=apk.get(\'package\');path=apk.get(\'path\')\n    need(type(package)is str and len(package)<=255 and PACKAGE.fullmatch(package)\n         and type(apk.get(\'user\'))is int and apk[\'user\']==0\n         and positive(apk.get(\'uid\'))and apk[\'uid\']>=10000\n         and type(apk.get(\'sha256\'))is str and re.fullmatch(\'[a-f0-9]{64}\',apk[\'sha256\'])\n         and positive(apk.get(\'size\'),2**63-1)\n         and type(apk.get(\'version\'))is int and 0<=apk[\'version\']<=2**63-1\n         and type(path)is str and len(path)<=4096\n         and re.fullmatch(r\'/data/app/[A-Za-z0-9._+=~/-]+/base\\.apk\',path)\n         and \'..\'not in path and all(path.split(\'/\')[1:]), \'orphan_remove_apk_invalid\')\n    component=task.get(\'base_component\')\n    need(positive(task.get(\'task_id\'))and type(task.get(\'root_task_id\'))is int\n         and task[\'root_task_id\']==task[\'task_id\']and task.get(\'leaf\')is True\n         and type(task.get(\'user\'))is int and task[\'user\']==0\n         and type(task.get(\'effective_uid\'))is int and task[\'effective_uid\']==apk[\'uid\']\n         and type(component)is str and len(component)<=1024\n         and component.startswith(package+\'/\')\n         and re.fullmatch(r\'[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*)+/[A-Za-z_.$][A-Za-z0-9_.$]*\',component)\n         and type(task.get(\'only_activity_record\'))is str\n         and re.fullmatch(\'[a-fA-F0-9]{1,32}\',task[\'only_activity_record\']), \'orphan_remove_task_invalid\')\n    request=proof[\'request\'];requester=request.get(\'requester\')\n    need(request.get(\'schema\')==\'dev.xenoid.owned-orphan-permission-request/v1\'\n         and type(request.get(\'user\'))is int and request[\'user\']==0\n         and type(request.get(\'display_id\'))is int and request[\'display_id\']==0\n         and type(request.get(\'task_id\'))is int and request[\'task_id\']==task[\'task_id\']\n         and type(request.get(\'activity_record\'))is str and request[\'activity_record\']==task[\'only_activity_record\']\n         and type(requester)is dict and type(requester.get(\'uid\'))is int and requester[\'uid\']==apk[\'uid\']\n         and type(requester.get(\'package\'))is str and requester[\'package\']==package\n         and type(requester.get(\'main_component\'))is str and requester[\'main_component\']==component,\n         \'orphan_remove_request_binding_invalid\')\n    need(type(deadline)in(int,float)and math.isfinite(deadline),\'orphan_remove_deadline_invalid\')\n    now=clock();need(type(now)in(int,float)and math.isfinite(now)and now>=0,\'orphan_remove_deadline_invalid\')\n    server=min(10,math.floor(deadline-now)-1)\n    need(server>=3,\'orphan_remove_deadline_invalid\')\n    guest=server-2;value=TEMPLATE.format(guest=guest,task=task[\'task_id\'])\n    return {\'command\':value,\'timeout\':server,\'guest_timeout\':guest,\'task_id\':task[\'task_id\'],\n            \'script_sha256\':hashlib.sha256(value.encode()).hexdigest()}\n'
ORPHAN_TASK_COMMAND_SHA='c24fe348bed920945041fe0d3c90ca94122513a59cd0b8d9f59810a43722a32a'
ORPHAN_MAX_SECONDS=30
ORPHAN_NATIVE_CLIENT_SHA='6a28d51b5cdb8acd8dd7692bb2c6a6dc902d7f36458810c962d6ef201940b259'


def orphan_task_module():
    need(type(ORPHAN_TASK_CONTRACT_SOURCE)is bytes and hashlib.sha256(ORPHAN_TASK_CONTRACT_SOURCE).hexdigest()==ORPHAN_TASK_CONTRACT_SHA,'orphan_task_contract_unbound')
    result=types.ModuleType('frozen_orphan_leaf_task_contract')
    exec(compile(ORPHAN_TASK_CONTRACT_SOURCE,'<frozen-orphan-leaf-task-contract>','exec'),result.__dict__)
    return result


def orphan_task_command_module():
    need(type(ORPHAN_TASK_COMMAND_SOURCE)is bytes and hashlib.sha256(ORPHAN_TASK_COMMAND_SOURCE).hexdigest()==ORPHAN_TASK_COMMAND_SHA,'orphan_task_command_unbound')
    result=types.ModuleType('frozen_orphan_leaf_task_command')
    exec(compile(ORPHAN_TASK_COMMAND_SOURCE,'<frozen-orphan-leaf-task-command>','exec'),result.__dict__)
    return result


def orphan_native_client_source():
    path=Path('/opt/xenoid-fleet/upstream/src/xenoid/daemon_client.py')
    parents=[]
    for value in (path.parent.parent.parent.parent,path.parent.parent.parent,path.parent.parent,path.parent):
        st=value.lstat();need(stat.S_ISDIR(st.st_mode)and st.st_uid==0 and not st.st_mode&0o022,'orphan_client_parent_untrusted')
        parents.append((value,st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid))
    before=path.lstat();need(stat.S_ISREG(before.st_mode)and before.st_uid==0 and before.st_nlink==1
        and stat.S_IMODE(before.st_mode)==0o644 and before.st_size==87796,'orphan_native_client_untrusted')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb')as stream:
        opened=os.fstat(stream.fileno());value=stream.read(131073);after=os.fstat(stream.fileno())
    stamp=lambda st:(st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    need(stamp(before)==stamp(opened)==stamp(after)==stamp(path.lstat())and len(value)==87796
        and hashlib.sha256(value).hexdigest()==ORPHAN_NATIVE_CLIENT_SHA,'orphan_native_client_changed')
    for value,device,inode,mode,uid,gid in parents:
        st=value.lstat();need((st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid)==(device,inode,mode,uid,gid),'orphan_client_parent_changed')
    return {'sha256':ORPHAN_NATIVE_CLIENT_SHA,'bytes':len(value)if type(value)is bytes else 87796,
            'device':before.st_dev,'inode':before.st_ino,'mtime_ns':before.st_mtime_ns,'ctime_ns':before.st_ctime_ns}


def orphan_no_input_focus(text,request):
    sections=re.split(r'(?m)^Input Dispatcher State:[ \t]*$',text)
    need(len(sections)==2,'orphan_current_input_unproved');live=sections[1]
    boundary=re.search(r'(?m)^\S',live)
    if boundary:live=live[:boundary.start()]
    for name,value in (('DispatchEnabled','true'),('DispatchFrozen','false'),('FocusedDisplayId','0')):
        need(re.findall(r'(?m)^[ \t]*'+name+r':[ \t]*(\S+)[ \t]*$',live)==[value],'orphan_current_input_unproved')
    need(re.findall(r'(?m)^[ \t]*FocusedWindows:[ \t]*(.*?)[ \t]*$',live)==['<none>'],'orphan_current_input_not_absent')
    apps=re.split(r'(?m)^[ \t]*FocusedApplications:[ \t]*$',live)
    need(len(apps)==2,'orphan_current_input_unproved');region=apps[1].split('FocusedWindows:',1)[0]
    names=re.findall(r"displayId=0, name='([^']+)'",region)
    need(len(names)==1,'orphan_current_input_unproved')
    expected=r'ActivityRecord\{'+re.escape(request['activity_record'])+r' u0 ([\w.$]+/[\w.$]+) t'+str(request['task_id'])+r'\}'
    hit=re.fullmatch(expected,names[0]);contract=orphan_contract_module()
    need(hit is not None and contract.component(hit[1])==contract.NOTICE_COMPONENT,'orphan_current_input_changed')
    return {'focused_application_record':request['activity_record'],'task_id':request['task_id'],
        'focused_window_absent':True,'scope':'unroutable_focus_diagnostic_only_not_Back_or_input_authority'}


def orphan_task_key(proof):
    # Shared with the stopped-field actor; run/source/events are not a retry key.
    return digest({'purpose':'remove_exact_orphan_assigned_leaf_task','container_id':proof['target']['container_id'],
        'epoch':proof['runtime_epoch'],'apk_sha256':proof['apk']['sha256'],'assigned_uid':proof['apk']['uid'],
        'permission_owner':proof['absence']['permission_owner'],'task':proof['task'],
        'activity_record':proof['request']['activity_record'],'window_token':proof['request']['window_token'],
        'result_to':proof['request']['result_to']})


def orphan_claim_generation(proof):
    # Validate stored/current structural identities without executing anything.
    orphan_task_command_module().command(proof,100,clock=lambda:90)
    request=proof['request'];owner=proof['absence']['permission_owner'];result=request['result_to']
    need(type(proof.get('runtime_epoch'))is str and re.fullmatch('[a-f0-9]{64}',proof['runtime_epoch'])
        and type(owner)is dict and set(owner)=={'pid','uid','start_ticks'}
        and all(type(owner[k])is int and owner[k]>0 for k in owner)
        and type(request['permission_process']['pid'])is int and type(request['permission_process']['uid'])is int
        and owner['pid']==request['permission_process']['pid']and owner['uid']==request['permission_process']['uid']
        and type(request['requester'])is dict and set(request['requester'])=={'package','uid','main_component'}
        and type(request['activity_record'])is str and re.fullmatch('[a-fA-F0-9]{1,32}',request['activity_record'])
        and type(request['window_token'])is str and re.fullmatch('[a-fA-F0-9]{1,32}',request['window_token'])
        and type(result)is dict and set(result)=={'record','main_component','task_id','finished','result_who','request_code_field'}
        and type(result['record'])is str and re.fullmatch('[a-fA-F0-9]{1,32}',result['record'])
        and result['main_component']==request['requester']['main_component']
        and type(result['task_id'])is int and result['task_id']==-1 and result['finished']is True
        and result['result_who']=='@android:requestPermissions:'
        and type(result['request_code_field'])is int and 0<=result['request_code_field']<2**31,
        'orphan_claim_generation_unproved')
    return {'container_id':proof['target']['container_id'],'runtime_epoch':proof['runtime_epoch'],
        'apk_sha256':proof['apk']['sha256'],'assigned_uid':proof['apk']['uid'],
        'permission_owner':owner,'task':proof['task'],'activity_record':request['activity_record'],
        'requester':request['requester'],'result_to':result}


def prior_orphan_claim(claims,proof,deadline):
    # A recreated window does not create another attempt for the same task.
    wanted=encoded(orphan_claim_generation(proof));folder=claims.folder
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);found=False;total=0;observed={}
    def stamp(s):return(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    def left():need(time.monotonic()<deadline,'orphan_claim_scan_deadline')
    def names():
        left();entries=[]
        with os.scandir(fd)as stream:
            for entry in stream:
                left();entries.append(entry.name);need(len(entries)<=8192,'orphan_claim_scan_limited')
        return sorted(n for n in entries if re.fullmatch(r'\.orphan-leaf-task-remove-[a-f0-9]{64}\.json',n))
    try:
        directory=os.fstat(fd)
        need((directory.st_dev,directory.st_ino)==claims.identity and directory.st_uid==claims.owner_uid
            and not directory.st_mode&0o022,'orphan_claim_directory_changed')
        selected=names();need(len(selected)<=64,'orphan_claim_scan_limited')
        for name in selected:
            left();before=os.stat(name,dir_fd=fd,follow_symlinks=False)
            need(stat.S_ISREG(before.st_mode)and before.st_uid==claims.owner_uid and before.st_nlink==1
                and stat.S_IMODE(before.st_mode)==0o600 and 0<before.st_size<=131072,'orphan_claim_untrusted')
            stream=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(stream,'rb')as f:
                opened=os.fstat(f.fileno());raw=f.read(131073);after=os.fstat(f.fileno())
            left();total+=len(raw);need(total<=8*1024*1024 and len(raw)==before.st_size
                and stamp(before)==stamp(opened)==stamp(after)==stamp(os.stat(name,dir_fd=fd,follow_symlinks=False)),
                'orphan_claim_changed')
            observed[name]=stamp(after)
            value=json.loads(raw);need(type(value)is dict and value.get('schema')=='dev.xenoid.orphan-leaf-task-remove-intent/v1'
                and value.get('purpose')=='remove_exact_orphan_assigned_leaf_task'and value.get('permission_grant_authorized')is False
                and type(value.get('script_sha256'))is str and re.fullmatch('[a-f0-9]{64}',value['script_sha256']),
                'orphan_claim_intent_unproved')
            stored=value['proof'];need(name=='.orphan-leaf-task-remove-'+orphan_task_key(stored)+'.json','orphan_claim_key_changed')
            found=encoded(orphan_claim_generation(stored))==wanted or found
        left();after=folder.lstat();need(selected==names()and(after.st_dev,after.st_ino)==claims.identity
            and stat.S_ISDIR(after.st_mode)and after.st_uid==claims.owner_uid and not after.st_mode&0o022,
            'orphan_claim_directory_changed')
        for name,value in observed.items():
            left();need(stamp(os.stat(name,dir_fd=fd,follow_symlinks=False))==value,'orphan_claim_changed')
        return found
    except (OSError,ValueError,KeyError,TypeError,UnicodeError,RecursionError)as error:
        raise RuntimeError('orphan_claim_scan_unknown')from error
    finally:os.close(fd)


def orphan_task_removed(proof,recents,activities,windows):
    if not(all(type(v)is str and v for v in(recents,activities,windows))
        and recents.startswith('ACTIVITY MANAGER RECENT TASKS')and activities.startswith('ACTIVITY MANAGER ACTIVITIES')
        and('WINDOW MANAGER WINDOWS'in windows or re.search(r'(?m)^\s*Window #\d+ Window\{',windows))):return False
    task=str(proof['task']['task_id']);activity=re.escape(proof['request']['activity_record']);window=re.escape(proof['request']['window_token'])
    return not(re.search(r'(?:#|\btaskId=|\brootTaskId=|\bid=)'+task+r'\b',recents+'\n'+activities)
        or re.search(r'ActivityRecord\{'+activity+r'\b',activities)or re.search(r'Window\{'+window+r'\b',windows))


def orphan_response_acknowledged(reply):
    # Exact6a passes the authenticated HTTP200 dict through. This recognizes
    # only a response/request ACK, never task absence or shell completion.
    if not(type(reply)is dict and reply.get('ok')is True
           and type(reply.get('stdout'))is str and reply['stdout']==''):return False
    if any(key in reply for key in('error','errorCode','error_code','proxyError')):return False
    for key in('exit','exitCode'):
        if key in reply and not(type(reply[key])is int and reply[key]==0):return False
    if 'stderr'in reply and not(type(reply['stderr'])is str and reply['stderr']==''):return False
    if 'httpStatus'in reply and not(type(reply['httpStatus'])is int and reply['httpStatus']==200):return False
    return True


def _orphan_permission_stage(h,broker,folder,number,config,iteration,*,clock=time.monotonic,
                             current_check=current,recovery_end=None,claims_factory=OrphanClaims):
    deadline=min(clock()+ORPHAN_MAX_SECONDS,recovery_end if recovery_end is not None else float('inf'))
    result=None;claim=None;last_target_at=None
    def check():current_check(folder,config,broker,deadline,iteration)
    try:
        gate=ORPHAN_RELEASE_GATE
        need(type(gate)is dict and set(gate)=={'schema','field_outcome_sha256','field_outcome_canonical_sha256'}
            and gate['schema']=='dev.xenoid.orphan-task-mechanism-release/v1'
            and all(type(gate[k])is str and re.fullmatch('[a-f0-9]{64}',gate[k])for k in('field_outcome_sha256','field_outcome_canonical_sha256')),
            'orphan_task_release_unbound')
        need(getattr(broker,'_ui_reader',None)is None,'orphan_existing_reader')
        request_contract=orphan_contract_module();task_contract=orphan_task_module();commands=orphan_task_command_module()
        with broker.owned_manager(deadline=deadline)as manager:
            reader=orphan_read_broker(broker)
            def proof():
                nonlocal last_target_at
                begin=clock();last_target_at=begin;check();display=read(reader,manager,['dumpsys','window','displays'],deadline)
                focus=h.foreground_window(display,0)
                if not focus or focus[1]!='0'or focus[2]!='com.android.permissioncontroller':return None
                if request_contract.component(focus[2]+'/'+focus[3])!=request_contract.NOTICE_COMPONENT:return None
                package=resolve_package(h,reader,manager,deadline,config)
                identity=apk(reader,manager,deadline,config,h,package=package)
                main=orphan_main_component(reader,manager,deadline,identity)
                activities=read(reader,manager,['dumpsys','activity','-a','activities'],deadline)
                request=request_contract.parse_request(display,activities,package,identity['uid'],main)
                if request is None:return None
                recents=read(reader,manager,['dumpsys','activity','recents'],deadline)
                info=read(reader,manager,['cmd','package','resolve-activity','--user','0',
                    '-a','android.intent.action.MAIN','-c','android.intent.category.LAUNCHER',package],deadline)
                identity={**identity,'main_component':main}
                task=task_contract.owned_leaf_task(recents,info,activities,display,identity)
                if task is None:return None
                need(encoded(task['request'])==encoded(request),'orphan_task_request_changed')
                guest=guest_record(broker,manager,deadline)
                try:absent=orphan_absence(guest,identity,request['permission_process'],deadline)
                except RuntimeError as error:
                    if str(error)=='orphan_assigned_process_present':return None
                    raise
                platform=producer(broker,manager,deadline)
                need(platform['init_pid']==guest['init_pid']and platform['init_start_ticks']==guest['init_start_ticks'],'orphan_platform_generation_changed')
                native_client=orphan_native_client_source()
                epoch=manager._userspace_runtime_epoch(deadline=deadline)
                need(type(epoch)is str and re.fullmatch('[a-f0-9]{64}',epoch),'orphan_epoch_unproved')
                failed=predecessor_before_round(history(folder,config,deadline),iteration,config['interval'])
                drain={**worker_drain(deadline),**no_reader(guest,deadline)}
                routing=read(reader,manager,['dumpsys','input'],deadline)
                diagnostic=orphan_no_input_focus(routing,request)
                check();need(clock()-begin<=10 and clock()<deadline,'orphan_proof_stale')
                return {'schema':'dev.xenoid.worker-orphan-leaf-task-current-proof/v1',
                    'target':{'device_id':number,'run_id':config['run_id'],'container_id':broker.container_id},
                    'configuration_sha256':digest(config),'assignment':dict(config['assigned_apk']),
                    'apk':identity,'main_component':main,'runtime_epoch':epoch,'guest':guest,
                    'request':request,'task':task['task'],'absence':absent,'drain':drain,'failed_predecessor':failed,
                    'platform':platform,'platform_sha256':digest(platform),'native_client':native_client,
                    'no_input_focus':diagnostic,'release_gate_sha256':digest(RELEASE_GATE),
                    'orphan_release_gate_sha256':digest(gate)}
            first=proof()
            if first is None:return {'schema':SCHEMA,'status':'not_applicable','input_sent':False,'stage':'orphan_leaf_task'}
            second=proof();need(second is not None and encoded(second)==encoded(first),'orphan_current_proof_changed')
            key=orphan_task_key(first)
            claims=claims_factory(folder)
            if claims.exists(key)or prior_orphan_claim(claims,first,deadline):return {'schema':SCHEMA,'status':'already_consumed','stage':'orphan_leaf_task','input_sent':False}
            late=proof();need(late is not None and encoded(late)==encoded(first),'orphan_late_proof_changed')
            plan=commands.command(late,deadline,clock=clock)
            if claims.exists(key)or prior_orphan_claim(claims,late,deadline):return {'schema':SCHEMA,'status':'already_consumed','stage':'orphan_leaf_task','input_sent':False}
            check()
            need(deadline-clock()>4 and clock()-last_target_at<=10,'orphan_dispatch_budget_or_stale')
            intent={'schema':'dev.xenoid.orphan-leaf-task-remove-intent/v1',
                    'purpose':'remove_exact_orphan_assigned_leaf_task','proof':late,
                    'permission_grant_authorized':False,'script_sha256':plan['script_sha256']}
            result={'schema':SCHEMA,'stage':'orphan_leaf_task','status':'unconfirmed','input_sent':False,
                    'ui_input_sent':False,'claim_consumed':None,'dispatch_attempted':False,
                    'transport_acknowledged':None,'command_exit_proved':False,'permission_grant_authorized':False}
            claim=claims.consume(key,intent)
            if claim is None:return {'schema':SCHEMA,'status':'already_consumed','stage':'orphan_leaf_task','input_sent':False}
            result.update(claim=claim,claim_consumed=True)
            need(clock()<deadline,'orphan_deadline');actual=commands.command(late,deadline,clock=clock)
            need(clock()-last_target_at<=10,'orphan_task_stale_after_claim')
            need(actual['task_id']==plan['task_id']and actual['timeout']<=plan['timeout']
                and actual['guest_timeout']<=plan['guest_timeout'],'orphan_dispatch_plan_changed')
            result.update(actual_command_sha256=actual['script_sha256'],input_sent=None,dispatch_attempted=True)
            answer=manager.daemon_client(timeout=actual['timeout']).root_exec(actual['command'],timeout=actual['timeout'])
            need(type(answer)is dict,'orphan_task_reply_unproved')
            if orphan_response_acknowledged(answer):
                result.update(status='orphan_task_remove_sent',input_sent=True,transport_acknowledged=True,
                    command_exit_proved=any(key in answer for key in('exit','exitCode')))
                # This known request response permits RO checks only. Android's
                # remove handler can exit0 without removing a task; even a
                # proved shell exit is not the removal postcondition.
                recents=read(reader,manager,['dumpsys','activity','recents'],deadline)
                activities=read(reader,manager,['dumpsys','activity','-a','activities'],deadline)
                windows=read(reader,manager,['dumpsys','window','windows'],deadline)
                gone=orphan_task_removed(late,recents,activities,windows)
                if gone is True:result.update(status='orphan_task_removed',old_task_activity_window_absent=True)
                else:result['postcondition']='old_task_activity_window_absence_unproved'
            return result
    except Exception as error:
        if isinstance(error,getattr(h,'RuntimeIdentityError',())):raise
        why=str(error);why=why if re.fullmatch('[a-z0-9_]{1,120}',why)else'orphan_task_proof_unavailable'
        if result is None:result={'schema':SCHEMA,'stage':'orphan_leaf_task','status':'blocked','input_sent':False,'claim':claim}
        if result.get('transport_acknowledged')is True:result['post_ack_error']=why
        else:result['reason']=why
        return result
    finally:
        if claim is not None and result is not None:
            try:claims.result(claim,result)
            except Exception:result['result_record_error']='orphan_result_record_unconfirmed'
