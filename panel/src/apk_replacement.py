"""Stop only a proven superseded APK after a successful replacement install."""
import json

from remote import RemoteError


REMOTE = r'''
import json,re,shlex,sys,time
from pathlib import Path

def require(value, reason):
    if not value:
        raise ValueError(reason)

def command(manager, text):
    answer=manager.daemon_client(timeout=30).root_exec(text)
    require(isinstance(answer,dict) and answer.get('ok') is True and isinstance(answer.get('stdout'),str),
            'superseded_apk_root_command_failed')
    return answer['stdout'].strip()

def owned(manager, expected):
    require(manager.context.instance_id==expected['instance_id'] and
            manager.context.resource_tag==expected['resource_tag'], 'superseded_apk_identity_changed')
    value,_=manager._owned_container_record(timeout=5)
    require(value and value.get('Id')==expected['container_id'] and value.get('State',{}).get('Running') is True,
            'superseded_apk_container_changed')
    pid=value['State'].get('Pid')
    require(type(pid)is int and pid>0, 'superseded_apk_pid_invalid')
    return value['Id'],pid,value.get('Image')

def package_for(manager, user, apk):
    require(type(apk.get('size'))is int and apk['size']>0 and
            re.fullmatch('[0-9a-f]{64}',str(apk.get('sha256',''))), 'superseded_apk_digest_invalid')
    listing=command(manager, 'pm list packages -f --user '+str(user))
    paths={}
    for line in listing.splitlines():
        match=re.fullmatch(r'package:(/data/app/[^\s\x00]+\.apk)=([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)',line)
        if match:
            require(match[1] not in paths, 'superseded_apk_path_ambiguous')
            paths[match[1]]=match[2]
    matches=[]
    # Keep each official root request below rootd's existing command limit.
    groups=[];group=[];length=0
    for path in paths:
        size=len(shlex.quote(path))+1
        require(size<2500, 'superseded_apk_path_too_long')
        if length+size>2500:
            groups.append(group);group=[];length=0
        group.append(path);length+=size
    if group:groups.append(group)
    for group in groups:
        text=('for p in '+ ' '.join(shlex.quote(p) for p in group)+'; do '
              '[ "$(stat -c %s "$p" 2>/dev/null)" = '+str(apk['size'])+' ] || continue; '
              's=$(sha256sum "$p" 2>/dev/null) || continue; '
              '[ "${s%% *}" = '+apk['sha256']+' ] && printf "%s\\n" "$p"; done; :')
        matches.extend(command(manager,text).splitlines())
    require(all(path in paths for path in matches) and len(matches)==len(set(matches)),
            'superseded_apk_scan_invalid')
    require(len(matches)<=1, 'superseded_apk_package_ambiguous')
    return paths[matches[0]] if matches else None

def package_uid(manager, user, package):
    text=command(manager,'pm list packages -U --user '+str(user))
    rows=[(m[1],int(m[2])) for line in text.splitlines()
          if (m:=re.fullmatch(r'package:([A-Za-z_][A-Za-z0-9_.]*) uid:(\d+)',line))]
    values=[uid for name,uid in rows if name==package]
    require(len(values)==1 and values[0]>=10000, 'superseded_apk_uid_unverified')
    require(sum(uid==values[0] for _,uid in rows)==1, 'superseded_apk_shared_uid')
    return values[0]

def uid_processes(manager, uid):
    text=command(manager, 'for p in /proc/[0-9]*/status; do '
                 r'u=$(sed -n "s/^Uid:[[:space:]]*\([0-9]*\).*/\1/p" "$p" 2>/dev/null); '
                 '[ "$u" = '+str(uid)+' ] && printf "%s\\n" "${p%/status}"; done; :')
    require(all(re.fullmatch(r'/proc/[1-9][0-9]*',line) for line in text.splitlines()),
            'superseded_apk_process_read_invalid')
    return text.splitlines()

def perform(manager, request):
    expected=request['binding'];old=request['previous_apk'];new=request['new_apk']
    with manager.instance_operation_lock(timeout_seconds=30):
        before=owned(manager,expected)
        require(not any((manager.context.state_root/name).exists() for name in
            ('device-regenerate-v3.json','device-regenerate-v2.json','device-regenerate.json','convergence-v1.json')),
            'superseded_apk_regeneration_pending')
        text=command(manager,'am get-current-user')
        require(re.fullmatch(r'0|[1-9][0-9]*',text), 'superseded_apk_user_unverified')
        user=int(text)
        if request['action']=='prepare':
            package=package_for(manager,user,old)
            require(owned(manager,expected)==before,'superseded_apk_runtime_changed')
            return {'ok':True,'binding':expected,'user':user,'previous_package':package}
        require(request['action']=='retire','superseded_apk_action_invalid')
        proof=request['proof']
        require(proof.get('ok') is True and proof.get('binding')==expected and proof.get('user')==user,
                'superseded_apk_preparation_changed')
        target=package_for(manager,user,new)
        require(target is not None,'replacement_apk_not_verified')
        package=proof.get('previous_package')
        if package is None:
            require(package_for(manager,user,old) is None,'superseded_apk_appeared')
            reason='previous_apk_absent'
        elif package==target:
            reason='same_package'
        else:
            require(package_for(manager,user,old)==package,'superseded_apk_package_changed')
            uid=package_uid(manager,user,package)
            require(uid!=package_uid(manager,user,target),'superseded_apk_shared_uid')
            require(owned(manager,expected)==before,'superseded_apk_runtime_changed')
            command(manager,'am force-stop --user '+str(user)+' '+shlex.quote(package))
            deadline=time.monotonic()+5
            while uid_processes(manager,uid):
                require(time.monotonic()<deadline,'superseded_apk_processes_remain')
                time.sleep(.2)
            reason='stopped'
        require(owned(manager,expected)==before,'superseded_apk_runtime_changed')
        return {'ok':True,'binding':expected,'user':user,'previous_package':package,
                'new_package':target,'result':reason,'data_cleared':False,'apk_removed':False}

def main(request):
    sys.path.insert(0,'/opt/xenoid-fleet/panel-scripts')
    import script_host as host
    host.adopt_native_environment()
    sys.path.insert(0,str(host.UPSTREAM/'src'))
    from xenoid.config import resolve_instance
    from xenoid.backend import RuntimeManager
    context,cfg,lease=resolve_instance('phone-'+str(request['device_id']),project_root=host.UPSTREAM,migrate_legacy=False)
    return perform(RuntimeManager(context,cfg,lease),request)

if __name__=='__main__':
    try:answer=main(json.load(sys.stdin))
    except Exception as error:
        answer={'ok':False,'error':str(error) if re.fullmatch('[a-z_]{1,96}',str(error)) else 'superseded_apk_operation_failed'}
    print(json.dumps(answer,separators=(',',':')))
'''


def replace_step(ssh, device_id, binding, previous_apk, new_apk, *, proof=None):
    request = {"action": "prepare" if proof is None else "retire", "device_id": device_id,
               "binding": {key: binding[key] for key in ("instance_id", "resource_tag", "container_id")},
               "previous_apk": previous_apk, "new_apk": new_apk}
    if proof is not None:
        request["proof"] = proof
    result = ssh.root(["python3", "-B", "-c", REMOTE], stdin=json.dumps(request).encode(), timeout=90, capture=32768)
    try:
        answer = json.loads(result.stdout)
    except (ValueError, TypeError):
        raise RemoteError("Superseded APK verification returned invalid data") from None
    if result.code or not isinstance(answer, dict) or answer.get("ok") is not True:
        code = answer.get("error") if isinstance(answer, dict) else None
        raise RemoteError("Superseded APK cleanup is pending" + (": " + code if isinstance(code, str) else ""))
    if answer.get("binding") != request["binding"]:
        raise RemoteError("Superseded APK verification changed device binding")
    if proof is not None and (answer.get("result") not in {"stopped", "same_package", "previous_apk_absent"}
                              or answer.get("data_cleared") is not False or answer.get("apk_removed") is not False):
        raise RemoteError("Superseded APK stop was not verified")
    return answer
