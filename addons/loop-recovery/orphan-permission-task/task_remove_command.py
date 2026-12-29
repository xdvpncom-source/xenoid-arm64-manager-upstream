"""Pure command formatter for one freshly proved owned orphan leaf task.

No executor, I/O, claims or import side effects. An exit-zero SDK reply is only
a request acknowledgement; the caller must separately prove task/window absence.
"""
import hashlib
import math
import re
import time

SCHEMA='dev.xenoid.worker-orphan-leaf-task-current-proof/v1'
STOPPED_SCHEMA='dev.xenoid.stopped-orphan-leaf-task-current-proof/v1'
TASK_KEYS={'task_id','root_task_id','leaf','user','effective_uid','base_component','only_activity_record'}
PACKAGE=re.compile(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+')
TEMPLATE='exec /system/bin/timeout -s KILL {guest} /system/bin/cmd activity stack remove {task}'

def need(ok,reason):
    if not ok:raise ValueError(reason)

def positive(value,maximum=2**31-1):
    return type(value)is int and 0<value<=maximum

def command(proof,deadline,*,clock=time.monotonic):
    """Return a fixed string for official SDK root_exec(command, timeout=...).

    The caller validates two identical full current proofs, retains native
    ownership, checks the row and deadline, durably claims this task purpose,
    then recomputes this bounded command immediately before its sole SDK call.
    For STOPPED_SCHEMA the caller instead proves actual native stopped row, unit/cgroup and old PID generation drain. This formatter never asserts a worker pre-round boundary and does not replace either physical admission.
    """
    need(type(proof)is dict and proof.get('schema')in(SCHEMA,STOPPED_SCHEMA),'orphan_remove_proof_invalid')
    target=proof.get('target');apk=proof.get('apk');task=proof.get('task')
    need(type(target)is dict and set(target)=={'device_id','run_id','container_id'}
         and positive(target.get('device_id'))
         and type(target.get('run_id'))is str and re.fullmatch('[a-f0-9]{32}',target['run_id'])
         and type(target.get('container_id'))is str and re.fullmatch('[a-f0-9]{64}',target['container_id']),
         'orphan_remove_target_invalid')
    need(type(apk)is dict and type(task)is dict and set(task)==TASK_KEYS
         and type(proof.get('request'))is dict and bool(proof['request']), 'orphan_remove_proof_invalid')
    package=apk.get('package');path=apk.get('path')
    need(type(package)is str and len(package)<=255 and PACKAGE.fullmatch(package)
         and type(apk.get('user'))is int and apk['user']==0
         and positive(apk.get('uid'))and apk['uid']>=10000
         and type(apk.get('sha256'))is str and re.fullmatch('[a-f0-9]{64}',apk['sha256'])
         and positive(apk.get('size'),2**63-1)
         and type(apk.get('version'))is int and 0<=apk['version']<=2**63-1
         and type(path)is str and len(path)<=4096
         and re.fullmatch(r'/data/app/[A-Za-z0-9._+=~/-]+/base\.apk',path)
         and '..'not in path and all(path.split('/')[1:]), 'orphan_remove_apk_invalid')
    component=task.get('base_component')
    need(positive(task.get('task_id'))and type(task.get('root_task_id'))is int
         and task['root_task_id']==task['task_id']and task.get('leaf')is True
         and type(task.get('user'))is int and task['user']==0
         and type(task.get('effective_uid'))is int and task['effective_uid']==apk['uid']
         and type(component)is str and len(component)<=1024
         and component.startswith(package+'/')
         and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+/[A-Za-z_.$][A-Za-z0-9_.$]*',component)
         and type(task.get('only_activity_record'))is str
         and re.fullmatch('[a-fA-F0-9]{1,32}',task['only_activity_record']), 'orphan_remove_task_invalid')
    request=proof['request'];requester=request.get('requester')
    need(request.get('schema')=='dev.xenoid.owned-orphan-permission-request/v1'
         and type(request.get('user'))is int and request['user']==0
         and type(request.get('display_id'))is int and request['display_id']==0
         and type(request.get('task_id'))is int and request['task_id']==task['task_id']
         and type(request.get('activity_record'))is str and request['activity_record']==task['only_activity_record']
         and type(requester)is dict and type(requester.get('uid'))is int and requester['uid']==apk['uid']
         and type(requester.get('package'))is str and requester['package']==package
         and type(requester.get('main_component'))is str and requester['main_component']==component,
         'orphan_remove_request_binding_invalid')
    need(type(deadline)in(int,float)and math.isfinite(deadline),'orphan_remove_deadline_invalid')
    now=clock();need(type(now)in(int,float)and math.isfinite(now)and now>=0,'orphan_remove_deadline_invalid')
    server=min(10,math.floor(deadline-now)-1)
    need(server>=3,'orphan_remove_deadline_invalid')
    guest=server-2;value=TEMPLATE.format(guest=guest,task=task['task_id'])
    return {'command':value,'timeout':server,'guest_timeout':guest,'task_id':task['task_id'],
            'script_sha256':hashlib.sha256(value.encode()).hexdigest()}
