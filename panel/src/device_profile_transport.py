"""Read native profile JSON from pinned registered devices, without applying it."""

import json


# Kept separate from jobs to allow inventory and script reconciliation to share
# one bounded batch reader without a circular dependency.
PROFILE_READ = r'''
import hashlib,json,os,re,stat,subprocess,sys
from datetime import datetime,timezone
from pathlib import Path
sys.dont_write_bytecode=True
sys.path.insert(0,'/opt/xenoid-fleet/panel-scripts')
import script_host as host
host.adopt_native_environment()
sys.path.insert(0,str(host.UPSTREAM/'src'));os.chdir(host.UPSTREAM)
from xenoid.config import resolve_instance
from xenoid.backend import RuntimeManager
try:
 from qa_profile_runtime import load_applied
except ImportError:
 load_applied=None

def stamp():return datetime.now(timezone.utc).isoformat()
def canonical(value):return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')
def safe_read(path):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,'rb')as stream:
  info=os.fstat(stream.fileno())
  if not stat.S_ISREG(info.st_mode) or info.st_size>262144:raise ValueError('native_profile_file_invalid')
  data=stream.read(262145)
 if len(data)>262144:raise ValueError('native_profile_file_invalid')
 value=json.loads(data)
 if not isinstance(value,dict)or value.get('schema')!='dev.xenoid.fingerprint/v1':raise ValueError('native_profile_schema_invalid')
 return value
def metrics(manager,cid):
 result=subprocess.run([*manager.docker_base_cmd(),'exec',cid,'sh','-c',"wm size; wm density; printf '\\nXENOID_PROFILE_PERIOD\\n'; dumpsys SurfaceFlinger --latency | head -n 1"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8,env=manager.docker_env())
 if result.returncode:return {}
 text=result.stdout.decode(errors='replace');out={}
 for name,pattern in [('physical_size',r'Physical size:\s*(\d+)x(\d+)'),('size',r'Override size:\s*(\d+)x(\d+)'),('physical_density',r'Physical density:\s*(\d+)'),('density',r'Override density:\s*(\d+)')]:
  found=re.search(pattern,text)
  if found:out[name]=list(map(int,found.groups()))if len(found.groups())>1 else int(found[1])
 if 'size'not in out and 'physical_size'in out:out['size']=out['physical_size']
 if 'density'not in out and 'physical_density'in out:out['density']=out['physical_density']
 period=re.search(r'(?m)^XENOID_PROFILE_PERIOD\s*\n\s*(\d+)\s*$',text)
 if period and int(period[1])>0:
  out['period_ns']=int(period[1]);out['fps']=round(1000000000/out['period_ns'])
 return out
def one(expected):
 number=expected['device_id'];context,cfg,lease=resolve_instance('phone-'+str(number),project_root=host.UPSTREAM,migrate_legacy=False)
 if context.instance_id!=expected['instance_id']or context.resource_tag!=expected['resource_tag']:raise ValueError('native_profile_binding_changed')
 manager=RuntimeManager(context,cfg,lease);owned,_=manager._owned_container_record(timeout=5)
 if not owned or not owned.get('State',{}).get('Running'):raise ValueError('native_profile_runtime_unavailable')
 cid=owned['Id'];pid=owned['State']['Pid']
 if expected.get('container_id')and expected['container_id']!=cid:raise ValueError('native_profile_container_changed')
 root=Path('/proc')/str(pid)/'root'
 profile=safe_read(root/'data/local/tmp/xenoid-profile/effective.json')
 digest=hashlib.sha256(canonical(profile)).hexdigest();applied=None
 if load_applied is not None:
  applied=load_applied(context.instance_id,resource_tag=context.resource_tag,container_id=cid)
  if applied is not None and applied.get('profile_sha256')!=digest:applied=None
 display=metrics(manager,cid)
 current,_=manager._owned_container_record(timeout=5)
 if not current or current['Id']!=cid or current['State']['Pid']!=pid:raise ValueError('native_profile_changed_during_read')
 after=safe_read(root/'data/local/tmp/xenoid-profile/effective.json')
 if hashlib.sha256(canonical(after)).hexdigest()!=digest:raise ValueError('native_profile_changed_during_read')
 return {'device_id':number,'instance_id':context.instance_id,'resource_tag':context.resource_tag,'container_id':cid,
         'profile':profile,'profile_sha256':digest,'runtime_display':display,'applied':applied,'captured_at':stamp()}
request=json.load(sys.stdin);results=[]
for expected in request['devices']:
 try:results.append(one(expected))
 except Exception as error:
  results.append({'device_id':expected['device_id'],'instance_id':expected['instance_id'],'resource_tag':expected['resource_tag'],
                  'error':'native_profile_read_unavailable','error_type':type(error).__name__})
print(json.dumps({'profiles':results},separators=(',',':')))
'''


def fetch_profiles(ssh, devices):
    """Return one row per requested device, including bounded per-device errors."""
    request = []
    for device in devices:
        number = device.get("device_id", device.get("id"))
        if (type(number) is not int or number < 1 or not isinstance(device.get("instance_id"), str)
                or not isinstance(device.get("resource_tag"), str)):
            raise ValueError("Profile capture needs a registered device identity")
        row = {"device_id": number, "instance_id": device["instance_id"], "resource_tag": device["resource_tag"]}
        container = device.get("container_id") or device.get("startup_container_id")
        if container:
            row["container_id"] = container
        request.append(row)
    if not request:
        return []
    if len(request) > 8:
        rows = []
        for offset in range(0, len(request), 8):
            rows.extend(fetch_profiles(ssh, request[offset:offset + 8]))
        return rows
    result = ssh.root(["python3", "-B", "-c", PROFILE_READ],
                      stdin=json.dumps({"devices": request}).encode(), timeout=60, capture=2_000_000)
    if result.code:
        raise ValueError("Native profile batch read failed")
    try:
        answer = json.loads(result.stdout)
        rows = answer["profiles"]
    except (ValueError, TypeError, KeyError) as error:
        raise ValueError("Native profile reader returned invalid JSON") from error
    if not isinstance(rows, list) or len(rows) != len(request):
        raise ValueError("Native profile reader returned incomplete identities")
    expected = {(row["device_id"], row["instance_id"], row["resource_tag"]) for row in request}
    actual = {(row.get("device_id"), row.get("instance_id"), row.get("resource_tag"))
              for row in rows if isinstance(row, dict)}
    if len(actual) != len(rows) or actual != expected:
        raise ValueError("Native profile reader returned mismatched identities")
    return rows
