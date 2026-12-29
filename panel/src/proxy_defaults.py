"""Private panel proxy defaults; public metadata never includes source bytes."""
import hashlib

KINDS = {"endpoint", "uri_list", "clash", "subscription"}
SCHEMA = "xenoid.panel.proxy-default/v1"


def validate_default(value):
    if (not isinstance(value, dict) or value.get("schema") != SCHEMA
            or not isinstance(value.get("kind"), str) or value["kind"] not in KINDS):
        raise ValueError("Choose an explicit proxy source type for the global default")
    source = value.get("source")
    if (not isinstance(source, str) or not source.strip()
            or any(ord(c) < 32 and c not in "\t\r\n" for c in source)):
        raise ValueError("Provide a UTF-8 proxy source")
    try:
        raw = source.encode("utf-8")
    except UnicodeError:
        raise ValueError("Provide a UTF-8 proxy source") from None
    if len(raw) > 65536:
        raise ValueError("The proxy source exceeds 64 KiB")
    selected = value.get("selectedNode", "")
    if not isinstance(selected, str) or len(selected) > 80 or any(ord(c) < 32 for c in selected):
        raise ValueError("Invalid default proxy node name")
    result = {"schema": SCHEMA, "kind": value["kind"], "source": source, "selectedNode": selected}
    for key, default in (("enabled", True), ("udpAllowed", False), ("ipv6Allowed", True), ("allowInsecureHttp", False)):
        item = value.get(key, default)
        if type(item) is not bool:
            raise ValueError("Default proxy flags must be booleans")
        result[key] = item
    return result


def public_default(document, revision):
    if document is None:
        return {"configured": False, "revision": revision}
    value = validate_default(document)
    raw = value["source"].encode("utf-8")
    return {"configured": True, "revision": revision,
            **{key: item for key, item in value.items() if key not in {"schema", "source"}},
            "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}


# The private default is written before native init/up. File replacement may
# fail closed on interruption; the next identical job repairs the pair.
STAGE_HOST_DEFAULT = r'''
import hashlib,json,os,stat,tempfile
from pathlib import Path
value=json.load(__import__('sys').stdin)
raw=value.pop('source').encode('utf-8')
assert value.pop('schema')=='xenoid.panel.proxy-default/v1'
assert 0<len(raw)<=65536 and value['kind']in('endpoint','uri_list','clash','subscription')
assert all(type(value[k])is bool for k in ('enabled','udpAllowed','ipv6Allowed','allowInsecureHttp'))
assert isinstance(value['selectedNode'],str) and len(value['selectedNode'])<=80
root=Path('/opt/xenoid-fleet/proxy-default')
if not root.exists():root.mkdir(mode=0o700)
meta=root.lstat()
assert stat.S_ISDIR(meta.st_mode)and meta.st_uid==meta.st_gid==0 and stat.S_IMODE(meta.st_mode)==0o700
def replace(name,body):
 path=root/name
 if path.exists():
  s=path.lstat();assert stat.S_ISREG(s.st_mode)and s.st_uid==s.st_gid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600
  if path.read_bytes()==body:return
 fd,tmp=tempfile.mkstemp(prefix='.'+name+'.',dir=root)
 try:
  with os.fdopen(fd,'wb')as out:os.fchmod(out.fileno(),0o600);out.write(body);out.flush();os.fsync(out.fileno())
  os.replace(tmp,path)
 finally:
  if os.path.exists(tmp):os.unlink(tmp)
manifest={'schema':'dev.xenoid.fleet.proxy-default/v1','sha256':hashlib.sha256(raw).hexdigest(),**value}
replace('source.conf',raw)
replace('manifest.json',(json.dumps(manifest,sort_keys=True,separators=(',',':'))+'\n').encode())
fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
try:os.fsync(fd)
finally:os.close(fd)
print(json.dumps({'ok':True,'source_sha256':manifest['sha256'],'source_bytes':len(raw)}))
'''
