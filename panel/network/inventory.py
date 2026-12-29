import sys,sqlite3,json,re,datetime,time,shlex,contextlib,pathlib
sys.path.insert(0,"/opt/xenoid-fleet-panel/current")
from storage import Storage,Fernet
from remote import Connection
class ReadOnly(Storage):
 def __init__(self):
  self.directory=pathlib.Path('/var/lib/xenoid-fleet-control')
  self.vault=Fernet((self.directory/'secret.key').read_bytes())
 @contextlib.contextmanager
 def connection(self):
  with contextlib.closing(sqlite3.connect((self.directory/'fleet.sqlite3').as_uri()+'?mode=ro',uri=True)) as db:
   db.row_factory=sqlite3.Row
   db.execute('pragma query_only=ON')
   yield db
 def pin_host(self,h,f):
  with self.connection() as db:
   if not db.execute('select host_key_fingerprint from hosts where id=?',(h,)).fetchone()[0]==f:raise ValueError("pin mismatch")
s=ReadOnly()
import collections,concurrent.futures,hashlib
APP='0320afd0c11d51e4f0463a9edd5fd27cce1a1dd34121bf14adbeae792586849f'
BUILDS={APP:32,'c69710242057ce8edc18a6eb8af022fb5b0e32d4249e98cfd4acece1cc0c8cb4':45}
BUILDS['99c151f5f6ed87661cef7b564c7fe03a1b5c1d6e46e2aad6c9df7d132246816a']='debug45'
from network_slots import approved_slots
SLOTS=approved_slots(s,BUILDS)
def inventory(h):
 return [{**{k:d.get(k) for k in ('id','instance_id','resource_tag','container_id')},'bound':BUILDS.get((d.get('assigned_apk') or {}).get('sha256'))}
   for d in h['devices'] if type(d.get('id'))==int and d['id'] in SLOTS.get(h['id'], ())]
def probe(hid,code,cache=None,logs=False):
 try:
  h=s.get_host(hid,private=True)
  if not h.get("host_key_fingerprint") or h['username']!='root':raise ValueError()
  original=inventory(h)
  rows=[dict(d,checked=(cache or {}).get('%d:%d'%(hid,d['id']),{}).get('checked')) for d in original]
  if not rows or len(set(r['id'] for r in rows))!=len(rows): raise ValueError()
  conn=Connection(h,s)
  try:
   res=conn.exec("python3 -B -c "+shlex.quote(code),timeout=55,stdin=json.dumps(dict(devices=rows,logs=logs)).encode())
   if res.code: return dict(err='remote',code=res.code,wt=re.findall(r'([A-Za-z0-9]+Error):',res.stderr.decode(errors='ignore'))[:3])
   out=json.loads(res.stdout)
  finally: conn.close()
  if inventory(s.get_host(hid))!=original: return dict(err='changed')
  return out
 except Exception as e:return dict(err=type(e).__name__)
def scan(hosts,code,cache=None,logs=False):
 with concurrent.futures.ThreadPoolExecutor(7) as pool:
  return dict(zip(hosts,pool.map(lambda h:probe(h,code,cache,logs),hosts)))
