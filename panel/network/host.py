"""Read the current host allocation and the Foxi network selection key. No app commands."""
import sys, json, os, re, hashlib, subprocess, stat, time, xml.etree.ElementTree as ET
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
cfg=json.load(sys.stdin)
pkg='com.foxivpn.company'
builds={32:(58314584,'0320afd0c11d51e4f0463a9edd5fd27cce1a1dd34121bf14adbeae792586849f'),45:(58368462,'c69710242057ce8edc18a6eb8af022fb5b0e32d4249e98cfd4acece1cc0c8cb4')}
base=Path('/root/.xenoid')
def need(flag,why):
    if not flag: raise ValueError(why)
def rd(args,t=9):
    p=subprocess.run(args,capture_output=True,timeout=t,text=True,errors='ignore')
    return p.stdout.strip() if p.returncode==0 else ''
def lease(d):
    uid,tag=d['instance_id'],d['resource_tag']
    need(re.fullmatch(r'[a-f0-9-]{36}',uid) and re.fullmatch('[a-f0-9]{12}',tag),'bad-tag')
    need(hashlib.sha256(b'xenoid-instance/v1\0'+uid.encode('ascii')).hexdigest()[:12]==tag,'tag')
    reg=json.loads((base/'registry.json').read_bytes())
    row=reg['leases'].get(uid)
    need(row and row['state']=='committed' and uid not in reg['pending'],'uncommitted')
    need(row==json.loads((base/'instances'/uid/'allocation.json').read_bytes()),'lease')
    name='xenoid-android-'+tag
    expected=dict(instance_id=uid,instance_name='phone-'+str(d['id']),resource_tag=tag)
    need(all(row[k]==v for k,v in expected.items()) and row['container_name']==name,'slot')
    c=json.loads(rd(['docker','inspect',name]))[0]
    need(c['State']['Running'] and c['State']['Pid']>1 and c['Id']==d['container_id'],'container')
    need(c['HostConfig']['NetworkMode']=='xenoid-net-'+tag,'namespace')
    need(all(c['Config']['Labels'].get('dev.xenoid.'+k)==v for k,v in dict(expected,owner='xenoid').items()),'labels')
    return c['Id'],c['State']['Pid'],c['State']['StartedAt'],c['Image']
def path_fd(root,path):
    fd=os.open(str(root),os.O_PATH|os.O_DIRECTORY)
    try:
        parts=path.strip('/').split('/')
        for i,k in enumerate(parts):
            need(k not in ('.','..',''),'bad-path')
            f=os.open(k,os.O_NOFOLLOW|(os.O_RDONLY|os.O_NONBLOCK if i==len(parts)-1 else os.O_PATH|os.O_DIRECTORY),dir_fd=fd)
            os.close(fd)
            fd=f
        need(stat.S_ISREG(os.fstat(fd).st_mode),'not-file')
        return os.fdopen(fd,'rb')
    except BaseException:
        os.close(fd)
        raise
def observe(d):
    a={'id':d['id']}
    try:
        ident=lease(d)
        cid,pid=ident[:2]
        tag=d['resource_tag']
        a['live']=True
        a['agent']=rd(['systemctl','is-active','xenoid-proxy-agent@'+tag+'.service'])=='active'
        nft=rd(['ip','netns','exec','xenoid-p-'+tag,'nft','list','ruleset'])
        tcp=re.search(r'ip protocol tcp\s+counter packets (\d+) bytes (\d+) redirect to :(\d+)',nft)
        udp=re.search(r'ip protocol udp\s+counter packets (\d+) bytes \d+ drop',nft)
        if tcp: a['packets']=int(tcp[1])
        if udp: a['drops']=int(udp[1])
        a['proxy']=bool(a['agent'] and tcp and udp)
        need(a['proxy'],'inactive-proxy')
        root=Path('/proc',str(pid),'root')
        a['tun']=bool(re.search(r'\btun[0-9]+:',Path('/proc',str(pid),'net/dev').read_text()))
        def android(*args):return rd(['docker','exec',cid,*args])
        if cfg.get('logs'):
            lines=android('logcat','-t','960','-v','epoch','-s','flutter:I','Vpn:I')
            a['batch']=[[int(t),int(b),int(n)] for t,b,n in re.findall(r'(?m)^\s*(\d+)\.\d+ .*?\[RayPick\].*?batch=(\d+) accepted=(\d+)',lines)][-16:]
            a['catalog']=[[int(t),int(n)] for t,n in re.findall(r'(?m)^\s*(\d+)\.\d+ .*?\[KeyCatalog\].*?op=catalog outcome=ok routes=(\d+)',lines)][-4:]
        bound=d['bound']
        if bound=='debug45':
            version,size,apk=45,102178562,'99c151f5f6ed87661cef7b564c7fe03a1b5c1d6e46e2aad6c9df7d132246816a'
        else:
            need(bound in builds,'apk-binding')
            version=bound
            size,apk=builds[version]
        check=android('cmd','package','list','packages','-U','--show-versioncode','--user','0',pkg)
        uid=re.fullmatch('package:'+re.escape(pkg)+' versionCode:'+str(version)+r' uid:(\d+)',check)
        need(uid,'package')
        uid=int(uid[1])
        paths=android('cmd','package','path','--user','0',pkg)
        need(re.fullmatch(r'package:/data/app/[\w./=~+-]+/base\.apk',paths),'apk-path')
        with path_fd(root,paths[8:]) as f:
            s=os.fstat(f.fileno())
            need(s.st_size==size and s.st_uid in (0,1000) and not s.st_mode&2,'apk-file')
            stamp=hashlib.sha256(str((apk,cid,uid,paths,s.st_ino,s.st_ctime_ns)).encode()).hexdigest()
            if stamp!=d.get('checked'):
                sha=hashlib.sha256()
                for b in iter(lambda:f.read(1024*1024),b''):sha.update(b)
                need(sha.hexdigest()==apk,'apk-sha')
            a['checked']=stamp
            a['verified_version']=version
        try:
            with path_fd(root,'data/user/0/'+pkg+'/shared_prefs/FlutterSharedPreferences.xml') as f:
                s=os.fstat(f.fileno())
                need(s.st_size<8*1024*1024 and s.st_uid==uid,'pref-owner')
                digest=None
                for _,e in ET.iterparse(f,events=['end']):
                    if e.attrib.get('name')=='flutter.key.ray.install.v1' and re.fullmatch('[a-f0-9]{32}',e.text or ''):
                        digest=hashlib.sha256(('foxi'+str(version)+'-picker-v1:'+e.text).encode()).hexdigest()
                        break
                    e.clear()
                need(digest,'no-selector')
        except FileNotFoundError:
            raise ValueError('no-prefs')
        need(lease(d)==ident,'rotated')
        a['digest']=digest
    except Exception as ex:
        a['error']=str(ex) if type(ex)==ValueError and re.fullmatch('[a-z-]{2,30}',str(ex)) else type(ex).__name__
    return a
with ThreadPoolExecutor(2) as pool:
    rows=list(pool.map(observe,cfg['devices']))
print(json.dumps(dict(items=rows,at=int(time.time()))))
