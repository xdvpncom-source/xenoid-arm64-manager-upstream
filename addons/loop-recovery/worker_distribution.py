"""Apply the reviewed optional worker hook after the existing native adaptation."""
import hashlib,json,os,stat
from pathlib import Path
BUNDLE_ID = '3461ebc2f2a87b2ce35e22165b0c86695949953ba05e053da3ae2a3e012de9e7'
WORKERS = {'e6e3980c8d91179b0c10fcb3caf6f9629d531e1d7100b81c7eced5f6b7ddad6f': '6fa00885541754aa40808ba65b9901f90f3c2e9c2482921a2cb2edc8018ea43c', 'b220ebf4e754f3dcae3cf9d3349ac9a8d050434eae8a28e99a8fff06dd7c56fa': '7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a'}
HELPERS = {'worker_input.py': 'f5c1c5d26c42f300ac49653e1a6befae93a043604fb8c15a9350fecca50804bd', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}
HOOK_TEMPLATE = '\nWORKER_INPUT_HELPER_SHA = "@HELPER_SHA@"\nWORKER_INPUT_BASE_SHA = "@BASE_SHA@"\n\n\nclass _WorkerInputOwnerError(Exception):\n    def __init__(self, original):\n        self.original = original\n\n\ndef _worker_input_boot(probe, folder, number, config, index):\n    failure = None\n    try:\n        boot = probe.adb(["shell", "getprop", "sys.boot_completed"], timeout=6)\n    except RuntimeIdentityError:\n        raise\n    except RuntimeError as error:\n        failure = error\n        boot = None\n    if boot == "1":\n        return boot\n    path = Path(__file__).with_name("worker_input.py")\n    if path.exists():\n        try:\n            before = path.lstat()\n            source = path.read_bytes()\n            after = path.lstat()\n            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0\n                    or before.st_mode & 0o022 or before.st_nlink != 1\n                    or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)\n                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)\n                    or hashlib.sha256(source).hexdigest() != WORKER_INPUT_HELPER_SHA):\n                raise RuntimeError("worker_input_helper_changed")\n            module = {"__name__": "reviewed_worker_input", "__file__": str(path)}\n            exec(compile(source, str(path), "exec"), module)\n            result = module["worker_boot"](sys.modules[__name__], probe, folder, number, config, index)\n            if result:\n                return "1"\n        except _WorkerInputOwnerError as error:\n            raise error.original\n        except RuntimeIdentityError:\n            raise\n        except Exception as error:\n            # Shutdown is a BaseException and remains the normal stop path.\n            reason = str(error)\n            if not re.fullmatch("[a-z_]{1,100}", reason):\n                reason = type(error).__name__\n            previous = getattr(_worker_input_boot, "last_reason", None)\n            if previous != (config["run_id"], reason):\n                with db(folder) as connection:\n                    record(connection, config["run_id"], index, "warning", "Owned input recovery deferred: " + reason)\n                _worker_input_boot.last_reason = (config["run_id"], reason)\n    if failure is not None:\n        raise failure\n    return boot\n\n'
ORIGINAL_CALL = '                boot = probe.adb(["shell", "getprop", "sys.boot_completed"], timeout=6)'
HOOK_CALL = '                boot = _worker_input_boot(probe, folder, number, config, index)'
REGISTRY = '.worker-input-config.json'

def need(value,reason):
    if not value:raise RuntimeError(reason)

def read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb')as stream:
        a=os.fstat(stream.fileno());raw=stream.read(2*1024*1024+1);b=os.fstat(stream.fileno())
    key=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    need(stat.S_ISREG(a.st_mode)and a.st_uid==0 and a.st_nlink==1 and not a.st_mode&0o022
         and a.st_size==len(raw)<=2*1024*1024 and key(a)==key(b)==key(path.lstat()),'worker_distribution_file_changed')
    return raw

def adapt(files,host_id):
    root=Path(__file__).parent;registry=root/REGISTRY
    if not os.path.lexists(registry):return files
    value=json.loads(read(registry));need(set(value)=={'schema','bundle_id','hosts'}and value['schema']=='dev.xenoid.worker-input-distribution/v1'
        and value['bundle_id']==BUNDLE_ID and isinstance(value['hosts'],list)
        and len(value['hosts'])==len(set(value['hosts']))and all(type(v)is int and v>0 for v in value['hosts']),'worker_distribution_registry_changed')
    if host_id not in value['hosts']:return files
    old=files.get('script_host.py');need(isinstance(old,str),'worker_distribution_source_missing')
    before=hashlib.sha256(old.encode()).hexdigest();row=WORKERS.get(before)
    need(row is not None,'worker_distribution_variant_not_reviewed')
    need(old.count(ORIGINAL_CALL)==old.count('def supervisor(')==1,'worker_distribution_ast_changed')
    hook=HOOK_TEMPLATE.replace('@HELPER_SHA@',HELPERS['worker_input.py']).replace('@BASE_SHA@',before)
    new=old.replace(ORIGINAL_CALL,HOOK_CALL).replace('def supervisor(',hook+'def supervisor(',1)
    need(hashlib.sha256(new.encode()).hexdigest()==row,'worker_distribution_candidate_changed')
    result={**files,'script_host.py':new}
    for name,pin in HELPERS.items():
        raw=read(root/name);need(hashlib.sha256(raw).hexdigest()==pin,'worker_distribution_helper_changed')
        result[name]=raw.decode()
    return result
