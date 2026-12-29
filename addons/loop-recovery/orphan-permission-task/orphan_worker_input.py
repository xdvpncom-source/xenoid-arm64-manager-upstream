"""Optional synchronous boot-input recovery, owned by the current supervisor.

No lifecycle or scenario operation is exposed. A worker cannot advance its own
iteration while running this hook. The short shared host lock at dispatch
orders the only HAL command against acknowledged Start/Stop changes.
"""
import contextlib
import dataclasses
import fcntl
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import time
import types

NATIVE_HELPER_SHA='be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'
BASE_WORKERS={'e6e3980c8d91179b0c10fcb3caf6f9629d531e1d7100b81c7eced5f6b7ddad6f',
              'b220ebf4e754f3dcae3cf9d3349ac9a8d050434eae8a28e99a8fff06dd7c56fa'}
ORIGINAL_CALL='                boot = probe.adb(["shell", "getprop", "sys.boot_completed"], timeout=6)'
HOOK_CALL='                boot = _worker_input_boot(probe, folder, number, config, index)'
HOOK_TEMPLATE='''
WORKER_INPUT_HELPER_SHA = "@HELPER_SHA@"
WORKER_INPUT_BASE_SHA = "@BASE_SHA@"


class _WorkerInputOwnerError(Exception):
    def __init__(self, original):
        self.original = original


def _worker_input_boot(probe, folder, number, config, index):
    failure = None
    try:
        boot = probe.adb(["shell", "getprop", "sys.boot_completed"], timeout=6)
    except RuntimeIdentityError:
        raise
    except RuntimeError as error:
        failure = error
        boot = None
    if boot == "1":
        return boot
    path = Path(__file__).with_name("worker_input.py")
    if path.exists():
        try:
            before = path.lstat()
            source = path.read_bytes()
            after = path.lstat()
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                    or before.st_mode & 0o022 or before.st_nlink != 1
                    or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                    or hashlib.sha256(source).hexdigest() != WORKER_INPUT_HELPER_SHA):
                raise RuntimeError("worker_input_helper_changed")
            module = {"__name__": "reviewed_worker_input", "__file__": str(path)}
            exec(compile(source, str(path), "exec"), module)
            result = module["worker_boot"](sys.modules[__name__], probe, folder, number, config, index)
            if result:
                return "1"
        except _WorkerInputOwnerError as error:
            raise error.original
        except RuntimeIdentityError:
            raise
        except Exception as error:
            # Shutdown is a BaseException and remains the normal stop path.
            reason = str(error)
            if not re.fullmatch("[a-z_]{1,100}", reason):
                reason = type(error).__name__
            previous = getattr(_worker_input_boot, "last_reason", None)
            if previous != (config["run_id"], reason):
                with db(folder) as connection:
                    record(connection, config["run_id"], index, "warning", "Owned input recovery deferred: " + reason)
                _worker_input_boot.last_reason = (config["run_id"], reason)
    if failure is not None:
        raise failure
    return boot

'''


def need(value,reason):
    if not value:raise RuntimeError(reason)


def source_bytes(path):
    before=path.lstat();need(stat.S_ISREG(before.st_mode)and before.st_uid==0 and not before.st_mode&0o022
                              and before.st_nlink==1,'worker_input_source_untrusted')
    raw=path.read_bytes();after=path.lstat()
    need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
         ==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'worker_input_source_changed')
    return raw


def load_native():
    path=Path(__file__).with_name('waiting_input.py');raw=source_bytes(path)
    need(hashlib.sha256(raw).hexdigest()==NATIVE_HELPER_SHA,'worker_input_native_changed')
    module=types.ModuleType('reviewed_waiting_input');module.__file__=str(path)
    exec(compile(raw,str(path),'exec'),module.__dict__)
    return module


# Exact optional composition with the reviewed generic pre-round hook.
# This literal contains only its independent helper/contract pins, never this
# worker_input module's own hash; the worker pins this module separately.
GENERIC_LOADER = '\nSTALE_SYSTEM_CLOSE_BASE_SHA = "7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a"\nSTALE_SYSTEM_CLOSE_HELPER_SHA = "1e61efda707791343536655b9242d934bc962cee4266a9058a5fda05eb836a9d"\nSTALE_SYSTEM_CLOSE_CONTRACT_SHA = "586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4"\n\n\ndef _stale_system_close_pre_round(broker, folder, number, config, iteration, log):\n    try:\n        return _stale_system_close_pre_round_impl(broker, folder, number, config, iteration, log)\n    except RuntimeIdentityError:\n        raise\n    except Exception as error:\n        reason = str(error)\n        if not re.fullmatch("[a-z0-9_]{1,120}", reason):\n            reason = "stale_system_close_unavailable"\n        log("warning", "Stale System Close deferred: " + reason)\n        return True\n\n\ndef _stale_system_close_pre_round_impl(broker, folder, number, config, iteration, log):\n    if config.get("shared_app") is not True or config.get("verify_apk") is not True:\n        return\n    def load(name, expected):\n        path = Path(__file__).with_name(name)\n        before = path.lstat()\n        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0\n                or before.st_mode & 0o022 or before.st_nlink != 1):\n            raise RuntimeError("system_anr_helper_untrusted")\n        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)\n        with os.fdopen(fd, "rb") as stream:\n            opened = os.fstat(stream.fileno()); raw = stream.read(262145); after = os.fstat(stream.fileno())\n        key = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)\n        if (key(before) != key(opened) or key(opened) != key(after) or key(after) != key(path.lstat())\n                or len(raw) != before.st_size or len(raw) > 262144 or hashlib.sha256(raw).hexdigest() != expected):\n            raise RuntimeError("system_anr_helper_changed")\n        module = type(sys)("reviewed_" + name[:-3]); module.__file__ = str(path)\n        exec(compile(raw, str(path), "exec"), module.__dict__)\n        return module\n    contract = load("system_contract.py", STALE_SYSTEM_CLOSE_CONTRACT_SHA)\n    helper = load("system_anr_close.py", STALE_SYSTEM_CLOSE_HELPER_SHA)\n    if not helper.eligible(config):\n        return False\n    # The original resolver installs upstream/src before any xenoid.config\n    # import in Broker.owned_manager. Keep that cold-start order explicit.\n    trusted_device(number, config)\n    result = helper.pre_round(sys.modules[__name__], broker, folder, number, config, iteration, contract)\n    return _stale_system_close_defer(result, log)\n\n\ndef _stale_system_close_defer(result, log):\n    if not isinstance(result, dict) or result.get("status") not in {\n            "not_eligible", "not_applicable", "close_sent", "assigned_closed", "not_closed", "blocked", "unconfirmed", "already_consumed", "orphan_task_remove_sent", "orphan_task_removed"}:\n        log("warning", "Stale System Close deferred: system_anr_result_invalid")\n        return True\n    if result.get("status") in {"blocked", "unconfirmed", "not_closed"}:\n        reason = result.get("reason", "stale_system_close_unconfirmed")\n        if not isinstance(reason, str) or not re.fullmatch("[a-z0-9_]{1,120}", reason):\n            reason = "stale_system_close_unconfirmed"\n        log("warning", "Stale System Close deferred: " + reason)\n        return True\n    if result.get("status") == "close_sent":\n        log("action", "Sent one guarded Android Close for stale System error state; application data preserved")\n        return True\n    if result.get("status") == "orphan_task_remove_sent":\n        log("action", "Requested removal of one verified orphan assigned task; awaiting fresh confirmation")\n        return True\n    if result.get("status") == "orphan_task_removed":\n        log("action", "Verified detached assigned permission task removed; application data not cleared")\n        return True\n    if result.get("status") == "assigned_closed":\n        log("action", "Closed failed assigned app without clearing data; rechecking System state next attempt")\n        return True\n    return False\n\n\n'
GENERIC_CALL = '    if _stale_system_close_pre_round(broker, folder, number, config, iteration, log):\n        return 75\n'
GENERIC_ANCHOR = '    with tempfile.TemporaryDirectory(prefix=f"xp-{number}-", dir="/run") as temp:\n'


def strip_generic_worker(source):
    if 'STALE_SYSTEM_CLOSE_' not in source and '_stale_system_close_' not in source:
        return source
    need(source.count(GENERIC_LOADER + 'def run_iteration(') == 1
         and source.count(GENERIC_CALL + GENERIC_ANCHOR) == 1,
         'worker_input_composition_changed')
    source = source.replace(GENERIC_LOADER, '', 1).replace(GENERIC_CALL, '', 1)
    need('STALE_SYSTEM_CLOSE_' not in source and '_stale_system_close_' not in source,
         'worker_input_composition_changed')
    return source


def original_worker(source,helper_sha):
    source=strip_generic_worker(source)
    versions=re.findall(r'^WORKER_INPUT_BASE_SHA = "([a-f0-9]{64})"$',source,re.M)
    need(len(versions)==1 and versions[0]in BASE_WORKERS,'worker_input_base_changed')
    hook=HOOK_TEMPLATE.replace('@HELPER_SHA@',helper_sha).replace('@BASE_SHA@',versions[0])
    need(source.count(hook)==1 and source.count(HOOK_CALL)==1,'worker_input_hook_changed')
    raw=source.replace(hook,'',1).replace(HOOK_CALL,ORIGINAL_CALL,1)
    digest=hashlib.sha256(raw.encode()).hexdigest()
    need(digest==versions[0]and digest in BASE_WORKERS,'worker_input_worker_changed')
    return digest


def verify_worker(h):
    need(h.__name__=='__main__'and threading.current_thread()is threading.main_thread(),'worker_input_not_supervisor')
    raw=source_bytes(Path(h.__file__));helper=source_bytes(Path(__file__))
    helper_sha=hashlib.sha256(helper).hexdigest()
    need(getattr(h,'WORKER_INPUT_HELPER_SHA',None)==helper_sha,'worker_input_helper_changed')
    base=original_worker(raw.decode(),helper_sha)
    need(getattr(h,'WORKER_INPUT_BASE_SHA',None)==base,'worker_input_running_source_changed')
    return base


def verify_bundle(h,native):
    base=verify_worker(h)
    bundles=[value for value in native.BUNDLES if value['script_host.py']==base]
    need(len(bundles)==1,'worker_input_bundle_unknown')
    directory=Path(h.__file__).parent
    for name,expected in bundles[0].items():
        if name=='script_host.py':continue
        need(hashlib.sha256(source_bytes(directory/name)).hexdigest()==expected,'worker_input_bundle_changed')
    return base


def worker_boot(h,probe,folder,number,config,index):
    """Return true only for checked native recovery; otherwise original wait."""
    native=load_native();source=hashlib.sha256(config.get('source','').encode()).hexdigest()
    if source not in native.SOURCES:return False
    need(all(config.get(k)is True for k in ('verify_apk','identity_reservations','shared_app'))
         and config.get('repeat_count')==0 and config.get('android_user')in (None,0),'worker_input_options_changed')
    verify_bundle(h,native);h.recovery_current(folder,config)
    with h.db(folder)as connection:
        rows=connection.execute('SELECT id,state,iteration,config FROM runs WHERE current=1').fetchall()
    if len(rows)!=1 or tuple(rows[0][:3])!=(config['run_id'],'waiting',index):return False
    need(json.loads(rows[0][3])==config,'worker_input_config_changed')
    key=(config['run_id'],config['expected_container_id'])
    last=getattr(h,'_input_recovery_probe_times',{})
    if time.monotonic()-last.get(key,float('-inf'))<180:return False
    last[key]=time.monotonic();h._input_recovery_probe_times=last
    # Acquisition is short; a busy owner is deferred, never bypassed. All
    # subsequent reads/actions have the adapter's own absolute deadline.
    native_path=probe.manager.context.state_root/'operation.lock'
    native_inode=native.private_inode(native_path)
    with contextlib.ExitStack()as ownership:
        try:manager=ownership.enter_context(probe.owned_manager(deadline=time.monotonic()+3))
        except Exception as error:raise h._WorkerInputOwnerError(error)from error
        need(manager.context.state_root/'operation.lock'==native_path
             and native.private_inode(native_path)==native_inode,'worker_input_native_lock_replaced')
        adapter=make_adapter(native,h,manager,folder,number,config,index,native_inode)
        with adapter:
            result=native.execute(adapter,allow_apply=True)
        h.recovery_current(folder,config)
    status=result.get('status')
    if status=='input_recovered':
        with h.db(folder)as connection:h.record(connection,config['run_id'],index,'warning','Owned input HAL recovered; original waiting run resumes')
        return True
    if result.get('consumed'):
        with h.db(folder)as connection:h.record(connection,config['run_id'],index,'warning','Owned input HAL attempt unconfirmed; automatic replay blocked')
    return False


def dispatch_under_host_gate(adapter,proof,dispatch):
    # Nonblocking acquisition is essential: Start/Stop can already hold EX
    # while waiting for this worker to exit. There must be no inverse wait.
    fcntl.flock(adapter.lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
    try:
        adapter.final_dispatch_guard()
        return dispatch(proof)
    finally:fcntl.flock(adapter.lock,fcntl.LOCK_UN)


def make_adapter(native,h,manager,folder,number,config,index,native_inode):
    import identity_reservations as identity
    import qa_ui_reader as ui
    class WorkerNative(native.WaitingNative):
        waiting_boundary_proven=True
        def __init__(self):
            self.stack=contextlib.ExitStack();self.h=h;self.manager=manager;self.identity=identity
            self.number=number;self.folder=Path(folder);self.deadline=time.monotonic()+210
            self.folder_inode=native.private_inode(self.folder,True)
            self.host_lock_inode=native.private_inode(self.folder/'operation.lock');self.db_inode=native.private_inode(self.folder/'runs.db')
            descriptor=os.open(self.folder/'operation.lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            self.lock=self.stack.enter_context(os.fdopen(descriptor,'rb'))
            self.db=self.stack.enter_context(contextlib.closing(__import__('sqlite3').connect((self.folder/'runs.db').as_uri()+'?mode=ro',uri=True,timeout=2)))
            self.db.execute('PRAGMA query_only=ON')
            rows=self.db.execute('SELECT id,state,iteration,config FROM runs WHERE current=1').fetchall()
            need(len(rows)==1 and rows[0][:3]==(config['run_id'],'waiting',index),'worker_input_not_waiting')
            self.row=rows[0];self.config=json.loads(self.row[3]);need(self.config==config,'worker_input_config_changed')
            self.worker=identity._recovery_worker(self.folder)
            need(self.worker['pid']==os.getpid(),'worker_input_not_owner')
            self.native_lock_inode=native_inode
            for name,expected in native.METHODS.items():
                need(hashlib.sha256(inspect.getsource(getattr(manager,name)).encode()).hexdigest()==expected,'worker_input_native_method_changed')
            self.runtime=self.observe_runtime();self.native_config=native.digest([dataclasses.asdict(manager.cfg),dataclasses.asdict(manager.lease)])
            self.scope={'check_readers':self.readers};self.profile=None;self.apk=None
            self.guard();self.profile=self.profile_digest();self.apk=self.assigned_file();self.guard(deep=True)
            need(not os.path.lexists(self.folder/(native.CLAIM_PREFIX+native.digest(self.runtime))),'worker_input_already_attempted')
        def readers(self,manager,owned):
            reader=ui.PersistentUiReader(manager,owned['Id'],None,None,threading.Event(),defer_start=True)
            reader.pidns=os.readlink('/proc/'+str(owned['State']['Pid'])+'/ns/pid');reader._cleanup_deadline=time.monotonic()+10
            for item in reader._guest_processes(cleanup=True):
                need(not any(ui.MAIN_CLASS.encode()in arg or b'/data/local/tmp/xenoid-ui-reader-'in arg for arg in item['cmdline']),
                     'worker_input_reader_active')
        def guard(self,*,deep=False):
            h.recovery_current(folder,config);verify_bundle(h,native)
            need(os.getpid()==self.worker['pid'],'worker_input_owner_changed')
            return super().guard(deep=deep)
        def command(self,args,maximum=262144):
            h.recovery_current(folder,config)
            result=super().command(args,maximum)
            h.recovery_current(folder,config)
            return result
        def dispatch(self,proof):
            # Start/Stop take EX before changing current state. Nonblocking SH
            # avoids inverse-order deadlock while this worker owns native EX.
            self.guard(deep=True)
            def send(value):
                need(time.time()-value['observed_at']<=45,'worker_input_proof_expired')
                self.action_time=time.time()
                code,raw,err=self.command(['sh','-c',native.dispatch_script(value,int(time.time()+3))],4096)
                need(code==0 and not err,'worker_input_dispatch_unconfirmed')
                return raw.decode().strip()
            return dispatch_under_host_gate(self,proof,send)
        def final_dispatch_guard(self):
            # The expensive profile/APK/reader proof was completed immediately
            # before SH. Only current intent/owner/deadline is read in this
            # short control gate; the guest shell rechecks service/node state.
            h.recovery_current(folder,config);verify_bundle(h,native)
            from xenoid.operation_lock import operation_lock_is_held
            need(operation_lock_is_held(config['instance_id'])
                 and native.private_inode(self.folder,True)==self.folder_inode
                 and native.private_inode(self.folder/'runs.db')==self.db_inode
                 and native.private_inode(manager.context.state_root/'operation.lock')==self.native_lock_inode,
                 'worker_input_final_lock_changed')
            need(self.db.execute('SELECT id,state,iteration,config FROM runs WHERE current=1').fetchall()==[self.row],
                 'worker_input_run_changed')
            need(identity._recovery_worker(self.folder)==self.worker and self.worker['pid']==os.getpid(),
                 'worker_input_owner_changed')
            need(self.observe_runtime()==self.runtime and native.private_inode(self.folder/'operation.lock')==self.host_lock_inode,
                 'worker_input_generation_changed')
            need(self.deadline-time.monotonic()>5,'worker_input_dispatch_deadline')
    adapter=WorkerNative.__new__(WorkerNative)
    try:adapter.__init__();return adapter
    except BaseException:
        if hasattr(adapter,'stack'):adapter.stack.close()
        raise
