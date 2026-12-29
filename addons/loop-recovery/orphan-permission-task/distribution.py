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

STALE_CLOSE_PACKAGE = 'f88b6feb3907d984b4f2abfe06779d07964fb6b856e3b67be6310272d38d4fea'
STALE_CLOSE_PINS = {'script_host.py': '78a727ee99ed6f4545709d0b51f341cbf1fe6e283be272556cd2c8552838c550', 'system_anr_close.py': '0b95a3c7d4efa36a84853a5263c274edd25d6489818600191173388ce488dbc9', 'system_contract.py': '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4', 'worker_input.py': '4b88ca605e5d4e996ba08af343d915043873e2b1a9bdba8909e59dc63e65545f', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}
STALE_CLOSE_PRIOR = '7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a'
STALE_CLOSE_LOADER = '\nSTALE_SYSTEM_CLOSE_BASE_SHA = "7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a"\nSTALE_SYSTEM_CLOSE_HELPER_SHA = "0b95a3c7d4efa36a84853a5263c274edd25d6489818600191173388ce488dbc9"\nSTALE_SYSTEM_CLOSE_CONTRACT_SHA = "586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4"\n\n\ndef _stale_system_close_pre_round(broker, folder, number, config, iteration, log):\n    try:\n        return _stale_system_close_pre_round_impl(broker, folder, number, config, iteration, log)\n    except RuntimeIdentityError:\n        raise\n    except Exception as error:\n        reason = str(error)\n        if not re.fullmatch("[a-z0-9_]{1,120}", reason):\n            reason = "stale_system_close_unavailable"\n        log("warning", "Stale System Close deferred: " + reason)\n        return True\n\n\ndef _stale_system_close_pre_round_impl(broker, folder, number, config, iteration, log):\n    if config.get("shared_app") is not True or config.get("verify_apk") is not True:\n        return\n    def load(name, expected):\n        path = Path(__file__).with_name(name)\n        before = path.lstat()\n        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0\n                or before.st_mode & 0o022 or before.st_nlink != 1):\n            raise RuntimeError("system_anr_helper_untrusted")\n        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)\n        with os.fdopen(fd, "rb") as stream:\n            opened = os.fstat(stream.fileno()); raw = stream.read(262145); after = os.fstat(stream.fileno())\n        key = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)\n        if (key(before) != key(opened) or key(opened) != key(after) or key(after) != key(path.lstat())\n                or len(raw) != before.st_size or len(raw) > 262144 or hashlib.sha256(raw).hexdigest() != expected):\n            raise RuntimeError("system_anr_helper_changed")\n        module = type(sys)("reviewed_" + name[:-3]); module.__file__ = str(path)\n        exec(compile(raw, str(path), "exec"), module.__dict__)\n        return module\n    contract = load("system_contract.py", STALE_SYSTEM_CLOSE_CONTRACT_SHA)\n    helper = load("system_anr_close.py", STALE_SYSTEM_CLOSE_HELPER_SHA)\n    if not helper.eligible(config):\n        return False\n    # The original resolver installs upstream/src before any xenoid.config\n    # import in Broker.owned_manager. Keep that cold-start order explicit.\n    trusted_device(number, config)\n    result = helper.pre_round(sys.modules[__name__], broker, folder, number, config, iteration, contract)\n    return _stale_system_close_defer(result, log)\n\n\ndef _stale_system_close_defer(result, log):\n    if not isinstance(result, dict) or result.get("status") not in {\n            "not_eligible", "not_applicable", "close_sent", "assigned_closed", "not_closed", "blocked", "unconfirmed", "already_consumed"}:\n        log("warning", "Stale System Close deferred: system_anr_result_invalid")\n        return True\n    if result.get("status") in {"blocked", "unconfirmed", "not_closed"}:\n        reason = result.get("reason", "stale_system_close_unconfirmed")\n        if not isinstance(reason, str) or not re.fullmatch("[a-z0-9_]{1,120}", reason):\n            reason = "stale_system_close_unconfirmed"\n        log("warning", "Stale System Close deferred: " + reason)\n        return True\n    if result.get("status") == "close_sent":\n        log("action", "Sent one guarded Android Close for stale System error state; application data preserved")\n        return True\n    if result.get("status") == "assigned_closed":\n        log("action", "Closed failed assigned app without clearing data; rechecking System state next attempt")\n        return True\n    return False\n\n\n'
STALE_CLOSE_OLD_F5 = 'f5c1c5d26c42f300ac49653e1a6befae93a043604fb8c15a9350fecca50804bd'

STALE_CLOSE_REGISTRY = '.stale-system-close-config.json'
_STALE_CLOSE_PREVIOUS_ADAPT = adapt

def adapt(files, host_id):
    result = _STALE_CLOSE_PREVIOUS_ADAPT(files, host_id)
    root = Path(__file__).parent
    registry = root / STALE_CLOSE_REGISTRY
    if not os.path.lexists(registry):
        return result
    value = json.loads(read(registry))
    need(type(value) is dict and set(value) == {'schema', 'package_sha256', 'hosts'}
         and value['schema'] == 'dev.xenoid.stale-system-close-distribution/v1'
         and value['package_sha256'] == STALE_CLOSE_PACKAGE
         and type(value['hosts']) is list and len(value['hosts']) == len(set(value['hosts']))
         and all(type(v) is int and v > 0 for v in value['hosts']),
         'stale_close_registry_changed')
    if host_id not in value['hosts']:
        return result
    worker = result.get('script_host.py')
    need(type(worker) is str and hashlib.sha256(worker.encode()).hexdigest() == STALE_CLOSE_PRIOR,
         'stale_close_base_not_reviewed')
    anchor = '    with tempfile.TemporaryDirectory(prefix=f"xp-{number}-", dir="/run") as temp:\n'
    need(worker.count(anchor) == worker.count('def run_iteration(') == 1,
         'stale_close_hook_changed')
    old_pin = 'WORKER_INPUT_HELPER_SHA = "' + STALE_CLOSE_OLD_F5 + '"'
    need(worker.count(old_pin) == 1, 'stale_close_boot_hook_changed')
    worker = worker.replace(old_pin, 'WORKER_INPUT_HELPER_SHA = "' + STALE_CLOSE_PINS['worker_input.py'] + '"', 1)
    worker = worker.replace('def run_iteration(', STALE_CLOSE_LOADER + 'def run_iteration(', 1)
    worker = worker.replace(anchor, '    if _stale_system_close_pre_round(broker, folder, number, config, iteration, log):\n        return 75\n' + anchor, 1)
    need(hashlib.sha256(worker.encode()).hexdigest() == STALE_CLOSE_PINS['script_host.py'],
         'stale_close_candidate_changed')
    output = {**result, 'script_host.py': worker}
    for name in ('system_contract.py', 'system_anr_close.py'):
        raw = read(root / name)
        need(hashlib.sha256(raw).hexdigest() == STALE_CLOSE_PINS[name],
             'stale_close_helper_changed')
        output[name] = raw.decode()
    raw = read(root / 'system_worker_input.py')
    need(hashlib.sha256(raw).hexdigest() == STALE_CLOSE_PINS['worker_input.py'],
         'stale_close_boot_helper_changed')
    output['worker_input.py'] = raw.decode()
    return output

ORPHAN_PACKAGE = 'c40dedbaeac03c3d272c38f06d2ca061b9f64c23ecd761108db7b147ca84c262'
ORPHAN_PINS = {'script_host.py': '2c144dc081e4e2c07caf3d175fd5274211d7e6bc6a6a42e6d930d43202b6dcca', 'system_anr_close.py': '1e61efda707791343536655b9242d934bc962cee4266a9058a5fda05eb836a9d', 'system_contract.py': '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733', 'worker_input.py': 'f2c3c6a1385ee75a7f6246c19b3389eea87b8343ce1d9d362861d8d8de690e00'}
ORPHAN_PRIOR_PINS = {'script_host.py': '78a727ee99ed6f4545709d0b51f341cbf1fe6e283be272556cd2c8552838c550', 'worker_input.py': '4b88ca605e5d4e996ba08af343d915043873e2b1a9bdba8909e59dc63e65545f', 'system_anr_close.py': '0b95a3c7d4efa36a84853a5263c274edd25d6489818600191173388ce488dbc9', 'system_contract.py': '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4', 'waiting_input.py': 'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}
ORPHAN_PRIOR_PACKAGE = 'f88b6feb3907d984b4f2abfe06779d07964fb6b856e3b67be6310272d38d4fea'
ORPHAN_LOADER = '\nSTALE_SYSTEM_CLOSE_BASE_SHA = "7ce4bf23dc4e1d68d15123dbc2ca3d6d3881e32c12f1619bfaeb60e8b6eb7d9a"\nSTALE_SYSTEM_CLOSE_HELPER_SHA = "1e61efda707791343536655b9242d934bc962cee4266a9058a5fda05eb836a9d"\nSTALE_SYSTEM_CLOSE_CONTRACT_SHA = "586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4"\n\n\ndef _stale_system_close_pre_round(broker, folder, number, config, iteration, log):\n    try:\n        return _stale_system_close_pre_round_impl(broker, folder, number, config, iteration, log)\n    except RuntimeIdentityError:\n        raise\n    except Exception as error:\n        reason = str(error)\n        if not re.fullmatch("[a-z0-9_]{1,120}", reason):\n            reason = "stale_system_close_unavailable"\n        log("warning", "Stale System Close deferred: " + reason)\n        return True\n\n\ndef _stale_system_close_pre_round_impl(broker, folder, number, config, iteration, log):\n    if config.get("shared_app") is not True or config.get("verify_apk") is not True:\n        return\n    def load(name, expected):\n        path = Path(__file__).with_name(name)\n        before = path.lstat()\n        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0\n                or before.st_mode & 0o022 or before.st_nlink != 1):\n            raise RuntimeError("system_anr_helper_untrusted")\n        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)\n        with os.fdopen(fd, "rb") as stream:\n            opened = os.fstat(stream.fileno()); raw = stream.read(262145); after = os.fstat(stream.fileno())\n        key = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)\n        if (key(before) != key(opened) or key(opened) != key(after) or key(after) != key(path.lstat())\n                or len(raw) != before.st_size or len(raw) > 262144 or hashlib.sha256(raw).hexdigest() != expected):\n            raise RuntimeError("system_anr_helper_changed")\n        module = type(sys)("reviewed_" + name[:-3]); module.__file__ = str(path)\n        exec(compile(raw, str(path), "exec"), module.__dict__)\n        return module\n    contract = load("system_contract.py", STALE_SYSTEM_CLOSE_CONTRACT_SHA)\n    helper = load("system_anr_close.py", STALE_SYSTEM_CLOSE_HELPER_SHA)\n    if not helper.eligible(config):\n        return False\n    # The original resolver installs upstream/src before any xenoid.config\n    # import in Broker.owned_manager. Keep that cold-start order explicit.\n    trusted_device(number, config)\n    result = helper.pre_round(sys.modules[__name__], broker, folder, number, config, iteration, contract)\n    return _stale_system_close_defer(result, log)\n\n\ndef _stale_system_close_defer(result, log):\n    if not isinstance(result, dict) or result.get("status") not in {\n            "not_eligible", "not_applicable", "close_sent", "assigned_closed", "not_closed", "blocked", "unconfirmed", "already_consumed", "orphan_task_remove_sent", "orphan_task_removed"}:\n        log("warning", "Stale System Close deferred: system_anr_result_invalid")\n        return True\n    if result.get("status") in {"blocked", "unconfirmed", "not_closed"}:\n        reason = result.get("reason", "stale_system_close_unconfirmed")\n        if not isinstance(reason, str) or not re.fullmatch("[a-z0-9_]{1,120}", reason):\n            reason = "stale_system_close_unconfirmed"\n        log("warning", "Stale System Close deferred: " + reason)\n        return True\n    if result.get("status") == "close_sent":\n        log("action", "Sent one guarded Android Close for stale System error state; application data preserved")\n        return True\n    if result.get("status") == "orphan_task_remove_sent":\n        log("action", "Requested removal of one verified orphan assigned task; awaiting fresh confirmation")\n        return True\n    if result.get("status") == "orphan_task_removed":\n        log("action", "Verified detached assigned permission task removed; application data not cleared")\n        return True\n    if result.get("status") == "assigned_closed":\n        log("action", "Closed failed assigned app without clearing data; rechecking System state next attempt")\n        return True\n    return False\n\n\n'
ORPHAN_ALIASES = {'system_anr_close.py': 'orphan_system_anr_close.py', 'system_contract.py': 'orphan_system_contract.py', 'worker_input.py': 'orphan_worker_input.py'}

ORPHAN_REGISTRY = '.orphan-permission-config.json'
_ORPHAN_PREVIOUS_ADAPT = adapt

def adapt(files, host_id):
    result = _ORPHAN_PREVIOUS_ADAPT(files, host_id)
    root = Path(__file__).parent
    registry = root / ORPHAN_REGISTRY
    if not os.path.lexists(registry):
        return result
    value = json.loads(read(registry))
    need(type(value) is dict and set(value) == {'schema','package_sha256','hosts'}
         and value['schema'] == 'dev.xenoid.orphan-permission-distribution/v1'
         and value['package_sha256'] == ORPHAN_PACKAGE
         and type(value['hosts']) is list and len(value['hosts']) <= 4096
         and all(type(v) is int and v > 0 for v in value['hosts'])
         and len(value['hosts']) == len(set(value['hosts'])), 'orphan_registry_changed')
    f88_registry = root / '.stale-system-close-config.json'
    need(os.path.lexists(f88_registry), 'orphan_f88_enrollment_missing')
    enrolled = json.loads(read(f88_registry))
    need(type(enrolled) is dict and set(enrolled) == {'schema','package_sha256','hosts'}
         and enrolled['schema'] == 'dev.xenoid.stale-system-close-distribution/v1'
         and enrolled['package_sha256'] == ORPHAN_PRIOR_PACKAGE
         and type(enrolled['hosts']) is list and len(enrolled['hosts']) <= 4096
         and all(type(v) is int and v > 0 for v in enrolled['hosts'])
         and len(enrolled['hosts']) == len(set(enrolled['hosts'])), 'orphan_f88_enrollment_changed')
    need(set(value['hosts']) <= set(enrolled['hosts']), 'orphan_hosts_outside_f88')
    if host_id not in value['hosts']:
        return result
    # Prior adapt must still have selected the complete F88 profile. Missing
    # old registry, a silent legacy fallback or a mixed helper set rejects.
    need(all(type(result.get(name)) is str
             and hashlib.sha256(result[name].encode()).hexdigest() == pin
             for name,pin in ORPHAN_PRIOR_PINS.items()), 'orphan_f88_preimage_changed')
    worker = result['script_host.py']
    need(worker.count(STALE_CLOSE_LOADER + 'def run_iteration(') == 1,
         'orphan_f88_loader_changed')
    old_pin = 'WORKER_INPUT_HELPER_SHA = "' + ORPHAN_PRIOR_PINS['worker_input.py'] + '"'
    need(worker.count(old_pin) == 1, 'orphan_f88_boot_pin_changed')
    worker = worker.replace(STALE_CLOSE_LOADER, ORPHAN_LOADER, 1)
    worker = worker.replace(old_pin, 'WORKER_INPUT_HELPER_SHA = "' + ORPHAN_PINS['worker_input.py'] + '"', 1)
    need(hashlib.sha256(worker.encode()).hexdigest() == ORPHAN_PINS['script_host.py'],
         'orphan_worker_changed')
    output = {**result, 'script_host.py':worker}
    for name,alias in ORPHAN_ALIASES.items():
        raw = read(root / alias)
        need(hashlib.sha256(raw).hexdigest() == ORPHAN_PINS[name], 'orphan_helper_changed')
        output[name] = raw.decode()
    return output
