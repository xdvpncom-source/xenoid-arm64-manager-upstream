"""Pure formatter for closing one verified app after completed failed rounds."""
import hashlib
import math
import re
import time

SCHEMA = 'dev.xenoid.failed-round-assigned-current-proof/v1'
SCRIPT_SHA = '927e047a1da5bb51222a5709f15671297871dc76edc4dac448f5cf5fb642e910'
WRAPPER_SHA = '66db824657e70b2710aa121373f1316b2ca32eb5a4bd70e4871b336a09cfa3f0'
HEX = re.compile('[a-f0-9]{64}')
PACKAGE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+')


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def positive(value, maximum=2**63 - 1):
    return type(value) is int and 0 < value <= maximum


def command(proof, deadline, script, wrapper, *, clock=time.monotonic):
    """Use the already reviewed close shell; this function cannot execute it.

    The caller proves the exact current run/start and two completed failed
    predecessors, assignment, native owner, runtime, process lifetime, focus and
    reader/child drain twice. A durable per-app-lifetime claim precedes the one
    dispatch. An uncertain dispatch remains spent, including across new runs.
    """
    need(type(script) is str and hashlib.sha256(script.encode()).hexdigest() == SCRIPT_SHA
         and type(wrapper) is str and hashlib.sha256(wrapper.encode()).hexdigest() == WRAPPER_SHA,
         'failed_round_shell_changed')
    need(type(proof) is dict and proof.get('schema') == SCHEMA, 'failed_round_proof_invalid')
    target = proof.get('target')
    need(type(target) is dict and set(target) == {'device_id', 'run_id', 'container_id'}
         and positive(target.get('device_id'), 2**31 - 1)
         and type(target.get('run_id')) is str and re.fullmatch('[a-f0-9]{32}', target['run_id'])
         and type(target.get('container_id')) is str and HEX.fullmatch(target['container_id']),
         'failed_round_target_invalid')
    package, apk, app, drain = (proof.get(k) for k in ('package', 'apk', 'app', 'drain'))
    need(type(package) is str and len(package) <= 255 and PACKAGE.fullmatch(package)
         and all(type(v) is dict for v in (apk, app, drain)), 'failed_round_identity_invalid')
    need(all(type(proof.get(k)) is str and HEX.fullmatch(proof[k])
             for k in ('runtime_epoch', 'config_sha256', 'producer_sha256')),
         'failed_round_identity_invalid')
    path = apk.get('path')
    need(type(path) is str and len(path) <= 4096
         and re.fullmatch(r'/data/app/[A-Za-z0-9._+=~/-]+/base\.apk', path)
         and '..' not in path and all(path.split('/')[1:])
         and type(apk.get('sha256')) is str and HEX.fullmatch(apk['sha256'])
         and positive(apk.get('size')) and type(apk.get('user')) is int and apk['user'] == 0
         and positive(apk.get('uid'), 99999) and apk['uid'] >= 10000
         and type(apk.get('version')) is int and 0 <= apk['version'] <= 2**63 - 1,
         'failed_round_apk_invalid')
    need(positive(app.get('pid'), 2**31 - 1) and positive(app.get('start_ticks'))
         and type(app.get('uid')) is int and app['uid'] == apk['uid']
         and app.get('cmdline_package_match') is True, 'failed_round_process_invalid')
    focus = proof.get('focus')
    need(type(focus) is str and re.fullmatch(
        r'Window\{[a-fA-F0-9]{1,32} u0 ' + re.escape(package) + r'/[A-Za-z0-9_.$]+\}', focus)
         and 'com.pairip.licensecheck.LicenseActivity' not in focus,
         'failed_round_focus_invalid')
    need(type(drain.get('worker_children')) is int and drain['worker_children'] == 0
         and type(drain.get('managed_ui_reader_processes')) is int
         and drain['managed_ui_reader_processes'] == 0, 'failed_round_drain_invalid')
    failed = proof.get('failed_predecessor')
    need(type(failed) is dict and type(failed.get('terminals')) is list
         and len(failed['terminals']) == 2, 'failed_round_history_invalid')
    need(type(deadline) in (int, float) and math.isfinite(deadline), 'failed_round_deadline_invalid')
    now = clock()
    need(type(now) in (int, float) and math.isfinite(now) and now >= 0,
         'failed_round_deadline_invalid')
    seconds = min(12, math.floor(deadline - now))
    need(seconds >= 5, 'failed_round_deadline_invalid')
    values = [package, path, str(apk['uid']), str(apk['version']), apk['sha256'],
              str(app['pid']), str(app['start_ticks']), focus]
    return {'args': ['sh', '-c', wrapper, 'xenoid-failed-round-budget', script,
                     str(seconds - 2), *values], 'timeout': seconds, 'script_sha256': SCRIPT_SHA}
