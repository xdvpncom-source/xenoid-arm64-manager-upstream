"""Restart the assigned official Android container under the caller's instance lock."""
import hashlib
from datetime import datetime
import inspect
import json
import os
from pathlib import Path
import re
import stat
import time


def _check(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def _prerequisites():
    root = Path('/opt/xenoid-fleet')
    descriptor = json.loads((root / 'official-upstream.json').read_bytes())
    _check(descriptor.get('source_commit') == '0a76ed95c3555cce945873b9591fba7e3ea2eb36'
           and descriptor.get('archetype') == 'pixel-6-pro-a15', 'unsupported_restart')
    # Docker resets /dev. Validate the installed helper before stopping Android.
    path = root / 'control/android_tun.py'
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        meta = os.fstat(f.fileno())
        _check(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022,
               'tun_helper_untrusted')
        source = f.read(65537)
    _check(hashlib.sha256(source).hexdigest() ==
           '762fdb848e84aa62f1eb487568eda4c293485410e912970dab61a6b1adb2d775',
           'tun_helper_changed')
    scope = {'__name__': 'android_tun', '__file__': str(path)}
    exec(compile(source, str(path), 'exec'), scope)
    return scope['ensure']


def _image_contract(manager, cid):
    current, _ = manager._owned_container_record(timeout=5)
    _check(current and current['Id'] == cid and current['State']['Running'] is True
           and manager._container_matches_lease(current), 'runtime_mismatch')
    image = current['Image']
    record, _ = manager._inspect_docker_object('image', image)
    _check(record and record['Id'] == image, 'image_changed')
    labels = record['Config']['Labels']
    contract = dict(expected_container_id=cid, expected_image_id=image,
                    expected_image_input_sha256=labels.get('dev.xenoid.runtime_input_sha256'),
                    expected_image_boot_input_sha256=labels.get('dev.xenoid.runtime_boot_input_sha256'))
    _check(labels.get('dev.xenoid.runtime_schema') == '1'
           and all(re.fullmatch('[a-f0-9]{64}', value or '') for key, value in contract.items()
                   if key.endswith('_sha256')), 'image_mismatch')
    inspect.signature(manager.start_owned_container).bind(wait=True, **contract)
    return contract, current['State']['StartedAt']


def _input_count(guest):
    """Match only the evdev devices published by this guest's input service."""
    events = guest.android('cat', '/mnt/vendor/persist_staging/input_events').splitlines()
    if len(events) != 2 or not all(re.fullmatch(r'event[0-9]+ input[0-9]+', s) for s in events):
        return None
    names = [s.split() for s in events]
    present = set(guest.android('ls', '/dev/input').splitlines())
    if (len({e for e, _ in names}) != 2 or len({i for _, i in names}) != 2
            or not present.issubset({e for e, _ in names})):
        return None
    seen = set()
    for event, source in names:
        device = guest.android('cat', '/sys/class/input/' + source + '/' + event + '/dev')
        if not re.fullmatch(r'13:[0-9]{1,7}', device) or device in seen:
            return None
        seen.add(device)
        if event in present:
            node = guest.android('stat', '-c', '%t:%T', '/dev/input/' + event)
            if node != 'd:%x' % int(device.split(':')[1]):
                return None
    return len(present)


def _stalled_input(guest, exits):
    service = 'vendor.inputflinger-hal'
    if (guest.android('getprop', 'init.svc.zygote') != 'restarting'
            or guest.android('getprop', 'init.svc.' + service) != 'running'
            or guest.android('stat', '-c', '%t:%T', '/dev/uinput') != 'a:df'
            or _input_count(guest) != 1):
        return False
    # Keep only PIDs. A single exit during early init is not a boot loop.
    logs = guest.android('logcat', '-t', '4000', '-v', 'brief', '-d', '-b', 'all')
    exits.update(re.findall(r"^.*?Service 'zygote' \(pid ([0-9]+)\) exited with status 127\b",
                            logs, re.MULTILINE))
    if len(exits) < 2:
        return False
    guest.guard()
    return (guest.android('getprop', 'sys.boot_completed') in ('', '0')
            and guest.android('getprop', 'init.svc.zygote') == 'restarting'
            and guest.android('getprop', 'init.svc.' + service) == 'running'
            and _input_count(guest) == 1)


def _booted(guest, *, repair_input=False):
    restarted = False
    exits = set()
    for attempt in range(45):
        try:
            boot = guest.android('getprop', 'sys.boot_completed')
            if (repair_input and not restarted and boot in ('', '0') and attempt in (3, 7, 11, 15)
                    and _stalled_input(guest, exits)):
                # init creates a fresh pair. Never create or bind evdev nodes ourselves.
                guest.guard()
                restarted = True
                guest.android('setprop', 'ctl.restart', 'vendor.inputflinger-hal')
                guest.guard()
            if (boot == '1'
                    and 'package:android' in guest.android('pm', 'list', 'packages', '--user',
                                                          guest.user, 'android').splitlines()
                    and guest.android('cmd', 'package', 'path', '--user', guest.user,
                                      'com.android.permissioncontroller').startswith('package:/apex/')):
                if restarted:
                    guest.guard()
                    _check(_input_count(guest) == 2, 'input_not_ready')
                return
        except RuntimeError as exc:
            if str(exc) != 'android_unavailable':
                raise
            # A newly started container may not have package services yet.
            guest.guard()
        if attempt != 44:
            time.sleep(2)
    raise RuntimeError('boot_not_ready')


def _boot_records(payload, records, started_at):
    """Classify a corroborated, pre-container UNKNOWN without editing Android history."""
    if (not isinstance(payload, str) or not isinstance(records, list)
            or not records or len(records) > 32 or not all(
                isinstance(x, dict) and type(x.get('reasonCode')) is int
                and isinstance(x.get('timestamp'), str) and isinstance(x.get('package'), str)
                for x in records)):
        return records
    unknown = [x for x in records if x['reasonCode'] == 0]
    if len(unknown) != 1 or unknown[0]['package'] != 'com.android.vending':
        return records
    stamp = unknown[0].get('timestamp')
    if not (isinstance(stamp, str) and isinstance(started_at, str)
            and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z', started_at)):
        return records
    try:
        boot = datetime.strptime(started_at[:19], '%Y-%m-%dT%H:%M:%S')
        recorded = datetime.strptime(stamp, '%Y-%m-%d %H:%M:%S')
    except ValueError:
        return records
    # The dump is local wall time. Even at UTC-12 it must precede init.
    if (boot - recorded).total_seconds() <= 12 * 3600 + 61:
        return records
    block = re.compile(
        r'^[ \t]*ApplicationExitInfo #[0-9]+:[ \t]*\n[ \t]*timestamp=' + re.escape(stamp)
        + r'\.[0-9]{1,9} +pid=[1-9][0-9]* +[^\n]*\n[ \t]*process=com\.android\.vending'
          r'(?::[a-zA-Z0-9_.]+)? +reason=0 \(UNKNOWN\)(?: |$)', re.MULTILINE)
    sections = re.split(r'^[ \t]*package: (\S+)[ \t]*$', payload, flags=re.MULTILINE)
    matches = [m for name, body in zip(sections[1::2], sections[2::2])
               if name == 'com.android.vending' for m in block.finditer(body)]
    if len(matches) != 1:
        return records
    return [x for x in records if x is not unknown[0]]


class _BootHistory:
    """Retain the stock stability gate and its record limit for this Start only."""

    def _history_boot(self):
        # The executor can cache Docker inspection while observing the guest.
        # The caller holding the instance lock is outside that cache.
        record, _ = self._inspect_boot(timeout=5)
        if not record or record['State'].get('Running') is not True:
            return None
        server = (self._adb_shell_text(['pidof', 'system_server'], timeout=5) or '').strip()
        clock = (self._adb_shell_text(['date', '+%s'], timeout=5) or '').strip()
        if (not re.fullmatch('[1-9][0-9]*', server) or not re.fullmatch('[0-9]{10}', clock)
                or abs(int(clock) - time.time()) > 10):
            return None
        return record['Id'], record['State']['Pid'], record['State']['StartedAt'], server

    def _microg_exit_history(self, packages, deadline):
        self._history_start = self._history_boot()
        try:
            return super()._microg_exit_history(packages, deadline)
        finally:
            self._history_start = None

    def _parse_exit_info(self, payload, packages):
        records = super()._parse_exit_info(payload, packages)
        start = getattr(self, '_history_start', None)
        if not start or start[:3] != self._manual_boot:
            return records
        scoped = _boot_records(payload, records, start[2])
        if scoped is not records and self._history_boot() == start:
            return scoped
        return records


def _executor(manager):
    from xenoid.backend import RuntimeManager
    from xenoid.convergence import ConvergenceExecutor

    class StartRuntime(_BootHistory, RuntimeManager):
        pass

    # Limit the compatibility adapter to this one manual convergence. A guest
    # sees host uptime, which can span several independent Android boots.
    current, _ = manager._owned_container_record(timeout=5)
    runtime = StartRuntime(manager.context, manager.cfg, manager.lease)
    runtime._inspect_boot = manager._owned_container_record
    runtime._manual_boot = (current['Id'], current['State']['Pid'], current['State']['StartedAt'])
    return ConvergenceExecutor(runtime)


def _ensure_transport(guest):
    """ADB can report 'device' on a stale connection to the previous boot."""
    m = guest.manager

    def ready():
        result = m.adb(['shell', 'getprop', 'sys.boot_completed'], timeout=5)
        return result.get('ok') is True and (result.get('stdout') or '').strip() == '1'

    guest.guard()
    if ready():
        return
    _check(guest.android('getprop', 'sys.boot_completed') == '1', 'boot_not_ready')
    guest.guard()
    _check(m.adb_disconnect().get('ok') is True and m.adb_connect().get('ok') is True,
           'transport_unavailable')
    for _ in range(3):
        time.sleep(1)
        if ready():
            guest.guard()
            _check(m.forward_daemon_port(timeout=15).get('ok') is True, 'transport_unavailable')
            return
    raise RuntimeError('transport_unavailable')


def _converge(guest, started_at):
    # A running Android alone leaves the previous control-plane boot marker.
    # Only the native executor's final acceptance may publish a new marker.
    m = guest.manager
    executor = _executor(m)
    guest.guard()
    _check(not executor.journal.exists(), 'pending_maintenance')
    _ensure_transport(guest)
    preview = executor.run(dry_run=True, skip_build=True)
    plan = preview.get('plan') or {}
    _check(preview.get('ok') is True and preview.get('resumed') is False
           and plan.get('resolution') == 'complete'
           and plan.get('imageAction') == 'reuse-selected'
           and plan.get('runtimeAction') in ('restart', 'reuse')
           and plan.get('protectionAction') in ('reuse', 'inspect', 'reconcile')
           and plan.get('bootSeedAction') == 'none'
           and plan.get('recreateReasons') == [], 'unsafe_recovery_plan')
    guest.guard()
    result = executor.run(plan=plan, skip_build=True)
    if result.get('ok') is False and executor.journal.exists():
        # ADB can reconnect just after boot, invalidating the daemon forward.
        # Resume at most once, only inside this operation and on this boot.
        def guard_resume():
            journal = executor.journal.load() or {}
            current, _ = m._owned_container_record(timeout=5)
            _check(current and current['Id'] == guest.cid
                   and current['State']['StartedAt'] == started_at
                   and current['State']['Running'] is True and current['State']['Pid'] == guest.pid,
                   'container_changed')
            _check(journal.get('instanceId') == m.context.instance_id
                   and journal.get('oldContainerId') == guest.cid
                   and journal.get('newContainerId') in (guest.cid, None)
                   and not journal.get('regenerationTransactionId')
                   and journal.get('planDigest') == plan.get('planDigest') and plan.get('planDigest')
                   and 'runtime_started' in journal.get('completed', ())
                   and journal.get('phase') in ('runtime_started', 'live_resolved', 'control_ready',
                                                 'camera_converged', 'google_converged', 'proxy_converged'),
                   'unconfirmed_recovery')
            _check(m._container_matches_lease(current), 'runtime_mismatch')

        # The normal worker guard deliberately rejects pending journals.
        # This one belongs to the in-flight, locked operation checked above.
        guard_resume()
        shell = m.adb(['shell', 'getprop', 'sys.boot_completed'], timeout=5)
        shell_failed = shell.get('ok') is not True or (shell.get('stdout') or '').strip() != '1'
        transport_error = result.get('error') in (
            'control_ready_timeout', 'bootstrap_timeout', 'daemon_unreachable',
            'daemon_transport_timeout', 'daemon_forward_failed', 'adb_wait_timeout',
            'proxy_converged_timeout', 'agent_channel_unreachable', 'agent_start_failed')
        _check(shell_failed or transport_error, 'control_unavailable')
        if shell_failed:
            _check(guest.android('getprop', 'sys.boot_completed') == '1', 'boot_not_ready')
            guard_resume()
            _check(m.adb_disconnect().get('ok') is True and m.adb_connect().get('ok') is True,
                   'transport_unavailable')
        guard_resume()
        _check(m.adb_wait(timeout_sec=30).get('ok') is True, 'transport_unavailable')
        _check(m.forward_daemon_port(timeout=15).get('ok') is True, 'transport_unavailable')
        guard_resume()
        result = executor.run(plan=plan, skip_build=True)
        _check(result.get('resumed') is True, 'unconfirmed_recovery')
    _check(result.get('ok') is True and not executor.journal.exists(), 'control_unavailable')
    guest.guard()
    current, _ = m._owned_container_record(timeout=5)
    _check(current and current['State']['StartedAt'] == started_at, 'container_changed')
    status = m.status()
    _check(status.get('ok') is True and status.get('running') is True
           and status.get('containerContractMatches') is True
           and status.get('recommendedAction') == 'no-op'
           and not status.get('driftReasons') and not status.get('pendingJournalPhase'),
           'official_runtime_not_ready')


def reboot_owned(guest):
    """Use a fresh Android init so apexd discovers system packages at boot."""
    m, cid = guest.manager, guest.cid
    guest.guard()
    ensure = _prerequisites()
    contract, previous = _image_contract(m, cid)
    epoch = guest.epoch()
    guest.guard()
    _check(not guest.protected(), 'security_prompt')
    # Do not converge while stopped. A daemon-only image update can cause it to
    # recreate a stopped container, invalidating the panel's assignment.
    stopped = m.quiesce_owned_container(expected_container_id=cid)
    _check(stopped.get('ok') and stopped.get('preserved') and stopped.get('stopped')
           and stopped.get('containerId') == cid, 'stop_unconfirmed')
    started = m.start_owned_container(wait=True, **contract)
    resumed_at = None
    if (started.get('ok') is False and started.get('containerId') == cid
            and started.get('error') in ('statfs_fsid_stage_failed', 'runtime_boot_timeout',
                                         'daemon_transport_timeout',
                                         'daemon_forward_failed', 'adb_wait_timeout', 'adb_port_failed')):
        # Both /data and the ADB listener can lag behind Android init.
        # Finish setup once on that boot. Never issue another shutdown.
        live, _ = m._owned_container_record(timeout=5)
        _check(live and live['Id'] == cid and live['Image'] == contract['expected_image_id']
               and live['State']['Running'] is True and live['State']['StartedAt']
               and live['State']['StartedAt'] != previous, 'container_changed')
        resumed_at = live['State']['StartedAt']
        guest.pid = live['State']['Pid']
        guest.guard()
        _booted(guest, repair_input=True)
        guest.guard()
        started = m.start_owned_container(wait=True, **contract)
        _check(started.get('alreadyRunning') is True, 'restart_unconfirmed')
        guest.guard()
    _check(started.get('ok') is True and started.get('containerId') == cid,
           'restart_unconfirmed')
    current, _ = m._owned_container_record(timeout=5)
    _check(current and current['Id'] == cid and current['Image'] == contract['expected_image_id']
           and current['State']['StartedAt'] and current['State']['StartedAt'] != previous
           and (resumed_at is None or resumed_at == current['State']['StartedAt'])
           and current['State']['Running'] is True, 'container_changed')
    # Only this verified transition may change PID. Later guards pin the new PID.
    guest.pid = current['State']['Pid']
    guest.guard()
    _booted(guest)
    _converge(guest, current['State']['StartedAt'])
    guest.guard()
    _check(guest.epoch() != epoch, 'epoch_unchanged')
    _booted(guest)
    number = str(guest.req['device_id'])
    status = dict(instance=dict(instanceName='phone-' + number, resourceTag=m.context.resource_tag),
                  runtimeIdentity=dict(containerId=cid, instanceId=m.context.instance_id,
                                       imageId=current['Image']))
    _check(ensure(number, status).get('ok') is True, 'tun_unavailable')
    guest.guard()
    _check(m.daemon_client(timeout=12).health(timeout=10).get('ok') is True, 'daemon_unavailable')
    guest.guard()
