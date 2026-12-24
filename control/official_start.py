"""Restart the assigned official Android container under the caller's instance lock."""
import hashlib
from datetime import datetime
import inspect
import json
import os
from pathlib import Path
import re
import stat
import subprocess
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


def _leased_record(manager, cid, *, boot=None, transport_image=None):
    """A missing live daemon observation is transient. A changed boot never is."""
    for delay in (0, 2, 4):
        if delay:
            time.sleep(delay)
        current, _ = manager._owned_container_record(timeout=5)
        _check(current and current['Id'] == cid and current['State']['Running'] is True,
               'container_changed')
        observed = current['Image'], current['State']['Pid'], current['State']['StartedAt']
        if boot is None:
            boot = observed
        _check(observed == boot, 'container_changed')
        identity = manager._container_effective_image_identity(current)
        if (transport_image and identity.get('error') == 'daemon_live_identity_unavailable'
                and transport_image.get('ok') is True and transport_image.get('match') == 'daemon-only'
                and transport_image.get('containerImageSha256') == current['Image']
                and transport_image.get('desiredImageSha256')
                and transport_image.get('desiredImageSha256') == identity.get('desiredImageSha256')):
            # Only reattaching ADB can restore the native live-package probe.
            # Pin the immutable image proved before this reboot for the
            # transport operation only. All other lease checks still run.
            identity = transport_image
        if identity.get('ok') is True and manager._container_matches_lease(current, image_identity=identity):
            return current, identity
    raise RuntimeError('runtime_mismatch')


def _image_contract(manager, cid):
    current, identity = _leased_record(manager, cid)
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
    return contract, current['State']['StartedAt'], identity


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
    # netd can emit more than 4,000 lines between two zygote deaths. Collect
    # init alone and accumulate distinct exits across the entire boot wait.
    logs = guest.android('logcat', '-t', '30000', '-v', 'brief', '-d', '-b', 'all', '-s', 'init:I')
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
    deadline = time.monotonic() + (175 if repair_input else 100)
    for attempt in range(90 if repair_input else 45):
        if time.monotonic() >= deadline:
            break
        try:
            boot = guest.android('getprop', 'sys.boot_completed')
            if (repair_input and not restarted and boot in ('', '0') and attempt >= 3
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


def _executor(manager, deadline):
    from xenoid.backend import RuntimeManager
    from xenoid.convergence import ConvergenceExecutor

    class StartRuntime(_BootHistory, RuntimeManager):
        def convergence_deadline(self):
            # Share a single monotonic deadline across attempts. A single
            # failed live observation must leave room for transport recovery.
            return min(deadline, time.monotonic() + 420)

    # Limit the compatibility adapter to this one manual convergence. A guest
    # sees host uptime, which can span several independent Android boots.
    current, _ = manager._owned_container_record(timeout=5)
    runtime = StartRuntime(manager.context, manager.cfg, manager.lease)
    runtime._inspect_boot = manager._owned_container_record
    runtime._manual_boot = (current['Id'], current['State']['Pid'], current['State']['StartedAt'])
    return ConvergenceExecutor(runtime)


_TRANSPORT_ERRORS = {
    'adb_wait_timeout', 'adb_transport_unavailable', 'control_ready_timeout',
    'bootstrap_timeout', 'daemon_unreachable', 'daemon_transport_timeout',
    'daemon_transport_unavailable', 'daemon_forward_failed', 'daemon_forward_list_failed',
    'daemon_bootstrap_not_ready', 'daemon_health_not_ready', 'daemon_live_identity_unavailable',
    'keybox_daemon_unavailable', 'camera_daemon_unavailable', 'runtime_started_timeout',
    'proxy_converged_timeout', 'agent_channel_unreachable', 'agent_start_failed',
    'live_resolved_timeout', 'accepted_timeout',
}


def _ensure_transport(guest, *, guard=None, renew=False, started_at=None):
    """ADB can report 'device' on a stale connection to the previous boot."""
    m = guest.manager
    guard = guard or guest.guard

    def ready():
        result = m.adb(['shell', 'getprop', 'sys.boot_completed'], timeout=5)
        return result.get('ok') is True and (result.get('stdout') or '').strip() == '1'

    def check_runtime():
        guard()
        if started_at is not None:
            current, _ = m._owned_container_record(timeout=5)
            _check(current and current['Id'] == guest.cid and current['State']['Running'] is True
                   and current['State']['Pid'] == guest.pid and current['State']['StartedAt'] == started_at,
                   'container_changed')

    check_runtime()
    connected = ready()
    if not connected:
        _check(guest.android('getprop', 'sys.boot_completed') == '1', 'boot_not_ready')
        check_runtime()
        result = m.adb_disconnect()
        if result.get('ok') is not True:
            # A transport can vanish between the failed shell and disconnect.
            # Accept only adb's missing-target response for this exact lease
            # and an independent, successful, instance-filtered empty list.
            target = getattr(m, 'adb_target', '')
            error = (result.get('stderr') or '').strip()
            _check(target and result.get('returncode') == 1 and
                   error in (f"error: no such device '{target}'",
                             f"error: device '{target}' not found"), 'transport_unavailable')
            check_runtime()
            listed = m.adb(['devices'], timeout=5)
            _check(listed.get('ok') is True and (listed.get('stdout') or '').strip()
                   == 'List of devices attached', 'transport_unavailable')
            check_runtime()
        for delay in (0, 2, 4):
            if delay:
                time.sleep(delay)
                check_runtime()
            if m.adb_connect().get('ok') is True:
                break
        else:
            raise RuntimeError('transport_unavailable')
    if renew:
        for _ in range(2):
            guard()
            if m.adb_wait(timeout_sec=45).get('ok') is True:
                break
        else:
            raise RuntimeError('transport_unavailable')
    elif not connected:
        # ADB can return zero when the TCP connection was actually refused.
        # Keep the twelve probes, but do not spend them all on a dead link.
        for probe in range(12):
            time.sleep(1)
            if probe in (4, 8):
                check_runtime()
                m.adb_connect()
            if ready():
                break
        else:
            raise RuntimeError('transport_unavailable')
    # A healthy shell does not prove that the leased daemon forward survived
    # the reconnect. The native method verifies an existing mapping and uses
    # --no-rebind to create a missing one, rejecting any conflict.
    for delay in (0, 2, 4):
        if delay:
            time.sleep(delay)
        check_runtime()
        params = dict(timeout=15)
        if started_at is not None and 'expected_runtime' in inspect.signature(m.forward_daemon_port).parameters:
            params['expected_runtime'] = (guest.cid, guest.pid, started_at)
        forward = m.forward_daemon_port(**params)
        check_runtime()
        if forward.get('ok') is True:
            return
        if (forward.get('code') or forward.get('error')) not in _TRANSPORT_ERRORS:
            break
    raise RuntimeError('transport_unavailable')


_IN_PLACE_PHASES = {
    'quarantined', 'runtime_started', 'live_resolved', 'components_deployed',
    'control_ready', 'graphics_ready', 'identity_converged', 'location_converged',
    'keybox_converged', 'camera_converged', 'google_converged', 'proxy_converged',
    'protection_converged',
}


def _guard_journal(guest, executor, plan, boot, transport_image=None):
    """The ordinary worker guard rejects even our own pending journal."""
    m = guest.manager
    j = executor.journal.load() or {}
    phase = j.get('phase')
    completed = set(j.get('completed', ()))
    # A reuse plan never emits runtime_started. A restart may time out
    # establishing the forward while still at the quarantine checkpoint.
    _check(j.get('instanceId') == m.context.instance_id == guest.binding['instance_id']
           and m.context.resource_tag == guest.binding['resource_tag']
           and j.get('oldContainerId') == guest.cid
           and j.get('newContainerId') in (guest.cid, None)
           and not j.get('seedContainerId')
           and not j.get('regenerationTransactionId')
           and j.get('planDigest') == plan.get('planDigest') and plan.get('planDigest')
           and phase in _IN_PLACE_PHASES and completed <= _IN_PLACE_PHASES | {'planned'}
           and ('runtime_started' in completed or
                ('quarantined' in completed and
                 (plan.get('runtimeAction') == 'reuse' or phase == 'quarantined'))),
           'unconfirmed_recovery')
    _check(not any(os.path.lexists(m.context.state_root / name) for name in
                   ('device-regenerate-v3.json', 'device-regenerate-v2.json',
                    'device-regenerate.json')), 'pending_maintenance')
    service = subprocess.run(['systemctl', 'is-active', 'xenoid-panel-script@%d.service' %
                              guest.req['device_id']], capture_output=True, timeout=7, text=True)
    _check(service.returncode == 3 and service.stdout.strip() in ('inactive', 'failed'),
           'worker_busy')
    _leased_record(m, guest.cid, boot=boot, transport_image=transport_image)
    return phase


def _control_failure(result):
    error = result.get('error')
    if isinstance(error, str) and re.fullmatch('[a-z_]{1,40}', error):
        return 'control_unavailable_' + error
    return 'control_unavailable'


def _converge(guest, current, deadline, identity):
    # A running Android alone leaves the previous control-plane boot marker.
    # Only the native executor's final acceptance may publish a new marker.
    m = guest.manager
    started_at = current['State']['StartedAt']
    boot = current['Image'], guest.pid, started_at
    executor = _executor(m, deadline)
    guest.guard()
    _check(not executor.journal.exists(), 'pending_maintenance')
    _ensure_transport(guest, started_at=started_at)
    preview = executor.run(dry_run=True, skip_build=True)
    plan = preview.get('plan') or {}
    _check(preview.get('ok') is True, _control_failure(preview))
    _check(preview.get('resumed') is False
           and plan.get('resolution') == 'complete'
           and plan.get('imageAction') == 'reuse-selected'
           and plan.get('runtimeAction') in ('restart', 'reuse')
           and plan.get('protectionAction') in ('reuse', 'inspect', 'reconcile')
           and plan.get('bootSeedAction') == 'none'
           and plan.get('recreateReasons') == [], 'unsafe_recovery_plan')
    guest.guard()
    result = executor.run(plan=plan, skip_build=True)
    for attempt in range(2):
        error = result.get('error')
        if result.get('ok') is not False or not error or not executor.journal.exists():
            break
        _check(time.monotonic() + 120 < deadline, 'start_budget_exhausted')

        def guard_resume():
            return _guard_journal(guest, executor, plan, boot, transport_image=identity)

        phase = guard_resume()
        google = error == 'google_services_runtime_not_ready' and phase == 'camera_converged'
        if error in ('rootd_unavailable', 'rootd_deploy_failed', 'component_deploy_failed',
                     'daemon_activity_launch_failed'):
            # Native bootstrap's rootd attempts share one 30s budget. Under
            # load it can expire while ADB and the daemon are already up.
            # ADB can also drop during verified deployment or while the
            # daemon's bootstrap Activity is starting. A missing reply does
            # not prove the Activity failed. The native executor rechecks
            # the running service before it decides whether to launch it.
            allowed = ('live_resolved',) if error == 'component_deploy_failed' else (
                'live_resolved', 'components_deployed')
            _check(phase in allowed, _control_failure(result))
            time.sleep(5 * (attempt + 1))
            _check(guard_resume() == phase, 'unconfirmed_recovery')
            _ensure_transport(guest, guard=guard_resume, started_at=started_at)
            _check(_guard_journal(guest, executor, plan, boot) == phase, 'unconfirmed_recovery')
        else:
            _check(google or error in _TRANSPORT_ERRORS, _control_failure(result))
            if attempt:
                time.sleep(3)
            _ensure_transport(guest, guard=guard_resume, renew=True, started_at=started_at)
            # Require a fresh live image proof now that ADB has returned.
            _guard_journal(guest, executor, plan, boot)
        if google:
            # The stock gate itself needs working ADB. Use the same boot's
            # history adapter and only resume after the full gate passes.
            _check(executor.manager.google_services_status(require_runtime=True).get('ok') is True,
                   _control_failure(result))
            _guard_journal(guest, executor, plan, boot)
        result = executor.run(plan=plan, skip_build=True)
        _check(result.get('resumed') is True, 'unconfirmed_recovery')
    _check(result.get('ok') is True and not executor.journal.exists(), _control_failure(result))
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
    deadline = time.monotonic() + 1260  # Reserve three minutes for readback and SSH.
    guest.guard()
    ensure = _prerequisites()
    contract, previous, identity = _image_contract(m, cid)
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
    for attempt in range(2):
        error = started.get('error')
        transport = error in ('daemon_transport_timeout', 'daemon_forward_failed',
                              'daemon_forward_list_failed', 'adb_wait_timeout', 'adb_port_failed')
        if (started.get('ok') is not False or started.get('containerId') != cid
                or not (transport or (not attempt and error in (
                    'statfs_fsid_stage_failed', 'statfs_fsid_runtime_not_running',
                    'runtime_boot_timeout', 'boot_ui_defaults_timeout')))):
            break
        _check((started.get('daemonForward') or {}).get('code') not in (
            'daemon_forward_conflict', 'daemon_forward_table_invalid', 'daemon_transport_owner_changed'),
            'transport_unavailable')
        # A late boot and a subsequent offline ADB are separate failures.
        # Finish setup on the original boot. Never issue another shutdown.
        live, _ = m._owned_container_record(timeout=5)
        _check(live and live['Id'] == cid and live['Image'] == contract['expected_image_id']
               and live['State']['Running'] is True and live['State']['StartedAt']
               and live['State']['StartedAt'] != previous
               and (resumed_at is None or (resumed_at == live['State']['StartedAt']
                                             and live['State']['Pid'] == guest.pid)), 'container_changed')
        resumed_at = live['State']['StartedAt']
        guest.pid = live['State']['Pid']
        guest.guard()
        _booted(guest, repair_input=not attempt)
        guest.guard()
        defaults = getattr(m, '_ensure_initial_boot_ui_defaults', None)
        if error == 'boot_ui_defaults_timeout' or (
                callable(defaults) and error in ('statfs_fsid_runtime_not_running', 'statfs_fsid_stage_failed')):
            # alreadyRunning skips the cold-start default, including when
            # /data or the interface was late. Older runtimes have no such step.
            _check(callable(defaults) and defaults(cid, timeout=30).get('ok') is True,
                   'boot_ui_defaults_unavailable')
        if transport and error != 'adb_port_failed':
            _ensure_transport(guest, renew=True, started_at=resumed_at)
        guest.guard()
        _check(time.monotonic() + 330 < deadline, 'start_budget_exhausted')
        started = m.start_owned_container(wait=True, **contract)
        _check(started.get('alreadyRunning') is True, 'restart_unconfirmed')
        guest.guard()
    start_error = started.get('error')
    reason = ('restart_unconfirmed_' + start_error
              if isinstance(start_error, str) and re.fullmatch('[a-z_]{1,40}', start_error)
              else 'restart_unconfirmed')
    _check(started.get('ok') is True and started.get('containerId') == cid, reason)
    current, _ = m._owned_container_record(timeout=5)
    _check(current and current['Id'] == cid and current['Image'] == contract['expected_image_id']
           and current['State']['StartedAt'] and current['State']['StartedAt'] != previous
           and (resumed_at is None or resumed_at == current['State']['StartedAt'])
           and current['State']['Running'] is True, 'container_changed')
    # Only this verified transition may change PID. Later guards pin the new PID.
    guest.pid = current['State']['Pid']
    guest.guard()
    _booted(guest)
    _converge(guest, current, deadline, identity)
    guest.guard()
    _check(guest.epoch() != epoch, 'epoch_unchanged')
    _booted(guest)
    number = str(guest.req['device_id'])
    status = dict(instance=dict(instanceName='phone-' + number, resourceTag=m.context.resource_tag),
                  runtimeIdentity=dict(containerId=cid, instanceId=m.context.instance_id,
                                       imageId=current['Image']))
    _check(ensure(number, status).get('ok') is True, 'tun_unavailable')
    guest.guard()
    health = m.daemon_client(timeout=12).health(timeout=10)
    if health.get('ok') is not True and (health.get('code') or health.get('error')) in _TRANSPORT_ERRORS:
        _check(time.monotonic() + 120 < deadline, 'start_budget_exhausted')
        _ensure_transport(guest, renew=True, started_at=current['State']['StartedAt'])
        _leased_record(m, cid, boot=(current['Image'], guest.pid, current['State']['StartedAt']))
        health = m.daemon_client(timeout=12).health(timeout=10)
    _check(health.get('ok') is True, 'daemon_unavailable')
    guest.guard()
