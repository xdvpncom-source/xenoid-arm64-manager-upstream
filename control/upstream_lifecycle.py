"""CLI compatibility for the official, unmodified Xenoid runtime.

Upstream CLI exit codes, authenticated transports and readiness checks remain
authoritative. Managed starts provision Android's TUN device and WebView
after convergence. Older installations keep their existing dispatch path.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys

SCHEMA = 'dev.xenoid.fleet.official-upstream/v1'
COMMIT = '0a76ed95c3555cce945873b9591fba7e3ea2eb36'
PROFILE = {'archetype': 'pixel-6-pro-a15', 'gpu_mode': 'guest',
           'display_refresh_hz': 60, 'cpus': 2, 'memory_mb': 2048}
MEMORY_PROFILES = (2048, 4096)
BASE_IMAGE = 'redroid/redroid@sha256:b51bde9cef80f7bd7581148192f2b2f4d41f23c6344cfe88eceeb8ddd67490ee'
IMAGE_TAG = 'redroid/redroid:15.0.0_64only-latest'
NAME = re.compile(r'phone-([1-9][0-9]{0,25})\Z')
HEX64 = re.compile(r'[a-f0-9]{64}\Z')
# Deliberately omit the old manager's profile/identity, renderer and advertisement
# workflows. These are native lifecycle/application QA operations only.
QA_COMMANDS = frozenset({'status', 'doctor', 'adb', 'app', 'screenshot', 'ui', 'proxy',
                         'input', 'root', 'logcat', 'view', 'bugreport'})
ANIMATION_SETTINGS = ('window_animation_scale', 'transition_animation_scale',
                      'animator_duration_scale')


def load_descriptor(path: Path) -> dict:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022
                or info.st_size > 65536):
            raise ValueError('Official upstream descriptor is not a trusted regular file')
        raw = stream.read(65537)
        after = os.fstat(stream.fileno())
        identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if len(raw) != info.st_size or identity(info) != identity(after) or identity(info) != identity(path.lstat()):
            raise ValueError('Official upstream descriptor changed during the read')
    value = json.loads(raw)
    if (not isinstance(value, dict) or value.get('schema') != SCHEMA
            or not isinstance(value.get('source_commit'), str)
            or value['source_commit'] != COMMIT
            or not isinstance(value.get('source_repository'), str)
            or value['source_repository'].rstrip('/').removesuffix('.git')
                != 'https://github.com/Umiade/xenoid'
            or type(value.get('memory_mb')) is not int or value['memory_mb'] not in MEMORY_PROFILES
            or any(value.get(key) != expected for key, expected in PROFILE.items() if key != 'memory_mb')
            or value.get('base_image') != BASE_IMAGE):
        raise ValueError('Official upstream descriptor does not match the reviewed Android 15 profile')
    return value


def _cpu_slots(cpus, reserve):
    return max(1, (cpus - reserve) // 2) if cpus >= 2 and cpus > reserve else 0


def installation_memory_mb(marker: Path) -> int:
    """Choose one host profile at installation. Never resize existing devices implicitly."""
    if os.path.lexists(marker):
        return load_descriptor(marker)['memory_mb']
    slots = _cpu_slots(len(os.sched_getaffinity(0)), 1)
    physical_mib = os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE') // 1024**2
    # Leave at least 2 GiB for Linux and its services. Never count zram as
    # physical capacity or reduce the existing CPU-based recommendation.
    return 4096 if slots and physical_mib >= slots * 4096 + 2048 else 2048


def capacity(report: dict, profile=None) -> dict:
    """Preserve the old capacity schema, using the official two-CPU contract."""
    memory_mb = (PROFILE if profile is None else profile)['memory_mb']
    memory_bytes = memory_mb * 1024**2
    result = {**report, 'per_device': {**report['per_device'], 'cpu_count': 2,
                                    'memory_bytes': memory_bytes,
                                    'cpu_limit_is_maximum': True, 'cpu_planning_weight': 2},
              'runtime': {'core': 'official', **PROFILE, 'memory_mb': memory_mb,
                          'preview_fps_policy': 'consumer'}}
    # Keep a conservative two-CPU planning slot on larger hosts. The smallest
    # supported two-CPU host can run one quota-limited guest, sharing the host
    # CPU reserve rather than promising exclusive cores that do not exist.
    budget = report['host']['cpu_count'] - report['reserve']['cpu_count']
    result['max_by_cpu'] = _cpu_slots(report['host']['cpu_count'], report['reserve']['cpu_count'])
    available = report['host']['memory_total_bytes'] - report['reserve']['memory_bytes']
    result['max_by_memory'] = max(0, available // memory_bytes)
    result['cpu_reserve_shared_on_small_host'] = budget == 1 and report['host']['cpu_count'] >= 2
    result['recommended_count'] = min(result['max_by_cpu'], result['max_by_memory'])
    result['swap_capacity_ok'] = report['host']['swap_total_bytes'] >= result['recommended_count'] * result['per_device']['swap_limit_bytes']
    return result


class Lifecycle:
    def __init__(self, upstream, profile, *, error=ValueError):
        self.upstream, self.profile, self.error = upstream, profile, error

    def document(self, command, device_id=None, *, required=True):
        result, code = self.upstream.document(['--json', *command], device_id)
        if required and (code != 0 or result.get('ok') is not True):
            detail = result.get('error') or result.get('errorCode') or 'upstream_operation_failed'
            if not isinstance(detail, str) or not re.fullmatch(r'[A-Za-z0-9_. -]{1,120}', detail):
                detail = 'upstream_operation_failed'
            failure = self.error(f"Official {' '.join(command[:2])} failed ({code}): {detail}")
            failure.document, failure.returncode = result, code or 1
            raise failure
        return result, code

    def registry(self):
        result, _ = self.document(['instance', 'list'])
        rows = result.get('instances')
        if not isinstance(rows, list):
            raise self.error('Official instance registry is missing')
        found = {}
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get('instanceName'), str):
                raise self.error('Official instance registry entry is invalid')
            match = NAME.fullmatch(row['instanceName'])
            if not match:
                continue
            number = match[1]
            if number in found:
                raise self.error('Official instance registry contains duplicate device IDs')
            if row.get('ok') is False or row.get('state') != 'committed':
                raise self.error(f"Official registry entry for phone-{number} is not committed")
            found[number] = row
        return found

    def configuration(self, number):
        result, _ = self.document(['config', 'show'], number)
        config = result.get('config')
        if not isinstance(config, dict):
            raise self.error('Official configuration is missing')
        return config

    def check_profile(self, number, *, no_google=False):
        config = self.configuration(number)
        expected = {'device_archetype': self.profile['archetype'], 'gpu_mode': 'guest',
                    'cpus': 2, 'memory_mb': self.profile['memory_mb'], 'display_refresh_hz': 60,
                    'image': IMAGE_TAG}
        if any(config.get(key) != value for key, value in expected.items()):
            raise self.error('Existing device has a different official profile; no implicit migration is allowed')
        if no_google and config.get('google_services_provider') != 'none':
            raise self.error('Existing Google-services selection cannot be changed by create')

    def ready(self, number):
        status, _ = self.document(['status'], number)
        identity = status.get('runtimeIdentity') or {}
        if (status.get('running') is not True or not HEX64.fullmatch(str(identity.get('containerId', '')))
                or status.get('pendingJournalPhase') or status.get('recommendedAction') != 'no-op'):
            raise self.error('Official runtime has not completed convergence')
        doctor, _ = self.document(['doctor', '--require-runtime'], number)
        # The second observation also detects a concurrent stop/replacement.
        again, _ = self.document(['status'], number)
        if (again.get('running') is not True or again.get('runtimeIdentity') != status.get('runtimeIdentity')
                or again.get('pendingJournalPhase') or again.get('recommendedAction') != 'no-op'):
            raise self.error('Official runtime changed during readiness verification')
        return {'ok': True, 'running': True, 'ready': True, 'status': again, 'doctor': doctor}

    def eco_animations(self, number, ready):
        """Set only standard animation scales after real native readiness."""
        def adb(arguments):
            result, _ = self.document(['adb', 'shell', 'settings', *arguments], number)
            if (type(result.get('returncode')) is not int or result['returncode'] != 0
                    or not isinstance(result.get('stdout'), str)
                    or not isinstance(result.get('stderr'), str) or result['stderr'].strip()
                    or result.get('stdoutTruncated') or result.get('stderrTruncated')):
                raise self.error('Official ADB animation settings response is unverified')
            return result['stdout'].strip()

        def read(key):
            value = adb(['get', 'global', key])
            if value == 'null':
                return None  # Android's unset default is not an explicit zero.
            try:
                scale = float(value)
            except ValueError:
                raise self.error('Official animation scale readback is not numeric') from None
            if not math.isfinite(scale):
                raise self.error('Official animation scale readback is not finite')
            return scale

        before = {key: read(key) for key in ANIMATION_SETTINGS}
        changed = [key for key in ANIMATION_SETTINGS if before[key] != 0]
        for key in changed:
            adb(['put', 'global', key, '0'])
        if any(read(key) != 0 for key in ANIMATION_SETTINGS):
            raise self.error('Official animation scale readback did not confirm zero')
        after, _ = self.document(['status'], number)
        if (after.get('running') is not True or after.get('pendingJournalPhase')
                or after.get('recommendedAction') != 'no-op'
                or after.get('runtimeIdentity') != ready['status'].get('runtimeIdentity')):
            raise self.error('Official runtime changed during animation settings verification')
        return {**ready, 'status': after, 'eco': {'animation_scales': {
            key: 0 for key in ANIMATION_SETTINGS}, 'changed': changed, 'verified': True}}

    def _up(self, number):
        self.document(['up'], number)
        ready = self.ready(number)
        # Docker recreates /dev on each boot. Never provision from health/list.
        try:
            ensure = runpy.run_path(str(Path(__file__).with_name('android_tun.py')))['ensure']
            tun = ensure(number, ready['status'])
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            reason = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            raise self.error(f'Android /dev/tun provisioning failed ({reason})') from exc
        try:
            ensure_webview = runpy.run_path(str(Path(__file__).with_name('android_webview.py')))['ensure']
            webview = ensure_webview(number, ready['status'])
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            reason = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            raise self.error(f'Android WebView provisioning failed ({reason})') from exc
        return self.eco_animations(number, {**ready, 'androidTun': tun, 'androidWebView': webview})

    def create(self, number, *, no_google=False):
        rows = self.registry()
        if number not in rows:
            command = ['init', '--archetype', self.profile['archetype'], '--backend', 'linux-docker',
                       '--gpu-mode', 'guest', '--cpus', '2', '--memory-mb', str(self.profile['memory_mb']),
                       '--display-refresh-hz', '60', '--image', IMAGE_TAG]
            if no_google:
                command.append('--no-google-services')
            self.document(command, number)
            if number not in self.registry():
                raise self.error('Official initialization did not publish the expected instance')
        self.check_profile(number, no_google=no_google)
        return self._up(number)

    def start(self, number):
        self.check_profile(number)
        return self._up(number)

    def stop(self, number):
        result, _ = self.document(['stop'], number)
        status, _ = self.document(['status'], number)
        if status.get('running') is not False:
            raise self.error('Official stop did not confirm a stopped runtime')
        return {'ok': True, 'running': False, 'ready': False, 'result': result, 'status': status}

    def listing(self):
        devices = []
        for number, row in sorted(self.registry().items(), key=lambda item: int(item[0])):
            status, code = self.document(['status'], number, required=False)
            ready = (code == 0 and status.get('ok') is True and status.get('running') is True
                     and status.get('recommendedAction') == 'no-op' and not status.get('pendingJournalPhase'))
            devices.append({**row, 'id': int(number), 'ok': code == 0 and status.get('ok') is True,
                            'status': status, 'running': status.get('running'), 'ready': ready})
        return {'ok': all(row['ok'] for row in devices), 'devices': devices}

    def run(self, number, command):
        if command in (['up'], ['start']):
            return self.start(number)
        if command == ['stop']:
            return self.stop(number)
        if command in (['health'], ['health', '--json']):
            return self.ready(number)
        if not command or command[0] not in QA_COMMANDS:
            raise self.error('This command is not part of the official lifecycle/application QA adapter')
        if command[0] == 'proxy':
            operation = command[1:2]
            allowed = operation in (['status'], ['on'], ['off'])
            if operation == ['set']:
                files = [i for i, value in enumerate(command) if value == '--source-file']
                allowed = (len(files) == 1 and files[0] + 1 < len(command)
                           and bool(command[files[0] + 1]) and not command[files[0] + 1].startswith('-')
                           and '--stdin' not in command and '--prompt' not in command)
            if not allowed:
                raise self.error('Proxy configuration requires the official --source-file path; clear/select are outside this adapter')
        if command[0] in ('status', 'doctor'):
            result, _ = self.document(command, number)
            return result
        result, _ = self.document(command, number)
        return result


def execute(args, command, upstream, profile, *, ids, lock, error=ValueError, validate):
    lifecycle = Lifecycle(upstream, profile, error=error)
    if args.action == 'list':
        result = lifecycle.listing()
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print('ID\tINSTANCE\tRUNTIME\tNEXT ACTION')
            for row in result['devices']:
                status = row['status']; state = 'running' if row['running'] is True else 'stopped' if row['running'] is False else 'unknown'
                print(f"{row['id']}\t{row['instanceName']}\t{state}\t{status.get('recommendedAction', '-')}")
        return int(not result['ok'])
    if args.action not in ('create', 'delete', 'run', 'health', 'start', 'stop', 'screenshot', 'adb'):
        raise error('The legacy QA/renderer/profile addons are unavailable with the official core')
    if args.action == 'create' and getattr(args, 'profile', None) is not None:
        raise error('Custom identity/profile application is outside this lifecycle adapter')
    chosen = ids(args.ids) if args.ids != 'all' else sorted(lifecycle.registry(), key=int)
    if args.action in ('screenshot', 'adb') and len(chosen) != 1:
        raise error('Screenshot and ADB QA require exactly one device')
    if args.action == 'run':
        # Keep the existing manager's global-ADB and multi-device input guard.
        from_command = command
    elif args.action == 'screenshot':
        from_command = ['screenshot', '--out', args.out, '--max-size', str(args.max_size),
                        '--format', args.image_format, '--quality', str(args.quality)]
    elif args.action == 'adb':
        from_command = ['adb', *args.adb_args]
    else:
        from_command = [args.action]
    if args.action in ('run', 'adb'):
        validate(from_command, multiple=len(chosen) > 1)
    failed = False
    for number in chosen:
        try:
            with lock(number):
                if args.action == 'create':
                    result = lifecycle.create(number, no_google=args.no_google_services)
                elif args.action == 'delete':
                    result, _ = lifecycle.document(['delete'] if args.yes else ['delete', '--dry-run'], number)
                else:
                    result = lifecycle.run(number, from_command)
                print(json.dumps(result, sort_keys=True), flush=True)
        except (OSError, ValueError, error) as exc:
            failure = getattr(exc, 'document', None)
            if isinstance(failure, dict):
                print(json.dumps(failure, sort_keys=True), flush=True)
            else:
                print(json.dumps({'ok': False, 'error': 'fleet_compatibility_error', 'message': str(exc)},
                                 sort_keys=True), flush=True)
            print(f'phone-{number}: {exc}', file=sys.stderr, flush=True)
            failed = True
    return int(failed)
