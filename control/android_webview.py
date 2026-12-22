"""Repair the missing WebView ABI on the official Android 15 ARM64 image.

Use the signed APK already on the read-only product partition. An ordinary
replacement without --abi leaves primaryCpuAbi unset on this image.
"""
import json
import re
import subprocess
import time


PACKAGE = 'com.android.webview'
APK = '/system/product/app/webview/webview.apk'
APK_SHA256 = '6905bb43b4219378c1860d9bc65f7346282121d6e0dfc9d259d47d55c1ef9977'
APK_SIZE = 198833725
VERSION = '661308801'
ABI = 'arm64-v8a'
DOCKER = ('docker', '--context', 'default')


def require(condition, reason):
    if not condition:
        raise RuntimeError('android_webview_' + reason)


def docker(*args, timeout=12):
    result = subprocess.run([*DOCKER, *args], capture_output=True, text=True, timeout=timeout)
    require(result.returncode == 0, 'command_failed')
    return result.stdout.strip()


def package_state(shell):
    path = shell('pm', 'path', '--user', '0', PACKAGE)
    require(path.startswith('package:/') and '\n' not in path, 'package_path')
    path = path.removeprefix('package:')
    # An updated system app also has a second, hidden entry for the original.
    info = shell('dumpsys', 'package', PACKAGE).partition('Hidden system packages:')[0]

    def field(pattern):
        match = re.search(pattern, info, re.M)
        require(match, 'package_metadata')
        return match.group(1)

    require(field(r'^\s*codePath=(\S+)$') == path.rsplit('/', 1)[0], 'package_changed')
    require(re.search(r'^\s*User 0: .*\binstalled=true hidden=false suspended=false\b.*\benabled=[01]\b',
                      info, re.M),
            'package_unavailable')
    return {
        'path': path,
        'version': field(r'^\s*versionCode=(\d+)\b'),
        'abi': field(r'^\s*primaryCpuAbi=(\S+)$'),
        'uid': field(r'^\s*appId=(\d+)$'),
        'data': field(r'^\s*User 0: (ceDataInode=\d+ deDataInode=\d+)\b'),
    }


def provider(shell):
    status = shell('dumpsys', 'webviewupdate')
    current = re.search(r'Current WebView package \(name, version\): \(([^,]+), ', status)
    return current.group(1) if current else None


def provision(shell, checkpoint):
    # On a cold boot Android can accept commands before the provider is selected.
    deadline = time.monotonic() + 30
    while shell('getprop', 'sys.boot_completed') != '1':
        require(time.monotonic() < deadline, 'boot_incomplete')
        time.sleep(1)
    while not (selected := provider(shell)):
        require(time.monotonic() < deadline, 'provider_unavailable')
        time.sleep(1)
    if selected != PACKAGE:
        return {'ok': True, 'changed': False, 'applicable': False}
    old = package_state(shell)
    if old['version'] != VERSION:
        return {'ok': True, 'changed': False, 'applicable': False}

    changed = old['abi'] == 'null'
    if changed:
        require(old['path'] == APK, 'unexpected_source')
        require(shell('getprop', 'ro.product.cpu.abilist') == ABI
                and shell('am', 'get-current-user') == '0', 'profile_mismatch')
        require(shell('sha256sum', APK).split()[:1] == [APK_SHA256], 'apk_mismatch')
        # Recheck the target immediately before the only mutating operation.
        checkpoint()
        require(provider(shell) == PACKAGE and package_state(shell) == old, 'package_changed')
        command = f'pm install -r --user 0 --abi {ABI} --pkg {PACKAGE} -S {APK_SIZE} < {APK}'
        require(shell('sh', '-c', command, timeout=65) == 'Success', 'install_failed')
        now = package_state(shell)
        require(all(now[k] == old[k] for k in ('uid', 'data', 'version')), 'identity_changed')
        require(now['path'].startswith('/data/app/') and now['path'].endswith('/base.apk')
                and shell('sha256sum', now['path']).split()[:1] == [APK_SHA256], 'readback_mismatch')
    else:
        now = old
    require(now['abi'] == ABI, 'abi_unresolved')
    # webviewupdate counts even a failed RELRO attempt as finished. Wait for
    # the actual Chromium mapping in the provider's separate zygote process.
    probe = ('p=$(pidof webview_zygote) && [ -n "$p" ] && '
             '[ -s /data/misc/shared_relro/libwebviewchromium64.relro ] && '
             'grep -Fq "$1" "/proc/$p/maps" && echo ready || echo waiting')
    deadline = time.monotonic() + 20
    while shell('sh', '-c', probe, 'webview-probe', now['path']) != 'ready':
        require(time.monotonic() < deadline, 'preload_failed')
        time.sleep(0.5)
    require(provider(shell) == PACKAGE and package_state(shell) == now, 'package_changed')
    return {'ok': True, 'ready': True, 'changed': changed, 'abi': ABI, 'versionCode': int(VERSION)}


def ensure(number, status):
    """Use only the full container ID pinned by the managed start."""
    runtime = status.get('runtimeIdentity') or {}
    instance = status.get('instance') or {}
    require(isinstance(runtime, dict) and isinstance(instance, dict), 'instance_mismatch')
    cid = runtime.get('containerId')
    require(isinstance(cid, str) and re.fullmatch('[a-f0-9]{64}', cid)
            and re.fullmatch(r'sha256:[a-f0-9]{64}', str(runtime.get('imageId')))
            and re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', str(runtime.get('instanceId')))
            and re.fullmatch(r'[a-f0-9]{12}', str(instance.get('resourceTag')))
            and instance.get('instanceName') == f'phone-{number}', 'instance_mismatch')

    def identity():
        items = json.loads(docker('inspect', '--type=container', cid))
        require(isinstance(items, list) and len(items) == 1, 'container_unavailable')
        item = items[0]
        labels = item.get('Config', {}).get('Labels') or {}
        state = item.get('State') or {}
        require(item.get('Id') == cid and item.get('Image') == runtime.get('imageId')
                and labels.get('dev.xenoid.owner') == 'xenoid'
                and labels.get('dev.xenoid.instance_name') == instance['instanceName']
                and labels.get('dev.xenoid.instance_id') == runtime.get('instanceId')
                and labels.get('dev.xenoid.resource_tag') == instance.get('resourceTag')
                and state.get('Running') is True and type(state.get('Pid')) is int and state['Pid'] > 1
                and isinstance(state.get('StartedAt'), str) and state['StartedAt'],
                'container_conflict')
        return state['Pid'], state['StartedAt']

    owner = identity()

    def checkpoint():
        require(identity() == owner, 'runtime_changed')

    def shell(*args, **kwargs):
        return docker('exec', cid, *args, **kwargs)

    result = provision(shell, checkpoint)
    checkpoint()
    return result
