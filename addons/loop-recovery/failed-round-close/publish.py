"""Plan/apply local controller sources only; never SSH, queue or touch Android."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

import build_package as build


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def read(path, *, missing=False, owner=0):
    if not os.path.lexists(path):
        build.need(missing, 'source_missing'); return None, {'present': False}
    a = path.lstat()
    build.need(stat.S_ISREG(a.st_mode) and a.st_uid == owner and a.st_nlink == 1
               and not a.st_mode & 0o022 and a.st_size <= 4 * 1024 * 1024, 'source_untrusted')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno()); data = stream.read(4 * 1024 * 1024 + 1)
        after = os.fstat(stream.fileno())
    key = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
                     s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    build.need(key(a) == key(opened) == key(after) == key(path.lstat()) and len(data) == a.st_size,
               'source_changed')
    return data, {'present': True, 'device': a.st_dev, 'inode': a.st_ino,
                  'mode': oct(stat.S_IMODE(a.st_mode)), 'uid': a.st_uid, 'gid': a.st_gid,
                  'links': a.st_nlink, 'bytes': a.st_size, 'mtime_ns': a.st_mtime_ns,
                  'ctime_ns': a.st_ctime_ns, 'sha256': build.sha(data)}


def root_identity(path, *, owner=0):
    """Bind a root-owned current-release link and its trusted target directories."""
    first = path.lstat(); parent = path.parent.resolve(strict=True)
    target = path.resolve(strict=True)
    build.need(parent == target.parent or parent in target.parents, 'destination_outside_release_parent')
    link = None
    if stat.S_ISLNK(first.st_mode):
        build.need(first.st_uid == owner and first.st_nlink == 1, 'destination_link_untrusted')
        link = {'device': first.st_dev, 'inode': first.st_ino, 'uid': first.st_uid,
                'gid': first.st_gid, 'mtime_ns': first.st_mtime_ns, 'ctime_ns': first.st_ctime_ns,
                'value': os.readlink(path)}
    else:
        build.need(stat.S_ISDIR(first.st_mode), 'destination_root_untrusted')
    directories = {}
    current = target
    while True:
        info = current.lstat()
        build.need(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022,
                   'destination_root_untrusted')
        directories[str(current)] = {'device': info.st_dev, 'inode': info.st_ino,
                                     'mode': oct(stat.S_IMODE(info.st_mode)), 'uid': info.st_uid, 'gid': info.st_gid}
        if current == parent:
            break
        current = current.parent
    after = path.lstat()
    build.need((first.st_dev, first.st_ino, first.st_mode, first.st_uid, first.st_gid)
               == (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid),
               'destination_root_changed')
    if link is not None:
        build.need(link['value'] == os.readlink(path) and link['mtime_ns'] == after.st_mtime_ns
                   and link['ctime_ns'] == after.st_ctime_ns, 'destination_root_changed')
    return {'logical': str(path), 'target': str(target), 'link': link, 'directories': directories}


def plan(stage, controller, bridge, hosts, guards, *, owner=0):
    build.need(type(hosts) is list and hosts and len(hosts) == len(set(hosts))
               and all(type(h) is int and h > 0 for h in hosts), 'host_selection_invalid')
    roots = {str(root): root_identity(root, owner=owner) for root in (controller, bridge)}
    manifest_raw, _ = read(stage / 'source-release.json', owner=owner)
    manifest = json.loads(manifest_raw)
    build.need(manifest.get('schema') == 'dev.xenoid.failed-round-close-source-release/v1'
               and manifest.get('controller_before') == build.BEFORE
               and manifest.get('native_before') == build.OLD_PINS
               and manifest.get('prior_package_sha256') == build.OLD_PACKAGE,
               'release_manifest_changed')
    derived = build.sha(build.encoded({'before_package': build.OLD_PACKAGE, 'before': build.OLD_PINS,
                                     'after': manifest['native_after'], 'purpose': 'completed_failed_round_cleanup_v1'}))
    build.need(manifest['package_sha256'] == derived, 'release_package_changed')
    old_raw, _ = read(controller / '.orphan-permission-config.json', owner=owner)
    old = json.loads(old_raw)
    build.need(old.get('schema') == 'dev.xenoid.orphan-permission-distribution/v1'
               and old.get('package_sha256') == build.OLD_PACKAGE and type(old.get('hosts')) is list
               and len(old['hosts']) == len(set(old['hosts']))
               and all(type(h) is int and h > 0 for h in old['hosts'])
               and set(hosts) <= set(old['hosts']), 'prior_enrollment_changed')
    build.need(type(guards) is dict and 16 <= len(guards) <= 64, 'source_guard_inventory_invalid')
    before = {}; locations = {}
    allowed_roots = {controller.resolve(strict=True), bridge.resolve(strict=True)}
    for name, pin in guards.items():
        p = Path(name)
        build.need(p.parent.resolve(strict=True) in allowed_roots and re.fullmatch('[A-Za-z0-9._-]{1,160}', p.name),
                   'source_guard_path_invalid')
        location = (str(p.parent.resolve(strict=True)), p.name)
        build.need(location not in locations, 'duplicate_source_guard_alias')
        locations[location] = name
        _, info = read(p, missing=pin is None, owner=owner)
        build.need((not info['present'] if pin is None else info.get('sha256') == pin), 'source_guard_changed')
        before[name] = info
    registry = encoded({'schema': 'dev.xenoid.failed-round-close-distribution/v1',
                        'package_sha256': derived, 'hosts': sorted(hosts)})
    def destination(name):
        root = bridge if name in ('compatibility.py', 'host.py') else controller
        key = (str(root.resolve(strict=True)), name)
        build.need(key in locations, 'destination_missing_from_guard_inventory')
        return locations[key]
    contents = {}; after = {}
    for name, pin in manifest['controller_after'].items():
        data, _ = read(stage / 'controller' / name, owner=owner)
        build.need(build.sha(data) == pin, 'staged_source_changed')
        contents[destination(name)] = data
    contents[destination(build.REGISTRY)] = registry
    for path, data in contents.items():
        build.need(path in before, 'destination_missing_from_guard_inventory')
        after[path] = {'sha256': build.sha(data), 'mode': '0o644' if path.endswith('.json') else '0o755'}
    old_code = all(before[destination(n)].get('sha256') == pin
                   for n, pin in build.BEFORE.items())
    new_code = all(before[path].get('sha256') == info['sha256'] for path, info in after.items()
                   if not path.endswith(build.REGISTRY))
    interim_code = all(before[destination(n)].get('sha256') == pin for n, pin in build.INTERIM_BEFORE.items())
    if interim_code:
        prior_data, _ = read(Path(destination(build.REGISTRY)), owner=owner)
        prior_registry = json.loads(prior_data)
        build.need(prior_registry.get('schema') == 'dev.xenoid.failed-round-close-distribution/v1'
                   and prior_registry.get('package_sha256') == build.INTERIM_PACKAGE
                   and all(before[destination(alias)].get('sha256') == build.INTERIM_PINS[n]
                           for n, alias in build.ALIASES.items()), 'interim_controller_preimage_changed')
    build.need(old_code or new_code or interim_code, 'mixed_controller_preimage')
    if old_code:
        build.need(not before[destination(build.REGISTRY)]['present']
                   and all(not before[destination(alias)]['present'] for alias in build.ALIASES.values()),
                   'partial_controller_publication')
    changed = [p for p, value in after.items() if before[p].get('sha256') != value['sha256']
               or before[p].get('mode') != value['mode']]
    doc = {'schema': 'dev.xenoid.failed-round-close-controller-plan/v1', 'package_sha256': derived,
           'hosts': sorted(hosts), 'before': before, 'after': after, 'changed': sorted(changed),
           'source_release_sha256': build.sha(manifest_raw), 'roots': roots, 'app_data_clear': False,
           'android_restart': False, 'native_actions': False}
    build.need({str(root): root_identity(root, owner=owner) for root in (controller, bridge)} == roots,
               'destination_root_changed')
    return doc, contents


def quiet():
    for name in ('xenoid-fleet-control.service', 'xenoid-qa-recovery.service', 'xenoid-qa-recovery.timer'):
        result = subprocess.run(['systemctl', 'show', name, '--property=ActiveState,MainPID,ControlPID,Job'],
                                capture_output=True, timeout=5)
        build.need(result.returncode == 0 and not result.stderr, 'service_status_unavailable')
        value = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
        build.need(value.get('ActiveState') in ('inactive', 'failed') and value.get('MainPID', '0') == '0'
                   and value.get('ControlPID', '0') == '0' and not value.get('Job'), 'services_not_quiet')


def sync(path):
    fd = os.open(path.resolve(strict=True), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as stream:
        os.fchmod(stream.fileno(), mode); stream.write(data); stream.flush(); os.fsync(stream.fileno())
    sync(path.parent)


def apply(doc, contents, archive, *, owner=0):
    quiet(); build.need(doc['changed'], 'nothing_to_publish')
    def roots_current():
        build.need({path: root_identity(Path(path), owner=owner) for path in doc['roots']} == doc['roots'],
                   'destination_root_changed')
    roots_current()
    build.need(not os.path.lexists(archive), 'publication_archive_already_exists')
    for path, info in doc['before'].items():
        build.need(read(Path(path), missing=True, owner=owner)[1] == info, 'source_preimage_changed')
    archive.mkdir(mode=0o700); sync(archive.parent)
    create(archive / 'plan.json', encoded(doc), 0o600)
    for index, path in enumerate(doc['changed']):
        data, info = read(Path(path), missing=True, owner=owner)
        if info['present']:
            create(archive / ('before-' + str(index) + '.bin'), data, 0o600)
    progress = dict(doc['before'])
    # Aliases first, controller last; all relevant services remain stopped.
    order = sorted(doc['changed'], key=lambda p: (Path(p).name == 'device_scripts.py', p))
    for index, name in enumerate(order):
        quiet(); roots_current()
        for path, info in progress.items():
            build.need(read(Path(path), missing=True, owner=owner)[1] == info, 'publication_raced')
        destination = Path(name)
        parent = destination.parent.resolve(strict=True)
        build.need(parent in {Path(value['target']) for value in doc['roots'].values()},
                   'destination_parent_changed')
        physical = parent / destination.name
        temporary = parent / ('.failed-round-source-' + build.sha(encoded(doc))[:16] + '-' + str(index))
        create(temporary, contents[name], int(doc['after'][name]['mode'], 8))
        roots_current(); os.replace(temporary, physical); sync(parent)
        data, progress[name] = read(destination, owner=owner)
        build.need(data == contents[name], 'publication_readback_changed')
    quiet(); roots_current()
    for path, info in progress.items():
        build.need(read(Path(path), missing=True, owner=owner)[1] == info, 'publication_final_drift')
    result = {'schema': 'dev.xenoid.failed-round-close-controller-publication/v1', 'ok': True,
              'plan_sha256': build.sha(encoded(doc)), 'package_sha256': doc['package_sha256'],
              'hosts': doc['hosts'], 'changed': doc['changed'], 'files_after': progress,
              'native_actions': False, 'app_data_clear': False, 'android_restart': False}
    create(archive / 'result.json', encoded(result), 0o600)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', type=Path, required=True)
    parser.add_argument('--controller', type=Path, required=True)
    parser.add_argument('--bridge', type=Path, required=True)
    parser.add_argument('--hosts', type=int, nargs='+', required=True)
    parser.add_argument('--guard-source', type=Path, required=True)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--expected-plan-sha256')
    parser.add_argument('--archive', type=Path)
    args = parser.parse_args()
    guards = json.loads(args.guard_source.read_bytes())
    doc, contents = plan(args.stage, args.controller, args.bridge, args.hosts, guards)
    if args.apply:
        build.need(args.expected_plan_sha256 == build.sha(encoded(doc)) and args.archive is not None, 'publication_plan_unapproved')
        print(json.dumps(apply(doc, contents, args.archive), sort_keys=True))
    else:
        print(json.dumps({'read_only': True, 'plan_sha256': build.sha(encoded(doc)), 'plan': doc}, sort_keys=True))


if __name__ == '__main__':
    main()
