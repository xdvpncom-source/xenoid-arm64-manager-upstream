"""Host-side publication for empty directories or exact retries, with no upgrades."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


def need(condition):
    if not condition:
        raise RuntimeError('fresh_worker_source_or_directory_changed')


def publish(base, files, pins, *, owner=0):
    need(files.keys() == pins.keys() and 'script_host.py' in pins)
    for name, data in files.items():
        need(re.fullmatch(r'[a-z][a-z0-9_-]*\.(py|json)', name)
             and hashlib.sha256(data.encode()).hexdigest() == pins[name])

    def trusted(path):
        info = path.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022)
        return info

    def check(name):
        target = base / name
        info = target.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == mode(name) and info.st_size == len(files[name].encode())
             and target.read_bytes() == files[name].encode())

    def mode(name):
        return 0o644 if name.endswith('.json') else 0o755

    trusted(base.parent)
    base.mkdir(mode=0o755, exist_ok=True)
    identity = trusted(base)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(base / '.installer-lock', flags, 0o600), 'r+b') as lock:
        info = os.fstat(lock.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
             and not info.st_mode & 0o022)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        need(os.path.samestat(identity, trusted(base)))
        entries = {p.name for p in base.iterdir()} - {'.installer-lock'}
        installed = 'script_host.py' in entries
        if installed:
            # Running workers can have runtime state beside the helper files.
            # Never refresh or overwrite anything in an occupied installation.
            for name in files:
                check(name)
            return
        need(entries <= files.keys())
        for name in entries:
            check(name)
        # Publish helpers first. A retry can only complete identical bytes.
        for name in sorted(files.keys() - entries, key=lambda n: (n == 'script_host.py', n)):
            with tempfile.NamedTemporaryFile(dir=base) as temp:
                temp.write(files[name].encode())
                temp.flush()
                os.fchmod(temp.fileno(), mode(name))
                os.fsync(temp.fileno())
                os.link(temp.name, base / name)
            check(name)
        fd = os.open(base, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def publish_policy(base, destination, policy, *, owner=0):
    """Use only the verified policy module. Do not downgrade or replace conflicting state."""
    if policy is None:
        return
    import runpy
    sys.path.insert(0, str(base))
    validate = runpy.run_path(str(base / 'qa_device_profile.py'))['validate_policy']
    value = validate(policy)
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    need(value == policy and len(raw) <= 192 * 1024)
    parent = destination.parent
    parent.mkdir(exist_ok=True, mode=0o755)
    info = parent.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022)
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(destination):
            info = destination.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
                 and not info.st_mode & 0o077 and info.st_size <= 256 * 1024)
            previous = json.loads(destination.read_bytes())
            if previous == policy:
                return
            need(previous.get('schema') == value['schema']
                 and type(previous.get('revision')) is int
                 and previous['revision'] < value['revision'])
        with tempfile.NamedTemporaryFile(dir=parent, delete=False) as handle:
            try:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
                os.replace(handle.name, destination)
                os.fsync(fd)
            finally:
                Path(handle.name).unlink(missing_ok=True)
    finally:
        os.close(fd)


if __name__ == '__main__':
    pins = json.loads(sys.argv[1])
    request = json.load(sys.stdin)
    base = Path('/opt/xenoid-fleet/panel-scripts')
    publish(base, request['files'], pins)
    publish_policy(base, Path('/etc/xenoid-fleet/device-profile-policy.json'), request['policy'])
    print(pins['script_host.py'])
