"""Private, optional inputs on a new controller. No export or network requests."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
INBOX = Path('/root/xenoid-install')
CONFIG = Path('/etc/xenoid-foxi-network')
STATE = Path('/var/lib/xenoid-fleet-control')
DROPINS = Path('/etc/systemd/system/xenoid-fleet-control.service.d')
CONTROL = 'xenoid-fleetctl'


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def private_entry(path, folder=False, owner=0):
    attrs = path.lstat()
    valid_type = stat.S_ISDIR(attrs.st_mode) if folder else (
        stat.S_ISREG(attrs.st_mode) and attrs.st_nlink == 1)
    check(valid_type and attrs.st_uid == owner and not attrs.st_mode & 0o077,
          'Private inputs must be owned by root, directory 0700 and files 0600')


def read_inputs(inbox, *, owner=0):
    from qa_device_profile import validate_policy
    from proxy_defaults import validate_default
    result = {}
    if not os.path.lexists(inbox):
        return result
    private_entry(inbox, True, owner)
    for name in ('profile-policy', 'proxy-default'):
        path = inbox / (name + '.json')
        if not os.path.lexists(path):
            continue
        private_entry(path, owner=owner)
        check(0 < path.stat().st_size <= 256 * 1024, 'Invalid private input size')
        try:
            raw = json.loads(path.read_bytes())
            if name == 'profile-policy':
                policy = raw.get('policy', raw)
                check('fields' in policy and 'enabled' in policy, 'Incomplete policy')
                result[name] = validate_policy(policy)
                check(result[name]['revision'] <= 2**31 - 1, 'Invalid profile revision')
            else:
                result[name] = validate_default(raw)
        except Exception:
            raise ValueError('Invalid private ' + name + ' document') from None
    return result


def create_private(path, raw, owner, mode):
    with path.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
        os.fchown(stream.fileno(), owner, -1)
        os.fchmod(stream.fileno(), mode)


def create_network(config, owner, url=None):
    config.mkdir(mode=0o755)
    config.chmod(0o755)
    key = Ed25519PrivateKey.generate()
    create_private(config / 'registry.key', key.private_bytes_raw(), owner, 0o400)
    create_private(config / 'registry.pub', key.public_key().public_bytes_raw(), os.geteuid(), 0o644)
    if url:
        create_private(config / 'network-url', url.encode('ascii') + b'\n', owner, 0o400)


def install():
    sys.path.insert(0, str(HERE))
    from chrome_baseline import ARCHIVE_LIMIT, ChromeBaseline
    sys.path.insert(0, '/opt/xenoid-foxi-network')
    from sync import destination

    os.umask(0o077)
    account = pwd.getpwnam(CONTROL)
    values = read_inputs(INBOX)
    url = None
    if os.path.lexists(INBOX / 'network-url'):
        private_entry(INBOX / 'network-url')
        check((INBOX / 'network-url').stat().st_size <= 2049, 'Invalid network endpoint')
        url = destination(INBOX)
    chrome = INBOX / 'chrome-baseline.tar.gz'
    if os.path.lexists(chrome):
        private_entry(chrome)
        check(0 < chrome.stat().st_size <= ARCHIVE_LIMIT, 'Invalid Chrome archive size')
        with chrome.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        ChromeBaseline(str(chrome), digest).validate(lambda: None)
    if os.path.lexists(CONFIG) or STATE.is_symlink() or any(STATE.iterdir()):
        raise RuntimeError('Existing private installation')
    # No secrets in command arguments, process environment, release files or logs.
    child = subprocess.run(['/usr/sbin/runuser', '-u', CONTROL, '--', 'env',
                            'FLEET_CONTROL_DATA=' + str(STATE), sys.executable, '-B',
                            str(HERE / 'seed_shared.py'), '--private-stdin'],
                           input=json.dumps(values, allow_nan=False).encode(), cwd=HERE,
                           capture_output=True, timeout=60)
    check(child.returncode == 0, 'Initial controller state could not be verified')
    create_network(CONFIG, account.pw_uid, url)
    if chrome.exists():
        target = STATE / 'chrome-baseline.tar.gz'
        with chrome.open('rb') as src, target.open('xb') as out:
            shutil.copyfileobj(src, out)
            os.fchown(out.fileno(), account.pw_uid, account.pw_gid)
        ChromeBaseline(str(target), digest).validate(lambda: None)
        create_private(DROPINS / 'chrome.conf', (
            '[Service]\nEnvironment=FLEET_CONTROL_CHROME_BASELINE=' + str(target) +
            '\nEnvironment=FLEET_CONTROL_CHROME_BASELINE_SHA256=' + digest + '\n'
        ).encode(), 0, 0o644)
    print('Profile policy:', 'imported' if 'profile-policy' in values else 'native Android 15 defaults')
    print('Network registry:', 'HTTPS configured, authorization required' if url else 'local signed snapshots')


if __name__ == '__main__':
    try:
        install()
    except Exception as exc:
        sys.exit('Controller bootstrap failed. Check private input files and permissions. ' + type(exc).__name__)
