"""Reconcile the paired installation's network registry, without shipping a destination or credentials."""
import base64
import collections
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path('/var/lib/xenoid-foxi-network')
CONFIG = Path('/etc/xenoid-foxi-network')
HERE = Path(__file__).resolve().parent
POLICY = 'foxi32-picker-v1'
DENIED = {'apk-binding', 'apk-sha', 'package', 'apk-file', 'pref-owner', 'no-prefs', 'no-selector'}


def save(path, data):
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as out:
        try:
            json.dump(data, out, sort_keys=True, separators=(',', ':'), allow_nan=False)
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, path)
        finally:
            Path(out.name).unlink(missing_ok=True)


def valid(value):
    return isinstance(value, str) and bool(re.fullmatch('[a-f0-9]{64}', value))


def reconcile(slots, old, results, now):
    """Retain a recent confirmation for an outage, never for a changed binding."""
    devices = {}
    errors = collections.Counter()
    proxy = 0
    for host, ids in slots.items():
        result = results.get(host, {})
        observed = result.get('items', [])
        items = {d['id']: d for d in observed}
        if len(items) != len(observed) or any(type(i) is not int or i not in ids for i in items):
            raise ValueError('Unexpected inventory')
        for number in ids:
            key = f'{host}:{number}'
            item = items.get(number, {})
            prior = old.get(key, {})
            proxy += int(item.get('proxy') is True)
            if valid(item.get('digest')) and valid(item.get('checked')) and item.get('proxy') is True:
                devices[key] = dict(digest=item['digest'], checked=item['checked'], seen=now)
                continue
            reason = item.get('error', result.get('err', 'unavailable'))
            errors[reason if reason in DENIED else 'unavailable'] += 1
            if (prior and reason not in DENIED and valid(prior.get('digest')) and valid(prior.get('checked'))
                    and 0 <= now - prior['seen'] < 900
                    and item.get('checked', prior['checked']) == prior['checked']):
                devices[key] = prior
    if len(set(d['digest'] for d in devices.values())) != len(devices):
        raise ValueError('Duplicate network selector')
    return devices, errors, proxy


def destination(config):
    path = config / 'network-url'
    if not path.exists():
        return None
    address = path.read_text().strip()
    parts = urllib.parse.urlsplit(address)
    if (parts.scheme != 'https' or not parts.hostname or parts.username is not None
            or parts.password is not None or parts.fragment or parts.query or not parts.path.startswith('/')
            or not address.isascii() or any(ord(char) <= 32 or ord(char) == 127 for char in address)
            or len(address) > 2048):
        raise ValueError('Expected an HTTPS registry endpoint without credentials')
    return address


def signed(slots, now, config):
    if (len(slots) > 2048 or any(not re.fullmatch(r'[1-9]\d{0,9}:(?:[1-9]\d?|100)', k)
            or not valid(v) for k, v in slots.items()) or len(set(slots.values())) != len(slots)):
        raise ValueError('Invalid registry')
    obj = dict(version=1, policy=POLICY, time=now, slots=slots)
    raw = json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('ascii')
    key = Ed25519PrivateKey.from_private_bytes((config / 'registry.key').read_bytes())
    signature = key.sign(raw)
    Ed25519PublicKey.from_public_bytes((config / 'registry.pub').read_bytes()).verify(signature, raw)
    return base64.b64encode(signature + raw)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def send(address, envelope):
    req = urllib.request.Request(address, data=envelope, headers={
        'Content-Type': 'application/octet-stream',
        'User-Agent': 'Xenoid-Fleet-Network/1.0 (Foxi signed registry sync)'})
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    until = time.monotonic() + 30
    while True:
        left = until - time.monotonic()
        if left <= 0:
            raise TimeoutError('Network profile confirmation expired')
        with client.open(req, timeout=min(10, left)) as res:
            if res.status != 200 or res.read(128).strip() != hashlib.sha256(envelope).hexdigest().encode():
                raise OSError('Invalid registry receipt')
            active = res.headers.get('X-Xenoid-Active')
        if active == 'yes':
            return
        if active != 'pending' or time.monotonic() + 4 >= until:
            raise OSError('Network profile activation unconfirmed')
        time.sleep(4)


def synchronize(service, root=ROOT, config=CONFIG, publish=send):
    address = destination(config)
    # A local signed snapshot must never satisfy the controller's remote API
    # acknowledgment check. Only a confirmed remote response creates cache.json.
    cache = root / 'cache.json'
    local = root / 'local.json'
    checkpoint = cache if address else local
    old = json.loads(checkpoint.read_bytes()) if checkpoint.is_file() else {}
    endpoint_id = hashlib.sha256(address.encode()).hexdigest() if address else None
    if old.get('endpoint') != endpoint_id:
        old = {}
    slots = service.SLOTS
    previous = old.get('devices', {})
    observations = service.scan(list(slots), (HERE / 'host.py').read_text(), previous, logs=False) if slots else {}
    now = int(time.time())
    hosts = sum('items' in row for row in observations.values())
    devices, errors, proxy = reconcile(slots, previous, observations, now)
    selected = {k: v['digest'] for k, v in devices.items()}
    status = dict(at=now, hosts=hosts, selected=len(selected), fresh=sum(map(len, slots.values())) - sum(errors.values()),
                  errors=dict(errors), proxy=proxy, mode='remote' if address else 'local', active=False)
    if not address and cache.exists():
        save(cache, dict(active=False, published={}, devices={}, sent=0))
    if slots and not hosts:
        save(root / 'status.json', dict(status, state='offline'))
        raise RuntimeError('No fresh host snapshots')
    envelope = signed(selected, now, config)
    save(local, dict(devices=devices, signed=envelope.decode('ascii'), updated=now))
    if not slots:
        status['state'] = 'idle'
    elif not address:
        status['state'] = 'local'
    else:
        sent = old.get('sent', 0)
        if selected != old.get('published') or not 0 <= now - sent < 240 or old.get('active') is not True:
            save(root / 'status.json', dict(status, state='awaiting-receipt'))
            # Revoke stale observations before a rejected or timed-out update.
            save(cache, dict(active=False, devices=devices, published={}, sent=0, endpoint=endpoint_id))
            publish(address, envelope)
            sent = int(time.time())
        save(cache, dict(devices=devices, published=selected, sent=sent, active=True, endpoint=endpoint_id))
        status.update(state='confirmed', active=True, last_ack=sent)
    save(root / 'status.json', status)
    return status


def main():
    os.umask(0o077)
    with (ROOT / 'sync.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        import inventory
        print(json.dumps(synchronize(inventory)))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        sys.exit('Network sync failed: ' + type(error).__name__)
