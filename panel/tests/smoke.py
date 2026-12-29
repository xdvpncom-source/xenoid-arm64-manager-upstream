"""Run only on the newly provisioned, disposable Ubuntu CI runner."""
import hashlib
import sqlite3
import sys
import subprocess
from importlib.metadata import version
from http.cookiejar import CookieJar
import json
from pathlib import Path
import re
import ssl
import stat
from urllib import request

cfg = Path('/etc/xenoid-fleet-panel')
credential = cfg / 'admin-password'
assert stat.S_IMODE(credential.stat().st_mode) == 0o640
assert stat.S_IMODE((cfg / 'server.key').stat().st_mode) == 0o600
tls = ssl.create_default_context(cafile=str(cfg / 'server.crt'))
client = request.build_opener(request.ProxyHandler({}), request.HTTPSHandler(context=tls),
                              request.HTTPCookieProcessor(CookieJar()))


def fetch(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = request.Request('https://127.0.0.1:9449' + path, data=data,
                          headers={'Content-Type': 'application/json'})
    with client.open(req, timeout=15) as result:
        return result.read()


assert json.loads(fetch('/api/session'))['authenticated'] is False
login = json.loads(fetch('/api/login', {'username': 'admin', 'password': credential.read_text().strip()}))
assert login['authenticated'] and login['csrf']
for asset in re.findall(r'(?:src|href)="(/static/[^"]+)"', fetch('/').decode()):
    assert fetch(asset)
assert json.loads(fetch('/api/hosts'))['hosts'] == []
shared = json.loads(fetch('/api/scripts/shared'))['shared']
assert shared['enabled'] and shared['version'] == 1
script = fetch('/static/shared-app-script.py')
assert hashlib.sha256(script).hexdigest() == '9c3810dbf79156c40f52b0e4da333bfce66296a0db29a564a15ebe984332e189'
script = shared['source'].encode()
assert hashlib.sha256(script).hexdigest() == '27b08361c098a227d6abe2339aade5c9121dd2456869c35b5103c62e66a137cd'
assert shared['effective_settings']['repeat_count'] == 0
assert shared['effective_settings']['verify_apk'] is True
assert json.loads(Path('/run/xenoid-vpn-health/observations.json').read_bytes()) == {}
print('Verified HTTPS, login, CLI, empty inventory, shared automation, and the health observer.')


status = json.loads(Path('/var/lib/xenoid-foxi-network/status.json').read_bytes())
assert status['state'] == 'idle' and status['hosts'] == status['selected'] == 0
assert status['active'] is False
config = Path('/etc/xenoid-foxi-network')
key = config / 'registry.key'
assert key.stat().st_size == (config / 'registry.pub').stat().st_size == 32
assert stat.S_IMODE(key.stat().st_mode) == 0o400
pid = subprocess.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', 'xenoid-fleet-control.service'], text=True).strip()
assert b'FLEET_CONTROL_WORKERS=22' in Path('/proc', pid, 'environ').read_bytes().split(b'\0')
assert version('bcrypt') == '5.0.0'
assert not Path('/var/lib/xenoid-foxi-network/cache.json').exists()
print('Verified the running 22-worker configuration, SDK template, standalone registry and empty network state.')

with sqlite3.connect('file:/var/lib/xenoid-fleet-control/fleet.sqlite3?mode=ro', uri=True) as db:
    policy = db.execute('SELECT revision, document FROM device_profile_policy WHERE id=1').fetchone()
    if sys.argv[1:] == ['private']:
        assert policy[0] == 4 and json.loads(policy[1])['fields']['battery.level']['values'] == [60]
    else:
        assert policy is None
print('Verified initial policy state without a device registration.')
