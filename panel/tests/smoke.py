"""Run only on the newly provisioned, disposable Ubuntu CI runner."""
import hashlib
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
assert script == shared['source'].encode()
assert hashlib.sha256(script).hexdigest() == '27b08361c098a227d6abe2339aade5c9121dd2456869c35b5103c62e66a137cd'
assert shared['effective_settings']['repeat_count'] == 0
assert shared['effective_settings']['verify_apk'] is True
assert json.loads(Path('/run/xenoid-vpn-health/observations.json').read_bytes()) == {}
print('Verified HTTPS, login, CLI, empty inventory, shared automation, and the health observer.')
