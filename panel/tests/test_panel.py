"""Fresh release checks, with temporary local state and no host connections."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

PANEL = Path(__file__).resolve().parents[1]
ROOT = PANEL.parent
PYTHON = sys.executable


class FreshPanel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.bundle = cls.root / 'bundle'
        subprocess.run([PYTHON, '-IB', PANEL / 'build.py', '--output', cls.bundle], check=True)
        cls.current = cls.bundle / 'current'
        sys.path.insert(0, str(cls.current))
        cls.addClassCleanup(sys.path.remove, str(cls.current))

    def test_whole_profile(self):
        checker = runpy.run_path(str(self.bundle / 'loop-recovery/compatibility.py'))
        result = checker['validate_panel'](self.current, owner=os.getuid())
        pins = result['dependencies']
        self.assertIn(pins['assigned_loop.py'], checker['WORKFLOWS'])
        self.assertEqual(pins['static/shared-app-script.py'],
                         '9c3810dbf79156c40f52b0e4da333bfce66296a0db29a564a15ebe984332e189')
        self.assertEqual(pins['official-host.tar.gz'],
                         '4486e91d7430be8503606338c111f0f81ad3fe127f5f961703ce06ef985b2dcd')
        for path in self.current.glob('panel_*_*.py'):
            if re.fullmatch('[a-f0-9]{64}', path.stem.split('_')[-1]):
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), path.stem.split('_')[-1])
        target = self.current / 'fresh_worker.py'
        original = target.read_bytes()
        try:
            target.write_bytes(original + b'\n')
            with self.assertRaises(RuntimeError):
                checker['validate_panel'](self.current, owner=os.getuid())
        finally:
            target.write_bytes(original)

    def test_worker_first_install_retry_and_refusal(self):
        from device_scripts import DeviceScripts
        from fresh_install import publish
        from fresh_worker import FINAL
        descriptor = runpy.run_path(str(ROOT / 'scripts/upstream-run.py'))['official_descriptor']
        for memory in (2048, 4096):
            with self.subTest(memory=memory):
                folder = self.root / str(memory)
                marker = json.dumps(descriptor(memory_mb=memory)).encode()

                def remote(args, **kw):
                    if 'stdin' not in kw:
                        return SimpleNamespace(code=0, stdout=marker)
                    self.assertEqual(args[-2], (self.current / 'fresh_install.py').read_text())
                    request = json.loads(kw['stdin'])
                    publish(folder, request['files'], json.loads(args[-1]), owner=os.getuid())
                    self.assertIsNone(request['policy'])
                    return SimpleNamespace(code=0, stdout=FINAL.encode())

                def prepare():
                    DeviceScripts._prepare(SimpleNamespace(staged={}, storage=SimpleNamespace(
                        get_device_profile_policy=lambda: None)), 1, SimpleNamespace(root=remote))

                prepare()
                worker = folder / 'script_host.py'
                self.assertEqual(hashlib.sha256(worker.read_bytes()).hexdigest(), FINAL)
                stamp = worker.stat().st_mtime_ns
                prepare()
                self.assertEqual(worker.stat().st_mtime_ns, stamp)
                helper = folder / 'worker_input.py'
                helper.write_bytes(b'changed')
                with self.assertRaises(RuntimeError):
                    prepare()
                self.assertEqual(helper.read_bytes(), b'changed')

    def test_private_policy_on_new_state_and_host(self):
        from bootstrap_config import read_inputs, create_network
        from seed_shared import initialize
        from fresh_install import publish_policy
        from storage import Storage
        parent = self.root / 'optional'
        parent.mkdir(mode=0o700)
        inbox = parent / 'private'
        inbox.mkdir(mode=0o700)
        system = parent / 'system'
        state = parent / 'db'
        state.mkdir(mode=0o700)
        self.assertFalse(read_inputs(inbox, owner=os.getuid()))
        profile = {'schema': 'dev.xenoid.profile-policy/v1', 'revision': 4,
                   'enabled': True, 'fields': {'battery.level': {'enabled': True, 'values': [60]}}}
        source = inbox / 'profile-policy.json'
        source.write_text(json.dumps(profile))
        source.chmod(0o644)
        with self.assertRaises(ValueError):
            read_inputs(inbox, owner=os.getuid())
        source.chmod(0o600)
        proxy = inbox / 'proxy-default.json'
        proxy.write_text(json.dumps({'schema': 'xenoid.panel.proxy-default/v1', 'kind': 'endpoint',
                                     'source': 'placeholder.invalid:10000'}))
        proxy.chmod(0o600)
        values = read_inputs(inbox, owner=os.getuid())
        initialize(state, values)
        storage = Storage(state)
        self.assertEqual(storage.get_device_profile_policy()['policy'], profile)
        self.assertEqual([r['revision'] for r in storage.device_profile_policy_versions()], [4])
        self.assertEqual(storage.proxy_default(private=True)['source'], 'placeholder.invalid:10000')
        self.assertNotIn(b'placeholder.invalid', (state / 'fleet.sqlite3').read_bytes())
        target = system / 'device-profile-policy.json'
        publish_policy(self.current, target, None, owner=os.getuid())
        self.assertFalse(target.exists())
        publish_policy(self.current, target, profile, owner=os.getuid())
        self.assertEqual(json.loads(target.read_text()), profile)
        stamp = target.stat().st_mtime_ns
        publish_policy(self.current, target, profile, owner=os.getuid())
        self.assertEqual(stamp, target.stat().st_mtime_ns)
        with self.assertRaises(RuntimeError):
            publish_policy(self.current, target, dict(profile, revision=3), owner=os.getuid())
        for name in ['site-a', 'site-b']:
            create_network(parent / name, os.getuid())
        self.assertNotEqual((parent / 'site-a/registry.pub').read_bytes(), (parent / 'site-b/registry.pub').read_bytes())
        with self.assertRaises(ValueError):
            initialize(state, values)

    def test_seed_login_rpc_and_stop(self):
        password = self.root / 'generated'
        password.write_text(secrets.token_hex(24))
        cli = self.root / 'cli'
        cli.write_text('#!/bin/sh\nexec ' + shlex.join([PYTHON, '-B', str(self.current / 'fleet-control')]) + ' "$@"\n')
        cli.chmod(0o700)
        state = self.root / 'private'
        state.mkdir(mode=0o700)
        sock = self.root / 'ctl.sock'
        env = dict(FLEET_PANEL_ADMIN_PASSWORD_FILE=str(password), FLEET_PANEL_DATA=str(self.root / 'web'),
                   FLEET_PANEL_CONTROL_CLI=str(cli), FLEET_PANEL_SECURE_COOKIES='1',
                   FLEET_CONTROL_DATA=str(state), FLEET_CONTROL_SOCKET=str(sock))
        with patch.dict(os.environ, env):
            from seed_shared import initialize, SHA
            from app import app
            initialize(state)
            with self.assertRaises(ValueError):
                initialize(state)
            with subprocess.Popen([PYTHON, '-B', self.current / 'controller.py'], cwd=self.current) as server:
                try:
                    for _ in range(150):
                        if sock.is_socket() or server.poll() is not None:
                            break
                        time.sleep(0.05)
                    self.assertTrue(sock.is_socket())
                    client = app.test_client()
                    url = 'https://localhost'
                    script = '/api/scripts/shared'
                    self.assertEqual(client.get(script, base_url=url).status_code, 401)
                    auth = client.post('/api/login', base_url=url, json={
                        'username': 'admin', 'password': password.read_text()})
                    self.assertTrue(auth.json['authenticated'])
                    headers = {'X-CSRF-Token': auth.json['csrf']}
                    self.assertEqual(client.get('/api/hosts', base_url=url).json['hosts'], [])
                    def current():
                        return client.get(script, base_url=url).json['shared']
                    first = current()
                    self.assertTrue(first['enabled'])
                    self.assertEqual(hashlib.sha256(first['source'].encode()).hexdigest(), SHA)
                    settings = first['effective_settings']
                    self.assertEqual([settings[k] for k in ('repeat_count', 'interval', 'timeout', 'verify_apk', 'package')],
                                     [0, 10, 400, True, None])
                    data = {'base_version': first['version']}
                    self.assertEqual(client.post(script + '/stop', json=data, base_url=url).status_code, 403)
                    response = client.post(script + '/stop', json=data, base_url=url, headers=headers)
                    self.assertEqual(response.status_code, 200)
                    self.assertFalse(current()['enabled'])
                    with self.assertRaises(ValueError):
                        initialize(state)
                    self.assertFalse(current()['enabled'])
                finally:
                    server.terminate()


if __name__ == '__main__':
    unittest.main()
