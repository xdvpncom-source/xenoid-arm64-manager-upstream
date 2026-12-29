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
        self.assertIn(pins['static/shared-app-script.py'], checker['WORKFLOWS'])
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
                    publish(folder, json.loads(kw['stdin']), json.loads(args[-1]), owner=os.getuid())
                    return SimpleNamespace(code=0, stdout=FINAL.encode())

                def prepare():
                    DeviceScripts._prepare(SimpleNamespace(staged={}), 1, SimpleNamespace(root=remote))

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
