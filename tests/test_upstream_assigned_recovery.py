"""End-to-end source composition on both supported Pixel 6 Pro A15 profiles."""
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_upstream_automation import panel, profile

ROOT = Path(__file__).resolve().parents[1]
RECOVERY = ROOT / 'addons/loop-recovery'
builder = SimpleNamespace(**runpy.run_path(str(RECOVERY / 'build_upstream.py')))
host = builder.load(RECOVERY / 'host.py')
compat = builder.compat
sha = builder.digest
SCENARIO = (ROOT / 'addons/assigned-vpn/assigned_vpn.py').read_bytes()
SCENARIO_PIN = '27b08361c098a227d6abe2339aade5c9121dd2456869c35b5103c62e66a137cd'
SDK_PIN = '81ff66240a912dfbaa65b295e4a2c99dfa4603764a2e8d6102f8e5127825099a'
WORKER_PIN = '7cb698076154974379c5114d4799cfe22721a6761120cb448a9b1724b5e4d30e'


def reviewed(name, source):
    module = ModuleType(name)
    module.__file__ = '/synthetic/' + name + '.py'
    exec(compile(source, module.__file__, 'exec'), module.__dict__)
    return module


def official(memory):
    payload = {name: (ROOT / 'qa' / name).read_text() for name in (
        'script_host.py', 'script_runtime.py', 'qa_graphics.py', 'qa_input_ready.py',
        'qa_ui_preferences.py', 'identity_reservations.py', 'qa_host_memory.py',
        'qa_resource_runtime.py', 'qa_profile_runtime.py', 'qa_ui_reader.py', 'qa_lifecycle.py')}
    ssh = Mock()
    ssh.root.return_value = SimpleNamespace(code=0, stdout=json.dumps(dict(profile, memory_mb=memory)).encode())
    with patch.dict(sys.modules, {'upstream_input': builder.load(ROOT / 'control/upstream_input.py')}):
        return panel.automation_files(ssh, payload)


class TestAssignedOverlay(unittest.TestCase):
    def setUp(self):
        self.files = builder.sources()
        self.dist = d = reviewed('worker_distribution', self.files['worker_distribution.py'])
        for name, kind, key, pin in (
                (d.REGISTRY, 'worker-input', 'bundle_id', d.BUNDLE_ID),
                (d.STALE_CLOSE_REGISTRY, 'stale-system-close', 'package_sha256', d.STALE_CLOSE_PACKAGE),
                (d.ORPHAN_REGISTRY, 'orphan-permission', 'package_sha256', d.ORPHAN_PACKAGE),
                (d.FAILED_ROUND_REGISTRY, 'failed-round-close', 'package_sha256', d.FAILED_ROUND_PACKAGE)):
            self.files[name] = json.dumps({'schema': 'dev.xenoid.' + kind + '-distribution/v1',
                                          key: pin, 'hosts': [17]}).encode()
        d.read = lambda path: self.files[path.name]

    def adapt(self, files, number=17):
        with patch.object(self.dist.os.path, 'lexists', side_effect=lambda path: path.name in self.files):
            return self.dist.adapt(files, number)

    def test_exact_native_bundle_preserves_sdk_graphics_and_scenario(self):
        self.assertEqual(profile['archetype'], 'pixel-6-pro-a15')
        self.assertEqual(sha(SCENARIO), SCENARIO_PIN)
        self.assertEqual(host.ASSIGNED_WORKFLOWS[SCENARIO_PIN], 'bounded300')
        for memory in (2048, 4096):
            with self.subTest(memory=memory):
                before = official(memory)
                self.assertIs(self.adapt(before, number=18), before)
                result = self.adapt(before)
                self.assertEqual(set(result) - set(before), set(builder.NATIVE) - {'script_host.py'})
                for name in before.keys() - {'script_host.py'}:
                    self.assertEqual(result[name], before[name], name)
                self.assertIn('_OFFICIAL_MEMORY_MB = ' + str(memory), result['qa_graphics.py'])
                self.assertEqual(sha(result['script_runtime.py'].encode()), SDK_PIN)
                self.assertEqual(sha(result['script_host.py'].encode()), WORKER_PIN)
                for name, digest in host.FAILED_ROUND_BUNDLE.items():
                    self.assertEqual(sha(result[name].encode()), digest, name)
                boot = reviewed('worker_input', result['worker_input.py'])
                self.assertEqual(boot.original_worker(result['script_host.py'], sha(result['worker_input.py'].encode())),
                                 sha(before['script_host.py'].encode()))
                helper = reviewed('system_anr_close', result['system_anr_close.py'])
                config = dict(shared_app=True, verify_apk=True, source=SCENARIO.decode(),
                              assigned_apk={'id': 42, 'sha256': 'a' * 64}, assigned_apk_size=100,
                              expected_container_id='b' * 64)
                self.assertTrue(helper.eligible(config))
                for change in ({'source': config['source'] + '\n'}, {'verify_apk': False}, {'shared_app': False}):
                    self.assertFalse(helper.eligible({**config, **change}))
                command = helper.cleanup_command_module().SCRIPT
                self.assertIn('force-stop', command)
                self.assertNotIn('pm clear', command)
                self.assertNotIn('pm uninstall', command)
                self.assertFalse(builder.release['app_data_clear'])
                self.assertFalse(builder.release['android_restart'])

    def test_unchanged_unselected_hosts_and_changed_inputs_rejected(self):
        before = official(2048)
        registries = {k: self.files.pop(k) for k in list(self.files) if k.startswith('.')}
        self.assertIs(self.adapt(before), before)
        self.files.update(registries)
        with self.assertRaises(RuntimeError):
            self.adapt(dict(before, **{'script_host.py': before['script_host.py'] + '\n'}))
        for name in ('failed_round_worker_input.py', 'failed_round_system_anr_close.py', 'system_contract.py'):
            with self.subTest(name=name), patch.dict(self.files, {name: self.files[name] + b'\n'}):
                with self.assertRaises(RuntimeError):
                    self.adapt(before)
        with self.assertRaisesRegex(ValueError, 'Unsupported upstream controller'):
            builder.build(b'unreviewed controller')

    def test_official_controller_requires_one_complete_dependency_set(self):
        panel_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.assertEqual(len(compat.UPSTREAM_WORKER_APIS), 4)
        for api, pins in compat.UPSTREAM_WORKER_APIS.items():
            actual = {**pins, 'device_scripts.py': api, 'qa_ui_reader.py': compat.READER}
            # Controller and host archive are external inputs. Simulate their
            # digests here, independently check each new helper's actual bytes.
            def read(path, *, owner):
                return actual[path.name]

            def digest(pin):
                return SimpleNamespace(hexdigest=lambda: pin)

            with self.subTest(api=api), patch.object(compat, '_read', read), \
                    patch.object(compat.hashlib, 'sha256', digest):
                result = compat.validate_panel(panel_dir, owner=panel_dir.stat().st_uid)
                self.assertEqual(result['dependencies'], {'qa_ui_reader.py': compat.READER, **pins})
                for name in ('jobs.py', 'upstream_panel.py', 'worker_distribution.py', 'script_runtime.py'):
                    other = compat.ASSIGNED_BRIDGE_DEPENDENCIES.get(name, '0' * 64)
                    with patch.dict(actual, {name: other if other != actual[name] else '0' * 64}):
                        with self.assertRaisesRegex(RuntimeError, 'dependency_changed'):
                            compat.validate_panel(panel_dir, owner=panel_dir.stat().st_uid)

    def test_standalone_archive_has_all_sources_but_no_enrollment(self):
        installer = runpy.run_path(str(ROOT / 'control/install_upstream_panel.py'))
        self.assertTrue(set(installer['HOST']).isdisjoint(installer['ASSIGNED']))
        with tempfile.TemporaryDirectory() as tmp:
            with tarfile.open(fileobj=io.BytesIO(installer['archive'](installer['RELEASE'])), mode='r:gz') as archive:
                self.assertEqual(
                    {m.name for m in archive.getmembers() if m.name.startswith('addons/assigned-vpn/')},
                    set(installer['ASSIGNED']))
                for info in archive.getmembers():
                    self.assertFalse(info.name.endswith('-config.json'))
                    if info.name.startswith('addons/') and info.isfile():
                        dst = Path(tmp) / info.name
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        dst.write_bytes(archive.extractfile(info).read())
            from_archive = runpy.run_path(str(Path(tmp) / 'addons/loop-recovery/build_upstream.py'))
            self.assertEqual(from_archive['sources'](), builder.sources())
            self.assertEqual((Path(tmp) / 'addons/assigned-vpn/assigned_vpn.py').read_bytes(), SCENARIO)
            controller = os.environ.get('XENOID_TEST_UPSTREAM_CONTROLLER_SOURCE')
            if controller:
                raw = Path(controller).read_bytes()
                sources = from_archive['build'](raw)
                self.assertEqual(sources, builder.build(raw))
                self.assertEqual(sha(sources['device_scripts.py']), builder.API)
                self.assertEqual(sources.keys(), builder.sources().keys() | {'device_scripts.py'})


if __name__ == '__main__':
    unittest.main()
