"""Official CLI contract, including honest readiness and retained failures."""
import argparse
import contextlib
import copy
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]

def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.modules[name] = module
    loader.exec_module(module)
    return module

M = load('official_lifecycle_tests_helper', ROOT / 'control/upstream_lifecycle.py')
F = load('official_lifecycle_tests_fleet', ROOT / 'xenoid-fleet')
R = load('official_lifecycle_tests_runner', ROOT / 'scripts/upstream-run.py')
PROFILE = {'schema': M.SCHEMA, 'source_commit': M.COMMIT,
           'source_repository': 'https://github.com/Umiade/xenoid',
           **M.PROFILE, 'base_image': M.BASE_IMAGE}

class FakeCLI:
    def __init__(self):
        self.calls = []
        self.rows = {}
        self.config = {'device_archetype': PROFILE['archetype'], 'gpu_mode': 'guest',
                       'cpus': 2.0, 'memory_mb': 2048, 'display_refresh_hz': 60,
                       'image': M.IMAGE_TAG, 'google_services_provider': 'microg'}
        self.status = {'ok': True, 'running': True, 'recommendedAction': 'no-op',
                       'runtimeIdentity': {'containerId': 'a'*64, 'instanceId': 'b'*32},
                       'pendingJournalPhase': None}
        self.failure = {}
        self.next_status = []
        self.animations = {key: '1.0' for key in M.ANIMATION_SETTINGS}
        self.ignored_animation_puts = set()
        self.animation_reply_override = None
    def document(self, args, device_id=None):
        assert args[0] == '--json', 'all native requests must explicitly select JSON'
        self.calls.append((device_id, list(args)))
        command = args[1:]
        if command[0] in self.failure:
            return self.failure[command[0]]
        if command == ['instance', 'list']:
            return {'ok': True, 'instances': list(self.rows.values())}, 0
        if command == ['config', 'show']:
            return {'ok': True, 'config': copy.deepcopy(self.config)}, 0
        if command[0] == 'init':
            self.rows[device_id] = {'instanceName': 'phone-'+device_id, 'state': 'committed', 'slot': 1}
        if command[0] == 'stop':
            self.status['running'] = False
            self.status['recommendedAction'] = 'start'
        if command == ['status']:
            return copy.deepcopy(self.next_status.pop(0) if self.next_status else self.status), 0
        if command == ['doctor', '--require-runtime']:
            return {'ok': True, 'checks': [{'name': 'runtime', 'ok': True}]}, 0
        if command[:3] == ['adb', 'shell', 'settings']:
            if self.animation_reply_override is not None:
                return copy.deepcopy(self.animation_reply_override), 0
            action, scope, key = command[3:6]
            assert scope == 'global' and key in M.ANIMATION_SETTINGS
            if action == 'put':
                assert command[6:] == ['0']
                if key not in self.ignored_animation_puts:
                    self.animations[key] = '0'
                value = ''
            else:
                assert action == 'get' and len(command) == 6
                value = self.animations[key]
            return {'ok': True, 'returncode': 0, 'stdout': value, 'stderr': ''}, 0
        return {'ok': True, 'nativeCommand': command, 'untouchedField': 'exact-native-reply'}, 0

@contextlib.contextmanager
def no_lock(_number):
    yield

@contextlib.contextmanager
def mock_provisioning(*, created=True, changed=True):
    tun = Mock(return_value={'ok': True, 'ready': True, 'created': created})
    webview = Mock(return_value={'ok': True, 'ready': True, 'changed': changed})
    helpers = {'android_tun.py': tun, 'android_webview.py': webview}
    def load_helper(path):
        return {'ensure': helpers[Path(path).name]}
    with patch.object(M.runpy, 'run_path', side_effect=load_helper):
        yield tun, webview

class DescriptorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'official-upstream.json'
        self.path.write_text(json.dumps(PROFILE)); self.path.chmod(0o600)
    def test_exact_reviewed_descriptor(self):
        self.assertEqual(M.load_descriptor(self.path), PROFILE)
    def test_existing_descriptor_remains_authoritative_on_reinstall(self):
        for memory in (2048, 4096):
            self.path.write_text(json.dumps({**PROFILE, 'memory_mb': memory}))
            self.assertEqual(M.installation_memory_mb(self.path), memory)
        for invalid in (4096.0, 0, 3072, '4096'):
            self.path.write_text(json.dumps({**PROFILE, 'memory_mb': invalid}))
            with self.assertRaises(ValueError):
                M.installation_memory_mb(self.path)

    def test_fresh_limit_needs_real_headroom_for_every_slot(self):
        self.path.unlink()
        for cpus, ram, memory, count in [(2, 3800, 2048, 1), (4, 7729, 4096, 1),
                                         (4, 6143, 2048, 1), (8, 14000, 2048, 3),
                                         (8, 15500, 4096, 3), (16, 30000, 2048, 7),
                                         (16, 31000, 4096, 7)]:
            pages = {'SC_PHYS_PAGES': ram * 256, 'SC_PAGE_SIZE': 4096}
            with self.subTest(cpus=cpus, ram=ram), \
                    patch.object(os, 'sched_getaffinity', return_value=set(range(cpus)), create=True), \
                    patch.object(os, 'sysconf', side_effect=pages.__getitem__):
                selected = M.installation_memory_mb(self.path)
                self.assertEqual(selected, memory)
                report = F.capacity_report(memory_total_bytes=ram * 1024**2, cpu_count=cpus,
                                           swap_total_bytes=8*1024**3)
                capacity = M.capacity(report, {**PROFILE, 'memory_mb': selected})
                self.assertEqual(capacity['recommended_count'], count)
                self.assertEqual(capacity['runtime']['memory_mb'], memory)
                self.assertEqual(capacity['per_device']['memory_bytes'], memory * 1024**2)
                self.assertEqual(capacity['max_by_memory'], (ram - 1024) // memory)

    def test_profile_command_uses_installed_lifecycle_before_publishing_descriptor(self):
        installer = (ROOT / 'install.sh').read_text()
        self.assertLess(installer.index('"$prefix/control/upstream_lifecycle.py"'),
                        installer.index('"${runner[@]}" profile'))
        env = {'HOME': '/root', 'PATH': '/usr/bin'}
        pages = {'SC_PHYS_PAGES': 7729 * 256, 'SC_PAGE_SIZE': 4096}
        with patch.object(R, 'PREFIX', ROOT), patch.dict(os.environ, env, clear=True), \
                patch.object(R, 'canonical_environment', return_value=env), \
                patch.object(os, 'getuid', return_value=0), patch.object(os, 'geteuid', return_value=0), \
                patch.object(R.pwd, 'getpwuid', return_value=SimpleNamespace(pw_dir='/root')), \
                patch.object(R.platform, 'system', return_value='Linux'), \
                patch.object(R.platform, 'machine', return_value='aarch64'), \
                patch.object(R, 'source_guard', return_value={}), patch.object(os, 'umask'), \
                patch.object(os, 'sched_getaffinity', return_value=set(range(4)), create=True), \
                patch.object(os, 'sysconf', side_effect=pages.__getitem__), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(R.main(['profile']), 0)
        self.assertEqual(json.loads(out.getvalue()), R.official_descriptor(memory_mb=4096))

    def test_rejects_mismatched_runtime_profile_or_source(self):
        for key, value in [('archetype', 'pixel-6-pro'), ('source_commit', '0'*40),
                           ('gpu_mode', 'drm'), ('display_refresh_hz', 10),
                           ('base_image', 'redroid/redroid:latest'), ('source_repository', 1),
                           ('source_commit', M.COMMIT[:-1] + '0')]:
            with self.subTest(key=key):
                self.path.write_text(json.dumps({**PROFILE, key: value}))
                with self.assertRaises(ValueError):M.load_descriptor(self.path)
    def test_rejects_writable_or_symlink_descriptor(self):
        self.path.chmod(0o666)
        with self.assertRaises(ValueError):M.load_descriptor(self.path)
        self.path.chmod(0o600)
        link = self.path.with_name('link.json');link.symlink_to(self.path)
        with self.assertRaises(OSError):M.load_descriptor(link)
    def test_two_cpu_maximum_does_not_reserve_two_cores(self):
        report = F.capacity_report(memory_total_bytes=int(3.7*1024**3), cpu_count=2, swap_total_bytes=1024**3)
        result = M.capacity(report)
        self.assertEqual(result['recommended_count'], 1)
        self.assertEqual(result['per_device']['cpu_count'], 2)
        self.assertTrue(result['per_device']['cpu_limit_is_maximum'])
        self.assertEqual(result['runtime']['display_refresh_hz'], 60)

class NativeContractTests(unittest.TestCase):
    def setUp(self):
        self.cli = FakeCLI();self.adapter = M.Lifecycle(self.cli, PROFILE)
        self.tun, self.webview = self.enterContext(mock_provisioning())
    def commands(self):return [args[1:] for _, args in self.cli.calls]
    def test_large_host_keeps_conservative_cpu_headroom(self):
        report = F.capacity_report(memory_total_bytes=512*1024**3, cpu_count=128, swap_total_bytes=128*1024**3)
        self.assertEqual(M.capacity(report)['max_by_cpu'], 63)
        report = F.capacity_report(memory_total_bytes=4*1024**3, cpu_count=1, swap_total_bytes=1024**3)
        self.assertEqual(M.capacity(report)['recommended_count'], 0)
    def test_create_uses_original_a15_init_and_full_readiness(self):
        result = self.adapter.create('1')
        self.assertTrue(result['ready'])
        self.tun.assert_called_once_with('1', self.cli.status)
        self.webview.assert_called_once_with('1', self.cli.status)
        self.assertTrue(result['androidTun']['created'])
        self.assertEqual(result['androidWebView'], self.webview.return_value)
        init = next(c for c in self.commands() if c[0] == 'init')
        self.assertEqual(init, ['init', '--archetype', 'pixel-6-pro-a15', '--backend', 'linux-docker',
                               '--gpu-mode', 'guest', '--cpus', '2', '--memory-mb', '2048',
                               '--display-refresh-hz', '60', '--image', M.IMAGE_TAG])
        doctor = self.commands().index(['doctor', '--require-runtime'])
        self.assertEqual(self.commands()[doctor-1:doctor+2], [['status'], ['doctor', '--require-runtime'], ['status']])
        first_adb = next(i for i, command in enumerate(self.commands()) if command[0] == 'adb')
        self.assertGreater(first_adb, doctor + 1)
        self.assertTrue(result['eco']['verified'])
        self.assertFalse(any(c[0] in ('device', 'graphics', 'qa', 'proxy') for c in self.commands()))
    def test_existing_create_preserves_device_and_data(self):
        self.cli.rows['1'] = {'instanceName': 'phone-1', 'state': 'committed'}
        self.adapter.create('1')
        self.assertNotIn('init', [c[0] for c in self.commands()])
        self.assertNotIn('delete', [c[0] for c in self.commands()])
        self.assertNotIn('recreate', [c[0] for c in self.commands()])
    def test_expanded_profile_survives_create_and_start_and_rejects_drift(self):
        self.cli.config['memory_mb'] = 4096
        adapter = M.Lifecycle(self.cli, {**PROFILE, 'memory_mb': 4096})
        self.assertTrue(adapter.create('1')['ready'])
        init = next(c for c in self.commands() if c[0] == 'init')
        self.assertEqual(init[init.index('--memory-mb') + 1], '4096')
        self.assertTrue(adapter.start('1')['ready'])
        self.cli.config['memory_mb'] = 2048
        with self.assertRaisesRegex(ValueError, 'different official profile'):
            adapter.start('1')
    def test_mismatched_existing_config_is_never_migrated(self):
        self.cli.rows['1'] = {'instanceName': 'phone-1', 'state': 'committed'}
        self.cli.config['device_archetype'] = 'pixel-6-pro'
        with self.assertRaisesRegex(ValueError, 'different official profile'):self.adapter.create('1')
        self.assertNotIn('up', [c[0] for c in self.commands()])
    def test_full_up_error_is_not_converted_to_healthy_boot(self):
        self.cli.failure['up'] = ({'ok': False, 'error': 'input_driver_reload_failed'}, 1)
        with self.assertRaisesRegex(ValueError, 'input_driver_reload_failed'):self.adapter.start('1')
        self.assertNotIn('doctor', [c[0] for c in self.commands()])
        self.assertNotIn('adb', [c[0] for c in self.commands()])
        self.tun.assert_not_called()
        self.webview.assert_not_called()
    def test_tun_conflict_fails_start_without_other_writes(self):
        self.tun.side_effect = RuntimeError('android_tun_node_conflict')
        with self.assertRaisesRegex(ValueError, 'android_tun_node_conflict'):
            self.adapter.run('1', ['up'])
        self.tun.assert_called_once_with('1', self.cli.status)
        self.webview.assert_not_called()
        self.assertNotIn('adb', [c[0] for c in self.commands()])
    def test_run_up_provisions_from_post_doctor_status(self):
        verified = {**self.cli.status, 'observation': 'post-doctor'}
        self.cli.next_status = [self.cli.status, verified]
        result = self.adapter.run('2', ['up'])
        self.tun.assert_called_once_with('2', verified)
        self.webview.assert_called_once_with('2', verified)
        self.assertEqual(result['androidWebView'], self.webview.return_value)
    def test_webview_failure_stops_start_before_animations(self):
        self.webview.side_effect = RuntimeError('android_webview_preload_failed')
        with self.assertRaisesRegex(ValueError, 'android_webview_preload_failed'):
            self.adapter.start('1')
        self.tun.assert_called_once_with('1', self.cli.status)
        self.webview.assert_called_once_with('1', self.cli.status)
        self.assertNotIn('adb', [c[0] for c in self.commands()])
    def test_create_disables_only_the_three_standard_global_animations(self):
        self.adapter.create('1')
        writes = [c for c in self.commands() if c[:4] == ['adb', 'shell', 'settings', 'put']]
        self.assertEqual(writes, [['adb', 'shell', 'settings', 'put', 'global', key, '0']
                                  for key in M.ANIMATION_SETTINGS])
        self.assertEqual(self.cli.animations, {key: '0' for key in M.ANIMATION_SETTINGS})
    def test_repeated_start_already_zero_is_read_only_for_settings(self):
        self.cli.animations = dict(zip(M.ANIMATION_SETTINGS, ('0', '0.0', '-0.00')))
        self.webview.return_value['changed'] = False
        result = self.adapter.start('1')
        self.webview.assert_called_once_with('1', self.cli.status)
        self.assertEqual(result['androidWebView'], self.webview.return_value)
        self.assertEqual(result['eco']['changed'], [])
        self.assertFalse(any(c[:4] == ['adb', 'shell', 'settings', 'put'] for c in self.commands()))
        gets = [c for c in self.commands() if c[:4] == ['adb', 'shell', 'settings', 'get']]
        self.assertEqual(len(gets), 6)
    def test_unset_scale_is_explicitly_configured(self):
        self.cli.animations = {key: 'null' for key in M.ANIMATION_SETTINGS}
        self.assertEqual(self.adapter.start('1')['eco']['changed'], list(M.ANIMATION_SETTINGS))
    def test_animation_write_without_real_readback_is_failure_not_ready(self):
        self.cli.ignored_animation_puts.add(M.ANIMATION_SETTINGS[0])
        with self.assertRaisesRegex(ValueError, 'did not confirm zero'):
            self.adapter.start('1')
        writes = [c for c in self.commands() if c[:4] == ['adb', 'shell', 'settings', 'put']]
        self.assertEqual(len(writes), 3)  # No automatic replay of ambiguous writes.
    def test_animation_adb_failure_is_preserved(self):
        self.cli.failure['adb'] = ({'ok': False, 'returncode': 1, 'error': 'adb_failed'}, 1)
        with self.assertRaisesRegex(ValueError, 'adb_failed'):
            self.adapter.start('1')
        self.assertFalse(any(c[:4] == ['adb', 'shell', 'settings', 'put'] for c in self.commands()))
    def test_truncated_or_ambiguous_animation_response_does_not_write(self):
        for reply in ({'ok': True, 'returncode': 0, 'stdout': '0', 'stderr': '', 'stdoutTruncated': True},
                      {'ok': True, 'returncode': 0, 'stdout': '1.0', 'stderr': 'SecurityException'},
                      {'ok': True, 'returncode': 0, 'stdout': 'NaN', 'stderr': ''}):
            with self.subTest(reply=reply):
                self.cli.calls.clear(); self.cli.animation_reply_override = reply
                with self.assertRaises(ValueError):self.adapter.start('1')
                self.assertFalse(any(c[:4] == ['adb', 'shell', 'settings', 'put'] for c in self.commands()))
    def test_health_list_and_stop_do_not_provision_or_change_settings(self):
        self.cli.rows['1'] = {'instanceName': 'phone-1', 'state': 'committed'}
        self.adapter.run('1', ['health'])
        self.adapter.listing()
        self.adapter.run('1', ['stop'])
        self.tun.assert_not_called()
        self.webview.assert_not_called()
        self.assertFalse(any(c[0] == 'adb' for c in self.commands()))
    def test_replacement_during_animation_configuration_is_not_success(self):
        replacement = copy.deepcopy(self.cli.status)
        replacement['runtimeIdentity']['containerId'] = 'c' * 64
        self.cli.next_status = [self.cli.status, self.cli.status, replacement]
        with self.assertRaisesRegex(ValueError, 'changed during animation'):
            self.adapter.start('1')
    def test_native_json_false_is_failure_even_if_exit_zero(self):
        self.cli.failure['app'] = ({'ok': False, 'error': 'app_install_failed'}, 0)
        with self.assertRaisesRegex(ValueError, 'app_install_failed'):self.adapter.run('1', ['app', 'install', '/tmp/package.apk'])
    def test_doctor_failure_prevents_ready(self):
        self.cli.failure['doctor'] = ({'ok': False, 'error': 'runtime_unhealthy'}, 1)
        with self.assertRaisesRegex(ValueError, 'runtime_unhealthy'):self.adapter.ready('1')
    def test_runtime_replacement_during_readiness_is_not_accepted(self):
        changed = copy.deepcopy(self.cli.status); changed['runtimeIdentity']['containerId'] = 'c'*64
        self.cli.next_status = [self.cli.status, changed]
        with self.assertRaisesRegex(ValueError, 'changed during readiness'):self.adapter.ready('1')
    def test_partial_convergence_is_not_ready(self):
        self.cli.status['pendingJournalPhase'] = 'identity_converged'
        with self.assertRaisesRegex(ValueError, 'completed convergence'):self.adapter.ready('1')
    def test_stopped_instance_is_valid_inventory_without_claiming_ready(self):
        self.cli.rows['1'] = {'instanceName': 'phone-1', 'state': 'committed'}
        self.cli.status.update(running=False, recommendedAction='start')
        result = self.adapter.listing()
        self.assertTrue(result['ok']);self.assertFalse(result['devices'][0]['ready'])
        self.assertFalse(result['devices'][0]['running'])
    def test_test_fixture_is_not_discovered_as_production_phone(self):
        self.cli.rows['x'] = {'instanceName': 'stock-eco', 'state': 'committed'}
        self.assertEqual(self.adapter.listing(), {'ok': True, 'devices': []})
    def test_original_application_and_screenshot_responses_are_unwrapped(self):
        for cmd in (['app', 'install', '/tmp/package.apk'], ['screenshot', '--out', '/tmp/audit.png'],
                    ['doctor', '--require-runtime'], ['proxy', 'status']):
            with self.subTest(cmd=cmd):
                result = self.adapter.run('1', cmd)
                self.assertTrue(result['ok'])
                if cmd[0] != 'doctor':self.assertEqual(result['nativeCommand'], cmd)
    def test_proxy_changes_only_use_original_file_and_enable_operations(self):
        for command in (['proxy', 'set', '--source-file', '/tmp/proxy.json', '--no-enable'],
                        ['proxy', 'on'], ['proxy', 'off'], ['proxy', 'status', '--check']):
            with self.subTest(command=command):
                self.assertEqual(self.adapter.run('1', command)['nativeCommand'], command)
        for command in (['proxy', 'set', '--stdin'], ['proxy', 'set', 'private-uri'], ['proxy', 'clear']):
            with self.subTest(command=command), self.assertRaises(ValueError):
                self.adapter.run('1', command)
    def test_no_screenshot_fallback_or_synthetic_success(self):
        self.cli.failure['screenshot'] = ({'ok': False, 'error': 'streamer_unavailable'}, 1)
        with self.assertRaisesRegex(ValueError, 'streamer_unavailable'):self.adapter.run('1', ['screenshot', '--out', '/tmp/audit.png'])
        self.assertEqual(self.commands(), [['screenshot', '--out', '/tmp/audit.png']])
    def test_identity_and_legacy_renderer_operations_are_not_added(self):
        for command in (['device', 'apply', 'identity.json'], ['graphics', 'reconcile'], ['proxy', 'set']):
            with self.subTest(command=command), self.assertRaises(ValueError):self.adapter.run('1', command)
        self.assertEqual(self.commands(), [])

class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.cli = FakeCLI(); self.cli.rows['1'] = {'instanceName': 'phone-1', 'state': 'committed'}
        self.support = ({'execute': M.execute, 'capacity': M.capacity}, PROFILE)
    def main(self, argv):
        out = io.StringIO();err=io.StringIO()
        with patch.object(F, 'official_support', return_value=self.support), patch.object(F, 'Upstream', return_value=self.cli), patch.object(F, 'device_lock', no_lock), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = F.main(argv)
        return code, out.getvalue(), err.getvalue()
    def test_panel_single_device_contract_preserves_raw_native_dict(self):
        code, stdout, stderr = self.main(['run', '1', '--', 'app', 'install', '/tmp/package.apk'])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout), {'ok': True, 'nativeCommand': ['app', 'install', '/tmp/package.apk'], 'untouchedField': 'exact-native-reply'})
    def test_capacity_command_uses_installed_limit_even_after_host_resize(self):
        self.support = (self.support[0], {**PROFILE, 'memory_mb': 4096})
        raw = F.capacity_report(memory_total_bytes=4608*1024**2, cpu_count=4, swap_total_bytes=1024**3)
        with patch.object(F, 'capacity_report', return_value=raw):
            code, stdout, stderr = self.main(['capacity', '--json'])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)['recommended_count'], 0)
    def test_native_failure_response_stays_raw_json(self):
        payload = {'ok': False, 'error': 'app_install_failed', 'nativeEvidence': 17}
        self.cli.failure['app'] = (payload, 1)
        code, stdout, stderr = self.main(['run', '1', '--', 'app', 'install', '/tmp/package.apk'])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(stdout), payload)
    def test_if_missing_converges_matching_instance_without_recreate(self):
        with mock_provisioning(created=False, changed=False) as (tun, webview):
            code, stdout, stderr = self.main(['create', '1', '--if-missing'])
        self.assertEqual(code, 0, stderr)
        result = json.loads(stdout)
        self.assertEqual(result['androidTun'], tun.return_value)
        self.assertEqual(result['androidWebView'], webview.return_value)
        names = [c[1][1] for c in self.cli.calls]
        self.assertNotIn('init', names)
        self.assertNotIn('delete', names)
        self.assertNotIn('recreate', names)
        self.assertIn('up', names)
    def test_health_alias_demands_real_native_readiness(self):
        code, stdout, stderr = self.main(['health', '1'])
        self.assertEqual(code, 0, stderr);self.assertTrue(json.loads(stdout)['ready'])
    def test_delete_is_preview_until_yes_is_explicit(self):
        code, _, _ = self.main(['delete', '1', '--dry-run']);self.assertEqual(code, 0)
        self.assertEqual(self.cli.calls[-1][1], ['--json', 'delete', '--dry-run'])
        code, _, _ = self.main(['delete', '1', '--yes']);self.assertEqual(code, 0)
        self.assertEqual(self.cli.calls[-1][1], ['--json', 'delete'])
    def test_global_adb_command_is_rejected_before_native_call(self):
        code, _, _ = self.main(['run', '1', '--', 'adb', 'kill-server'])
        self.assertEqual(code, 1);self.assertEqual(self.cli.calls, [])
    def test_official_mode_cannot_enter_legacy_reconcilers(self):
        code, _, _ = self.main(['graphics', 'reconcile', '1'])
        self.assertEqual(code, 1);self.assertEqual(self.cli.calls, [])
    def test_multi_device_screenshot_is_rejected(self):
        code, _, _ = self.main(['screenshot', '1,2', '--out', '/tmp/audit.png'])
        self.assertEqual(code, 1);self.assertEqual(self.cli.calls, [])
    def test_installed_runner_without_marker_fails_closed(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(F, 'INSTALL_ROOT', Path(folder)), patch.dict(os.environ, {'XENOID_FLEET_CORE': 'auto'}):
            (Path(folder)/'upstream-run.py').write_text('# installed official runner')
            with self.assertRaises(F.FleetError):F.official_support()
    def test_official_marker_or_broken_runner_cannot_revive_legacy(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(F, 'INSTALL_ROOT', Path(folder)):
            marker = Path(folder)/'official-upstream.json'
            marker.write_text(json.dumps(PROFILE))
            with patch.dict(os.environ, {'XENOID_FLEET_CORE': 'legacy'}):
                with self.assertRaises(F.FleetError):F.official_support()
            marker.unlink()
            (Path(folder)/'upstream-run.py').symlink_to('missing-runner.py')
            with patch.dict(os.environ, {'XENOID_FLEET_CORE': 'auto'}):
                with self.assertRaises(F.FleetError):F.official_support()
    def test_runner_prefix_uses_canonical_clean_runner(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); (root/'xenoid').write_text('#!/bin/sh\n');(root/'xenoid').chmod(0o755)
            (root/'upstream-run.py').write_text('# installed runner')
            with patch.object(F, 'INSTALL_ROOT', root), patch.object(F, 'official_support', return_value=self.support), patch.dict(os.environ, {'XENOID_FLEET_UPSTREAM': str(root)}):
                upstream = F.Upstream()
                self.assertEqual(upstream.prefix[1:], ['-IB', str(root/'upstream-run.py'), 'run'])
                self.assertNotIn('bash', upstream.prefix)

if __name__ == '__main__':
    unittest.main()
