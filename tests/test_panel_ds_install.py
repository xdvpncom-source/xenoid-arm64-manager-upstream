"""Offline deployment, rollback, and package integrity checks for the panel entry."""
import hashlib
import importlib.util
import json
from pathlib import Path
from legacy_entrypoints import legacy_entrypoint
import tempfile
import types
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
DIR = ROOT / 'addons/panel-bootstrap'


def load(stem):
    spec = importlib.util.spec_from_file_location('panel_ds_' + stem, DIR / (stem + '.py'))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


install, host, builder = map(load, ('install', 'host', 'build'))
FAKE = (b'from graphics_host_bootstrap_v2 import ensure_graphics_host\n'
        b'def job(host, ssh, log):\n' +
        b'    ensure_graphics_host(ssh, log, descriptor_sha256=pin)\n' * 2)


class Hook(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = builder.pack()

    def test_release_pins(self):
        manifest = json.loads((DIR.parent / 'rootfs-graphics/functional-successor/normal/release.json').read_bytes())
        self.assertTrue(manifest['defaultActivation'] and manifest['runtimeQualified'])
        self.assertEqual(manifest['candidate']['native'], host.NATIVE)
        self.assertEqual(manifest['candidate']['sdk'], host.SDK)
        self.assertEqual(manifest['candidate']['workerSha256'], host.WORKER)
        self.assertEqual(manifest['candidate']['sourceFiles'], 128)
        self.assertIn("entry_sha='" + host.PINS['entry.sh'] + "'", legacy_entrypoint('install.sh').read_text())
        entry = DIR.parent / 'rootfs-graphics/mesa-yuv/defaults/entry.sh'
        self.assertEqual(host.sha(entry.read_bytes()), host.PINS['entry.sh'])
        self.assertEqual(builder.pack(), self.data)

    def test_remote_readback_and_scope(self):
        env = {}
        exec(self.data + b'CANARY=7\n', env)
        hook = env['ensure_graphics_host']
        ssh, log = Mock(), Mock()
        legacy = types.ModuleType('graphics_host_bootstrap_v2')
        legacy.ensure_graphics_host = Mock()
        pin = env['DESCRIPTOR']
        with patch.dict('sys.modules', {'graphics_host_bootstrap_v2': legacy}):
            hook(2, ssh, log, descriptor_sha256=pin)
            legacy.ensure_graphics_host.assert_called_once()
            ssh.root.assert_not_called()
        with self.assertRaises(RuntimeError):
            hook(7, ssh, log, descriptor_sha256='0' * 64)
        ssh.root.assert_not_called()
        result = dict(env['EXPECTED'], ok=True)
        self.assertEqual(result['patchId'], host.YUV)
        for code, raw in [(1, result), (0, dict(result, nativeCount=113)), (0, dict(result, boot='old')),
                          (0, dict(result, patchId=host.DS)), (0, dict(result, ok=False)), (0, None)]:
            ssh.root.return_value = types.SimpleNamespace(code=code, stdout=json.dumps(raw).encode())
            with self.assertRaises(RuntimeError):
                hook(7, ssh, log, descriptor_sha256=pin)
        ssh.root.return_value = types.SimpleNamespace(code=0, stdout=json.dumps(result).encode())
        self.assertEqual(hook(7, ssh, log, descriptor_sha256=pin), result)
        self.assertEqual(ssh.root.call_args.args[0], ['/usr/bin/python3', '-I', '-B', '-'])
        compile(ssh.root.call_args.kwargs['stdin'], '<checked>', 'exec')
        env['DIGEST'] = '0' * 64
        with self.assertRaises(RuntimeError):
            hook(7, ssh, log, descriptor_sha256=pin)


class Panel(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.jobs = self.root / 'jobs.py'
        self.jobs.write_bytes(FAKE)
        self.file = self.root / 'panel.py'
        self.file.write_bytes(b'v = 1\n')
        self.original = hashlib.sha256(FAKE).hexdigest()
        self.status = {'controller': 'running', 'active_jobs': 0}
        self.restart = Mock()
        for p in (patch.multiple(install, HERE=self.root, ORIGINAL=self.original, PINS={},
                                 status=lambda: self.status, restart=self.restart),
                  patch.object(install, 'verify', lambda *args: None)):
            p.start()
            self.addCleanup(p.stop)

    def apply(self, action, previous=None):
        return install.apply(self.root, action, 7, install.sha(self.file.read_bytes()), previous)

    def test_install_upgrade_and_restore(self):
        self.assertEqual(self.apply('check'), 'original')
        with self.assertRaises(RuntimeError):
            self.apply('all')
        self.assertEqual(self.apply('canary'), 'canary')
        self.assertEqual(self.apply('canary'), 'unchanged')
        first = self.jobs.read_bytes()
        module = next(self.root.glob('panel_ds_*.py'))
        self.file.write_bytes(b'v = 2\n')
        with self.assertRaises(RuntimeError):
            self.apply('canary')
        self.assertEqual(self.apply('canary', install.sha(module.read_bytes())), 'canary')
        self.assertNotEqual(first, self.jobs.read_bytes())
        self.assertEqual(self.apply('all'), 'all')
        self.assertEqual(self.apply('check'), 'all')
        self.assertEqual(self.apply('restore'), 'restore')
        self.assertEqual(self.jobs.read_bytes(), FAKE)
        saved = {p.read_bytes() for p in (self.root / '.panel-ds-history').glob('*.py')}
        self.assertEqual(len(saved), 4)
        self.assertIn(first, saved)
        self.assertTrue(module.exists())

    def test_conflicting_archive_left_intact(self):
        history = self.root / '.panel-ds-history'
        history.mkdir()
        old = history / (self.original + '.py')
        old.write_bytes(b'preserved')
        with self.assertRaises(RuntimeError):
            self.apply('canary')
        self.assertEqual(old.read_bytes(), b'preserved')
        self.assertEqual(self.jobs.read_bytes(), FAKE)

    def test_restart_failure_rolls_back(self):
        self.restart.side_effect = [RuntimeError('test'), None]
        with self.assertRaisesRegex(RuntimeError, 'test'):
            self.apply('canary')
        self.assertEqual(self.restart.call_count, 2)
        self.assertEqual(self.jobs.read_bytes(), FAKE)

    def test_busy_or_unrecognized(self):
        self.status['active_jobs'] = 1
        with self.assertRaises(RuntimeError):
            self.apply('canary')
        self.assertEqual(self.jobs.read_bytes(), FAKE)
        self.status['active_jobs'] = 0
        self.jobs.write_bytes(b'unknown')
        with self.assertRaises((RuntimeError, FileNotFoundError)):
            self.apply('canary')
        self.assertEqual(self.jobs.read_bytes(), b'unknown')
        self.restart.assert_not_called()


class ExistingHost(unittest.TestCase):
    def setUp(self):
        self.commands = []
        self.ready = dict(ok=True, patchId=host.YUV, default='yuv', phase='complete', staged=True,
                          changed=False, existingInstancesChanged=False, rollbackAvailable=True,
                          futureInstancesOnly=True, stoppedDefaultSelectionsChanged=0, stoppedInheritors=0)
        self.ds = dict(self.ready, patchId=host.DS, default='ds')
        self.ds_only = False
        self.slots = {'1': 'current', '2': 'stopped'}
        self.old = host.PINS['boot-health/boot_health.py']
        self.sources = Mock()
        for p in (patch.object(host.os.path, 'lexists', side_effect=self.exists),
                  patch.object(host, 'read', return_value=b'fixture'),
                  patch.object(host, 'sha', side_effect=lambda _: self.old),
                  patch.object(host, 'verify_sources', self.sources),
                  patch.object(host, 'run', self.simulate)):
            p.start()
            self.addCleanup(p.stop)

    def exists(self, path):
        return not (self.ds_only and path == host.HOME / 'functional-mesa-yuv/state.json')

    def simulate(self, args, stage):
        self.commands.append((stage, args[-1]))
        if stage in ('ds_status', 'ds_readback'):
            return self.ds
        if stage in ('yuv_status', 'yuv_readback'):
            return self.ready
        if stage == 'yuv_stage':
            return dict(self.ds, phase='initial', rollbackAvailable=False, changed=True)
        if stage == 'yuv_select':
            self.ds_only = False
            return dict(self.ready, changed=True)
        if stage in ('ram_check', 'ram_status'):
            return dict(installed=True, sha256=host.PINS['model-ram/xenoid-model-ram'])
        if stage == 'boot_inventory':
            return dict(ok=True, slots=self.slots)
        if stage in ('boot_install', 'boot_status'):
            return dict(ok=True, installed=True, timer='active', sha256=host.PINS['boot-health/boot_health.py'])
        self.fail('unexpected operation ' + stage)

    def test_temporary_contention_retries_only_the_observation(self):
        for name, result in (('ds', self.ds), ('yuv', self.ready)):
            stage = name + '_readback'
            with patch.object(host, 'run', side_effect=[RuntimeError(stage + '_busy'), result]) as run, \
                 patch.object(host.time, 'sleep') as sleep:
                host.default_status(['pinned'], stage)
                self.assertEqual(run.call_count, 2)
                for args, _ in run.call_args_list:
                    self.assertEqual(args, (['pinned', '--status-' + name + '-default'], stage))
                sleep.assert_called_once_with(1)

    def test_persistent_lock_and_unknown_errors_block_creation(self):
        for error, count in [('ds_status_busy', 22), ('ds_status_drift', 1)]:
            with patch.object(host, 'run', side_effect=RuntimeError(error)) as run, \
                 patch.object(host.time, 'sleep'), self.assertRaisesRegex(RuntimeError, error):
                try:
                    host.ds_status(['pinned'], 'ds_status')
                finally:
                    self.assertEqual(run.call_count, count)

    def test_preserve_stopped_inheritors_without_switching_default(self):
        self.ready.update(stoppedInheritors=3, futureInstancesOnly=False)
        self.slots.update({'3': 'stopped', '4': 'stopped'})
        self.assertTrue(host.prepare(DIR, False)['ok'])
        self.assertTrue(all(arg in ('--check', '--status', '--status-yuv-default')
                            for _, arg in self.commands))
        self.ready['stoppedDefaultSelectionsChanged'] = 1
        with self.assertRaises(RuntimeError):
            host.prepare(DIR, False)

    def test_changed_inheritance_during_readback(self):
        with patch.object(host, 'default_status', side_effect=[2, 1]), self.assertRaisesRegex(
                RuntimeError, 'yuv_inheritance_changed'):
            host.prepare(DIR, False)

    def test_registry_change_detected(self):
        with patch.object(host, 'sha', side_effect=['original', self.old, 'changed']), self.assertRaisesRegex(
                RuntimeError, 'registry_changed'):
            host.prepare(DIR, False)

    def test_existing_default_only_checked(self):
        r = host.prepare(DIR, False)
        self.assertTrue(r['ok'])
        self.assertFalse(r['bootChanged'])
        self.assertEqual(self.sources.call_count, 2)
        self.assertEqual(r['patchId'], host.YUV)
        self.assertTrue(all(arg in ('--check', '--status', '--status-yuv-default')
                            for _, arg in self.commands))
        self.assertEqual(self.commands[-1], ('yuv_readback', '--status-yuv-default'))

    def test_boot_upgrade_and_second_read(self):
        self.old = 'old'
        self.assertTrue(host.prepare(DIR, False)['bootChanged'])
        self.assertEqual(self.commands.count(('boot_install', '--upgrade')), 1)
        self.assertEqual(self.commands[-2:], [('boot_status', '--status'),
                                              ('yuv_readback', '--status-yuv-default')])

    def test_block_conflicting_default_before_any_write(self):
        self.ready['phase'] = 'pending'
        self.old = 'old'
        with self.assertRaises(RuntimeError):
            host.prepare(DIR, False)
        self.assertEqual(self.commands, [('yuv_status', '--status-yuv-default')])

    def test_ds_only_check_preserves_parent(self):
        self.ds_only = True
        self.ds.update(stoppedInheritors=1, futureInstancesOnly=False)
        self.assertEqual(host.prepare(DIR, True)['patchId'], host.DS)
        self.assertEqual([arg for _, arg in self.commands if arg.endswith('default')],
                         ['--status-ds-default'] * 2)
        self.assertTrue(all(arg in ('--check', '--status', '--status-ds-default')
                            for _, arg in self.commands))

    def test_ds_only_upgrade_keeps_instances_unchanged(self):
        self.ds_only = True
        self.assertEqual(host.prepare(DIR, False)['patchId'], host.YUV)
        self.assertEqual([arg for _, arg in self.commands if arg.endswith('default')],
                         ['--status-ds-default', '--stage-yuv-default', '--select-yuv-default',
                          '--status-yuv-default'])
        self.assertEqual(self.sources.call_count, 3)

    def test_no_default_change_with_stopped_inheritors(self):
        self.ds_only = True
        self.ds.update(stoppedInheritors=1, futureInstancesOnly=False)
        with self.assertRaisesRegex(RuntimeError, 'explicit_stopped_inheritance_required'):
            host.prepare(DIR, False)
        self.assertEqual(self.commands, [('ds_status', '--status-ds-default')])

    def test_invalid_stage_never_selects_or_recovers(self):
        self.ds_only = True
        def partial(args, stage):
            result = self.simulate(args, stage)
            return dict(result, staged=False) if stage == 'yuv_stage' else result
        with patch.object(host, 'run', side_effect=partial), self.assertRaisesRegex(
                RuntimeError, 'yuv_stage_unconfirmed'):
            host.prepare(DIR, False)
        self.assertEqual(self.commands[-1], ('yuv_stage', '--stage-yuv-default'))

    def test_partial_transition_or_changed_selection_blocks_creation(self):
        for at, field in [('yuv_stage', {'phase': 'prepared'}), ('yuv_stage', {'changed': 1}),
                          ('yuv_select', {'default': 'ds'}), ('yuv_select', {'stoppedInheritors': 1}),
                          ('yuv_select', {'existingInstancesChanged': True}),
                          ('yuv_readback', {'changed': True})]:
            self.ds_only = True
            self.commands.clear()
            def partial(args, stage):
                result = self.simulate(args, stage)
                return {**result, **field} if stage == at else result
            with self.subTest(stage=at, field=field), patch.object(host, 'run', side_effect=partial), \
                    self.assertRaises(RuntimeError):
                host.prepare(DIR, False)
            self.assertEqual(self.commands[-1][0], at)

    def test_registry_change_before_switch_stops_preparation(self):
        self.ds_only = True
        with patch.object(host, 'sha', side_effect=['original', self.old, 'changed']), self.assertRaisesRegex(
                RuntimeError, 'registry_changed'):
            host.prepare(DIR, False)
        self.assertFalse(any(stage.startswith('yuv_') for stage, _ in self.commands))

    def test_switch_failure_is_not_replayed(self):
        self.ds_only = True
        def fail(args, stage):
            if stage == 'yuv_select':
                raise RuntimeError('yuv_select_busy')
            return self.simulate(args, stage)
        with patch.object(host, 'run', side_effect=fail) as run, self.assertRaisesRegex(
                RuntimeError, 'yuv_select_busy'):
            host.prepare(DIR, False)
        self.assertEqual([args[0][-1] for args, _ in run.call_args_list if args[1].startswith('yuv_')],
                         ['--stage-yuv-default', '--select-yuv-default'])

    def test_ds_only_ambiguous_boot_record_stops_before_stage(self):
        self.ds_only = True
        self.slots['1'] = 'stale'
        with self.assertRaisesRegex(RuntimeError, 'boot_records_unconfirmed'):
            host.prepare(DIR, False)
        self.assertFalse(any(stage.startswith('yuv_') for stage, _ in self.commands))

    def test_ambiguous_boot_record_stops_upgrade(self):
        self.slots['1'] = 'untracked'
        self.old = 'old'
        with self.assertRaises(RuntimeError):
            host.prepare(DIR, False)
        self.assertNotIn(('boot_install', '--upgrade'), self.commands)


class EmptyBase(unittest.TestCase):
    def test_refuse_registry_and_unresolved_instances(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            self.assertIsNone(host.verify_fresh(root, root))
            registry = root / 'registry.json'
            for data in ({'leases': {}, 'pending': [1]}, {'leases': {'one': {}}}, {}):
                registry.write_text(json.dumps(data))
                with self.assertRaises(RuntimeError):
                    host.verify_fresh(root, root)
            registry.write_text('{"leases": {}}')
            (root / 'instances/one').mkdir(parents=True)
            with self.assertRaises(RuntimeError):
                host.verify_fresh(root, root)

    def test_incomplete_generation(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            (root / 'functional-mesa-yuv').mkdir()
            with self.assertRaises(RuntimeError):
                host.verify_fresh(root, root)
            (root / 'functional-mesa-yuv').rmdir()
            (root / 'functional-cpu-vulkan-v2').mkdir()
            with self.assertRaises(RuntimeError):
                host.verify_fresh(root, root)


if __name__ == '__main__':
    unittest.main()
