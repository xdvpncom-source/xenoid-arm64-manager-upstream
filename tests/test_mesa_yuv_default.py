"""Public host entry, panel packaging and creation order. No privileged operations."""
import base64
import hashlib
import json
import os
from pathlib import Path
from legacy_entrypoints import legacy_entrypoint
import runpy
import subprocess
import types
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

import test_cpu_vulkan_ds as ds_test

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / 'addons/rootfs-graphics/mesa-yuv/defaults'
load = ds_test.load
yuv = load(FOLDER / 'handoff.py')
entry = load(FOLDER / 'compose_yuv.py')
pkg = load(FOLDER.parent / 'pkg/prebuilt.py')
native = types.SimpleNamespace(canonical=ds_test.test.cpu.encode)
bundle = load(ROOT / 'addons/panel-bootstrap/build.py')
parent = ds_test.wrapper
ds, vk = ds_test.ds, ds_test.vk


def sha(data):
    return hashlib.sha256(data).hexdigest()


def baseline():
    cpu = ds_test.test.cpu
    return ds.candidate(cpu, vk.candidate(cpu, json.loads(ds_test.test.SPEC)))


class Installer(TestCase):
    def test_exact_entry_and_controller_pins(self):
        result = load(FOLDER / 'build.py').build()
        self.assertEqual(result, (FOLDER / 'entry.sh').read_bytes())
        self.assertLess(len(result), 1048576)
        root = legacy_entrypoint('install.sh').read_text()
        self.assertIn("entry_sha='" + sha(result) + "'", root)
        self.assertIn('entry_relative=addons/rootfs-graphics/mesa-yuv/defaults/entry.sh', root)
        self.assertIn('main/addons/rootfs-graphics/mesa-yuv/defaults/entry.sh', root)
        for script in [legacy_entrypoint('install.sh'), FOLDER / 'entry.sh']:
            subprocess.run(['bash', '-n', str(script)], check=True)
            out = subprocess.check_output(['bash', str(script), '--help'])
            for mode in entry.MODES:
                self.assertIn(mode.encode(), out)
        client = runpy.run_path(str(ROOT / 'addons/prebuilt/panel.py'))
        self.assertEqual(sha(bundle.pack()), client['GRAPHICS'])
        self.assertEqual(bundle.HOST['PINS']['entry.sh'], sha(result))
        self.assertEqual(bundle.HOST['YUV'], yuv.NEW)

    def test_cli_separates_successor_and_earlier_operations(self):
        for flag, mode in entry.MODES.items():
            self.assertEqual(entry.select_args(parent, ds_test.public, [flag]), (mode, None, None, False))
            for bad in [flag, '--select-ds-default', '--install-only', '--check']:
                with self.assertRaises(ValueError):
                    entry.select_args(parent, ds_test.public, [bad, flag])
        for flag, mode in parent.MODES.items():
            self.assertEqual(entry.select_args(parent, ds_test.public, [flag]), (None, mode, None, False))

    def test_three_libraries_only_and_full_manifest_pin(self):
        original = baseline()
        new = yuv.candidate(pkg, native, original)
        self.assertEqual(new['id'], yuv.NEW)
        self.assertEqual({r['path'] for r, b in zip(new['files'], original['files']) if r != b},
                         set(pkg.INPUTS))
        original['files'][0]['mode'] = '0777'
        with self.assertRaisesRegex(RuntimeError, 'ds_required'):
            yuv.candidate(pkg, native, original)

    @skipUnless('DS_PREBUILT' in os.environ, 'set DS_PREBUILT to the verified DS libraries')
    def test_abi_validation_of_real_prebuilt_libraries(self):
        source = Path(os.environ['DS_PREBUILT'])
        def read(k, row):
            flat = source / Path(k).name
            return (flat if flat.is_file() else source / k).read_bytes()
        old = baseline()
        new = yuv.candidate(pkg, native, old)
        outputs = yuv.decode(pkg, vk, old, new, read)
        self.assertEqual(len(outputs), 3)
        for name, data in outputs.items():
            self.assertIsInstance(data, bytes)
            self.assertEqual(sha(data), next(r['sha256'] for r in new['files'] if r['path'] == name))

    def test_under_parent_lock_before_official_create(self):
        calls = []
        host = types.SimpleNamespace(base=ROOT/'unused', P=object())
        args = ds_test.public.options([])
        def native_top(host, owner, manifest, *, fresh_default, **k):
            calls.append('lock')
            result = fresh_default()
            calls.append('create')
            return result
        v4 = types.SimpleNamespace(transaction=native_top)
        def execute(*a):
            return v4.transaction(host, None, None, fresh_default=Mock())
        cpu = types.SimpleNamespace(execute=execute)
        def install_ds(*a, **k):
            calls.append('ds')
            return dict(ok=True, patchId=ds.NEW)
        def install_yuv(*a, **k):
            self.assertIs(k['host'], host)
            calls.append('yuv')
            return dict(ok=True, patchId=yuv.NEW)
        with patch.object(ds, 'invoke', install_ds), patch.object(yuv, 'invoke', install_yuv), \
                patch.object(ds, 'exists', return_value=True), patch.object(yuv, 'exists', return_value=False):
            entry.compose(yuv, pkg, ds, parent, ds_test.public, vk, cpu, v4, None, None, None, args, None, None)
        self.assertEqual(calls, ['lock', 'ds', 'yuv', 'create'])
        self.assertIs(v4.transaction, native_top)

    def test_only_lock_acquisition_can_retry(self):
        host = load(ROOT / 'addons/panel-bootstrap/host.py')
        busy = types.SimpleNamespace(returncode=1, stdout=b'{"ok":false,"error":"busy","lockScope":"running"}')
        done = types.SimpleNamespace(returncode=0, stdout=b'{"ok":true}')
        with patch.object(host.time, 'sleep'), patch.object(host.subprocess, 'run', side_effect=[busy, done]):
            self.assertTrue(host.run(['--stage-yuv-default'], 'yuv_stage')['ok'])
        busy.stdout = b'{"ok":false,"error":"busy","lockScope":"unknown"}'
        with patch.object(host.subprocess, 'run', return_value=busy) as run, self.assertRaises(RuntimeError):
            try:
                host.run(['--select-yuv-default'], 'yuv_select')
            finally:
                run.assert_called_once()
