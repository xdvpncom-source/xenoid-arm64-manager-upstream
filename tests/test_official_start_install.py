"""Offline packaging and migration tests for controllers with the manual Start overlay."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
bridge = SimpleNamespace(**runpy.run_path(str(ROOT/'control/install_upstream_panel.py')))
ADDON = ROOT/'addons/start-readiness'
CONTROLLER = (ADDON/'controller.py').read_bytes()
DEVICE = (ADDON/'device.py').read_text()
LEGACY = CONTROLLER + b'\nDEVICE_SOURCE = ' + repr(DEVICE).encode() + b'\n'
PIN = 'a5feb661b794d0610b1d9b38730e71e22f1a1cccea621ab1a7fed773ec2a516e'
MODULE = 'panel_start_readiness_' + PIN
IMPORT = f'import {MODULE} as readiness\n'
OFFICIAL = 'import official_start_readiness as readiness\n'
HELPER = 'official_start_readiness.py'


class ReadinessPackageTests(unittest.TestCase):
    def test_only_reboot_and_its_ssh_budget_change(self):
        self.assertEqual(hashlib.sha256(LEGACY).hexdigest(), PIN)
        raw = bridge.official_readiness()
        controller, source = {}, {'__name__': 'manual_start'}
        with patch.dict(sys.modules, apks=Mock(), storage=Mock()):
            exec(raw, controller)
        device = controller['DEVICE_SOURCE']
        exec(device, source)
        adapter = (ROOT/'control/official_start.py').read_text().rstrip()
        self.assertIn(adapter + '\n\n\nclass Android:', device)
        stripped = device.replace(adapter + '\n\n\n', '')
        prefix = DEVICE.split('    def reboot(self):')[0].replace(
            '        if guest.protected():\n            return "protected_before"',
            '        if _start_foreground(guest):\n            return "protected_before"')
        self.assertEqual(stripped.split('    def reboot(self):')[0], prefix)
        self.assertEqual(stripped.split('    def open_app(self):')[1], DEVICE.split('    def open_app(self):')[1])
        source['reboot_owned'] = Mock()
        guest = object()
        source['Android'].reboot(guest)
        source['reboot_owned'].assert_called_once_with(guest)
        self.assertEqual(raw.split(b'\nDEVICE_SOURCE = ')[0].replace(
            b'timeout=1440 if request["action"] == "reboot" else 360,', b'timeout=360,'), CONTROLLER)
        self.assertLess(1440, controller['WAIT_SECONDS'])
        for action, timeout in [('reboot', 1440), ('open', 360), ('poll', 360)]:
            request = dict(action=action, device_id=1, run_id='123', binding={})
            ssh = Mock()
            ssh.root.return_value = SimpleNamespace(code=0, stdout=json.dumps(dict(request, ok=True)))
            controller['call'](ssh, request)
            ssh.root.assert_called_once_with(['python3', '-B', '-c', device], stdin=json.dumps(request).encode(),
                                             timeout=timeout, capture=16384)

    def test_recovery_checks_the_generated_start_helper(self):
        recovery = runpy.run_path(str(ROOT / 'addons/loop-recovery/compatibility.py'))
        dependencies = recovery['TRUSTED_PANEL_APIS'][recovery['OFFICIAL_START_API']]
        self.assertEqual(dependencies[bridge.READINESS_FILE],
                         hashlib.sha256(bridge.official_readiness()).hexdigest())

    def test_recovery_pins_the_host_and_helpers_from_the_same_release(self):
        recovery = runpy.run_path(str(ROOT / 'addons/loop-recovery/compatibility.py'))
        pins = recovery['OFFICIAL_START_DEPENDENCIES']
        files = {'official-host.tar.gz': bridge.archive(), HELPER: bridge.official_readiness()}
        for name in ('upstream_panel.py', 'upstream_worker.py', 'upstream_regeneration.py',
                     *bridge.HELPERS):
            files[name] = (ROOT / 'control' / name).read_bytes()
        self.assertEqual(set(files), set(pins) - {'jobs.py'})
        for name, raw in files.items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256(raw).hexdigest(), pins[name])

    def test_release_contains_one_complete_controller_only_recovery_companion(self):
        prefix = 'addons/loop-recovery/'
        self.assertTrue(set(bridge.HOST).isdisjoint(bridge.RECOVERY))
        with tarfile.open(fileobj=io.BytesIO(bridge.archive(bridge.RELEASE)), mode='r:gz') as package:
            names = [name for name in package.getnames() if name.startswith(prefix)]
            sums = package.extractfile(prefix + 'SHA256SUMS').read().decode().splitlines()
            expected = {prefix + 'README.md', prefix + 'SHA256SUMS'}
            for line in sums:
                digest, filename = line.split()
                path = prefix + filename
                expected.add(path)
                self.assertEqual(hashlib.sha256(package.extractfile(path).read()).hexdigest(), digest)
            self.assertCountEqual(names, expected)
            self.assertIn(prefix + 'compatibility.py', expected)
            self.assertIn(prefix + 'install.sh', expected)

    def test_standalone_package_rebuilds_identical_host_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with tarfile.open(fileobj=io.BytesIO(bridge.archive(bridge.RELEASE)), mode='r:gz') as archive:
                self.assertEqual(archive.getnames(), list(bridge.RELEASE))
                for member in archive:
                    self.assertTrue(member.isfile())
                    target = root/member.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(archive.extractfile(member).read())
            builder = runpy.run_path(str(root/'control/install_upstream_panel.py'))
            self.assertEqual(builder['archive'](), bridge.archive())
            self.assertEqual(builder['archive'](builder['RELEASE']), bridge.archive(bridge.RELEASE))

    def test_standalone_release_rebuilds_and_verifies_the_pinned_module(self):
        dependencies = {'control/official_start.py', 'addons/start-readiness/controller.py',
                        'addons/start-readiness/device.py'}
        self.assertTrue(dependencies.isdisjoint(bridge.HOST))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with tarfile.open(fileobj=io.BytesIO(bridge.archive(bridge.RELEASE)), mode='r:gz') as archive:
                for name in dependencies | {'control/install_upstream_panel.py', 'control/android_tun.py'}:
                    self.assertEqual(archive.getnames().count(name), 1)
                    (root/name).parent.mkdir(parents=True, exist_ok=True)
                    (root/name).write_bytes(archive.extractfile(name).read())
            render = runpy.run_path(str(root/'control/install_upstream_panel.py'))['official_readiness']
            self.assertEqual(render(), bridge.official_readiness())
            (root/'addons/start-readiness/device.py').write_text(DEVICE + '\n')
            with self.assertRaisesRegex(ValueError, 'readiness sources'):
                render()


class ReadinessInstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.scripts = self.root/'device_scripts.py'
        self.helper = self.root/HELPER
        self.manifest = self.root/bridge.BACKUP/'manifest.json'
        self.base = 'class Scripts:\n    def _prepare(self, ssh):\n' + bridge.PREPARE + '\n'
        self.scripts.write_text(IMPORT + self.base)
        (self.root/(MODULE + '.py')).write_bytes(LEGACY)
        (self.root/'jobs.py').write_text(
            'class Jobs:\n' + bridge.OPERATE + '        pass\n' + bridge.APKMETHOD +
            '        self._transfer_apk(ssh, host["id"], {device_id: current[device_id] for device_id in eligible}, parameters, log)\n' +
            bridge.TRANSFER + '        if True:\n' + bridge.BINDING + bridge.OLD)
        (self.root/'qa_graphics.py').write_bytes((ROOT/'qa/qa_graphics.py').read_bytes())
        (self.root/'preview_remote.py').write_text('def main():\n    ' + bridge.BOUNDS + '\n        raise ValueError\n' + bridge.WORKERS + '\n        pass\n')
        (self.root/'preview_capture.py').write_text(bridge.EDGE + '\n    pass\n')

    def snapshot(self):
        return {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob('*') if p.is_file()}

    def previous(self):
        # The previous bridge only patched script preparation, leaving the legacy import intact.
        bridge.apply(self.root)
        self.helper.unlink()
        self.scripts.write_text(self.scripts.read_text().replace(OFFICIAL, IMPORT))
        manifest = json.loads(self.manifest.read_text())
        del manifest['after'][HELPER]
        manifest['after']['device_scripts.py'] = hashlib.sha256(self.scripts.read_bytes()).hexdigest()
        self.manifest.write_text(json.dumps(manifest))

    def test_install_verify_and_rollback_leave_legacy_overlay_intact(self):
        before = self.snapshot()
        bridge.apply(self.root, check=True)
        self.assertEqual(before, self.snapshot())
        bridge.apply(self.root)
        self.assertTrue(self.scripts.read_text().startswith(OFFICIAL))
        self.assertNotIn(IMPORT, self.scripts.read_text())
        self.assertEqual(self.helper.read_bytes(), bridge.official_readiness())
        self.assertEqual((self.root/(MODULE + '.py')).read_bytes(), LEGACY)
        self.assertEqual(json.loads(self.manifest.read_text())['after'][HELPER],
                         hashlib.sha256(self.helper.read_bytes()).hexdigest())
        self.assertEqual(bridge.apply(self.root), 'Verified existing bridge')
        bridge.apply(self.root, rollback=True)
        self.assertEqual(before, self.snapshot())

    def test_vanilla_panel_does_not_claim_a_readiness_module(self):
        self.scripts.write_text('# ' + IMPORT + self.base)
        self.helper.write_bytes(b'# unrelated\n')
        before = self.snapshot()
        bridge.apply(self.root)
        self.assertNotIn(OFFICIAL, self.scripts.read_text())
        self.assertNotIn(HELPER, json.loads(self.manifest.read_text())['after'])
        bridge.apply(self.root, rollback=True)
        self.assertEqual(before, self.snapshot())

    def test_unknown_or_ambiguous_pin_rejected_before_publication(self):
        for header in [IMPORT.replace(PIN, '0' * 64), IMPORT * 2, IMPORT.replace('as readiness', 'as other'),
                       f'from {MODULE} import remember\n']:
            self.scripts.write_text(header + self.base)
            before = self.snapshot()
            with self.assertRaisesRegex(ValueError, 'readiness import'):
                bridge.apply(self.root)
            self.assertEqual(before, self.snapshot())

    def test_upgrade_restores_previous_install_on_failure_and_can_retry(self):
        original = self.snapshot()
        self.previous()
        before = self.snapshot()
        self.assertEqual(bridge.apply(self.root, check=True), 'Controller bridge upgrade validated')
        self.assertEqual(before, self.snapshot())

        def fail(path, data, reference):
            if path.name == 'device_scripts.py':
                self.assertTrue(self.helper.is_file())
                raise OSError('simulated publish failure')
            bridge.replace(path, data, reference)

        with patch.dict(bridge.apply.__globals__, replace=fail):
            with self.assertRaisesRegex(OSError, 'simulated publish failure'):
                bridge.apply(self.root)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(bridge.apply(self.root), 'Upgraded the controller bridge')
        self.assertIn(OFFICIAL, self.scripts.read_text())
        self.assertEqual(self.helper.read_bytes(), bridge.official_readiness())
        bridge.apply(self.root, rollback=True)
        self.assertEqual(original, self.snapshot())

    def test_upgrade_and_rollback_protect_unmanaged_files_and_later_edits(self):
        self.previous()
        self.helper.write_bytes(b'# independently managed\n')
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, 'unmanaged file'):
            bridge.apply(self.root)
        self.assertEqual(before, self.snapshot())
        self.helper.unlink()
        bridge.apply(self.root)
        self.helper.write_bytes(b'# local changes\n')
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, 'content changed'):
            bridge.apply(self.root, rollback=True)
        self.assertEqual(before, self.snapshot())


if __name__ == '__main__':
    unittest.main()
