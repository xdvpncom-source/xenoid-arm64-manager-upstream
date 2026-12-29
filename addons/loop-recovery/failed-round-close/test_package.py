"""Public selector checks and optional exact operator-source composition."""
import ast
import json
import os
from pathlib import Path
import types
import unittest
from unittest.mock import patch

from test_recovery import HERE, builder


class SelectorTests(unittest.TestCase):
    def fixture(self):
        pins = dict(builder.OLD_PINS)
        pins.update({'script_host.py': '1' * 64, 'system_anr_close.py': '2' * 64, 'worker_input.py': '3' * 64})
        source = builder.distribution((HERE.parent / 'orphan-permission-task/distribution.py').read_text(), pins, 'a' * 64)
        module = types.ModuleType('synthetic_selector'); module.__file__ = '/synthetic/worker_distribution.py'
        exec(compile(source, module.__file__, 'exec'), module.__dict__)
        old = object(); module._FAILED_ROUND_PREVIOUS_ADAPT = lambda files, host: old
        registry = {'schema': 'dev.xenoid.failed-round-close-distribution/v1', 'package_sha256': 'a' * 64, 'hosts': [25]}
        parent = {'schema': 'dev.xenoid.orphan-permission-distribution/v1', 'package_sha256': builder.OLD_PACKAGE, 'hosts': [25, 11]}
        values = {builder.REGISTRY: json.dumps(registry).encode(), module.ORPHAN_REGISTRY: json.dumps(parent).encode()}
        module.read = lambda p: values[p.name]
        return module, old, registry, values

    def test_missing_optional_registry_preserves_old_output(self):
        module, old, _, _ = self.fixture()
        with patch.object(module.os.path, 'lexists', return_value=False):
            self.assertIs(module.adapt({}, 25), old)

    def test_unselected_host_preserves_old_output(self):
        module, old, _, _ = self.fixture()
        with patch.object(module.os.path, 'lexists', return_value=True):
            self.assertIs(module.adapt({}, 11), old)

    def test_duplicate_or_outside_enrollment_rejected(self):
        for hosts in ([25, 25], [30]):
            module, _, registry, values = self.fixture(); registry['hosts'] = hosts
            values[builder.REGISTRY] = json.dumps(registry).encode()
            with patch.object(module.os.path, 'lexists', return_value=True), self.assertRaises(RuntimeError):
                module.adapt({}, 25)

    def test_mixed_selected_bundle_rejected(self):
        module, _, _, _ = self.fixture(); module._FAILED_ROUND_PREVIOUS_ADAPT = lambda files, host: {}
        with patch.object(module.os.path, 'lexists', return_value=True), self.assertRaisesRegex(RuntimeError, 'preimage_changed'):
            module.adapt({}, 25)


class OperatorCompositionTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get('XENOID_TEST_NEXT_CONTROLLER_DIRECTORY')
                         and os.environ.get('XENOID_TEST_NEXT_WORKER_SOURCE'), 'exact operator-source fixtures not supplied')
    def test_exact_native_inverse_and_real_boot_validator(self):
        directory = Path(os.environ['XENOID_TEST_NEXT_CONTROLLER_DIRECTORY'])
        worker = Path(os.environ['XENOID_TEST_NEXT_WORKER_SOURCE']).read_text()
        sources = {n: (directory / n).read_text() for n in builder.BEFORE}
        outputs, native, manifest = builder.build(sources, worker)
        function_map = lambda text: {n.name: ast.dump(n, include_attributes=False) for n in ast.parse(text).body
                                     if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        self.assertEqual(function_map(native['script_host.py']), function_map(worker))
        previous = (HERE.parent / 'orphan-permission-task/system_anr_close.py').read_text()
        self.assertTrue(native['system_anr_close.py'].startswith(previous))
        self.assertEqual(native['system_anr_close.py'].encode()[:-manifest['native_helper_suffix_bytes']], previous.encode())
        module = types.ModuleType('actual_composed_boot'); module.__file__ = '/synthetic/worker_input.py'
        exec(compile(native['worker_input.py'], module.__file__, 'exec'), module.__dict__)
        self.assertEqual(module.original_worker(native['script_host.py'], builder.sha(native['worker_input.py'])),
                         'b220ebf4e754f3dcae3cf9d3349ac9a8d050434eae8a28e99a8fff06dd7c56fa')
        with self.assertRaises(RuntimeError):
            module.original_worker(native['script_host.py'] + '\n# changed\n', builder.sha(native['worker_input.py']))
        _, install = builder.constant(outputs['device_scripts.py'], 'INSTALL')
        self.assertIn('def _orphan_permission_install(', install)
        self.assertIn('def _failed_round_install(', install)
        self.assertEqual(manifest['scenario_sha256'], builder.sha((HERE.parent.parent / 'assigned-vpn/assigned_vpn.py').read_bytes()))


if __name__ == '__main__':
    unittest.main()
