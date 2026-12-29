"""Production distribution keeps SDK bytes and registry selection explicit."""
import ast
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import worker_distribution as d
import worker_controller_patch as c

HERE=Path(__file__).parent


class Distribution(unittest.TestCase):
    def setUp(self):
        self.worker=(HERE.parents[1]/'qa/script_host.py').read_text()
        self.registry={'schema':'dev.xenoid.worker-input-distribution/v1','bundle_id':d.BUNDLE_ID,'hosts':[7]}
        self.contents={d.REGISTRY:json.dumps(self.registry).encode(),**{name:(HERE/name).read_bytes()for name in d.HELPERS}}
        self.enterContext(patch.object(d.os.path,'lexists',return_value=True))
        self.enterContext(patch.object(d,'read',side_effect=lambda p:self.contents[p.name]))
    def test_disabled_target_is_identity_and_enabled_preserves_sdk_extras(self):
        files={'script_host.py':self.worker,'script_runtime.py':'SDK unchanged','extra_helper.py':'extension unchanged'}
        self.assertIs(d.adapt(files,8),files)
        new=d.adapt(files,7)
        self.assertEqual(new['script_runtime.py'],files['script_runtime.py']);self.assertEqual(new['extra_helper.py'],files['extra_helper.py'])
        self.assertEqual(hashlib.sha256(new['script_host.py'].encode()).hexdigest(),d.WORKERS[hashlib.sha256(self.worker.encode()).hexdigest()])
    def test_unknown_worker_or_changed_helper_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError,'variant_not_reviewed'):d.adapt({'script_host.py':self.worker+'\n'},7)
        self.contents['worker_input.py']+=b'\n'
        with self.assertRaisesRegex(RuntimeError,'helper_changed'):d.adapt({'script_host.py':self.worker},7)
    def test_registry_is_exact_and_unknown_bundle_is_rejected(self):
        self.registry['bundle_id']='wrong';self.contents[d.REGISTRY]=json.dumps(self.registry).encode()
        with self.assertRaisesRegex(RuntimeError,'registry_changed'):d.adapt({'script_host.py':self.worker},7)
    def test_release_has_no_operating_host_list(self):
        value=json.loads((HERE/'worker-input-release.json').read_text())
        self.assertNotIn('hosts',value);self.assertEqual(value['helpers'],d.HELPERS);self.assertEqual(value['workers'],d.WORKERS)


class ControllerPatch(unittest.TestCase):
    def test_unknown_controller_and_changed_install_are_rejected(self):
        with self.assertRaisesRegex(RuntimeError,'not_reviewed'):c.patch('unknown')
        with self.assertRaisesRegex(RuntimeError,'install_set_changed'):c.render_install('files = {}\n')
    def test_supported_already_patched_hash_is_noop(self):
        source='already-reviewed'
        with patch.object(c,'AFTER',c.sha(source)):self.assertIs(c.patch(source),source)
    def test_install_transform_preserves_normal_path_and_checks_sdk_before_publish(self):
        source="""if set(files) != {'script_host.py','script_runtime.py'}:
    raise RuntimeError('invalid')
def run():
    overlays = select_overlays(base, files)
    for name, content in files.items():
        write(name,content)
"""
        output=c.render_install(source);compile(output,'install','exec')
        self.assertIn("_observed!=_wanted or _mode!=_wanted_mode",output)
        self.assertIn("worker_distribution_original_backup_missing",output)
        self.assertLess(output.index('_observed!=_wanted'),output.index('    for name in order:'))
        self.assertIn('if _WORKER_INPUT_ACTIVE:',output)
        self.assertIn("set(files) not in",output)


if __name__=='__main__':unittest.main()
