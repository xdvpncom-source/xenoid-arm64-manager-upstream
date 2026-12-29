"""New worker bundles are complete admissions; preceding profiles remain intact."""
from pathlib import Path
import unittest
from unittest.mock import patch

import host
import compatibility
import worker_distribution


class Bundles(unittest.TestCase):
    def test_complete_new_host_bundles_require_sdk_and_each_helper(self):
        for pins,kind in host.WORKER_INPUT_BUNDLES:
            with self.subTest(kind=kind):
                values=dict(pins)
                with patch.object(host,'SCRIPTS',Path('/fixture')),patch.object(host,'_worker_input_source',side_effect=lambda p:values[p.name]):
                    self.assertEqual(host.validate_helpers(),kind)
                    for name in ('script_runtime.py','worker_input.py','waiting_input.py'):
                        old=values[name];values[name]='0'*64
                        with self.assertRaisesRegex(host.Blocked,'helper_changed'):host.validate_helpers()
                        values[name]=old
    def test_new_controller_admission_is_additive(self):
        self.assertIn(compatibility.STOP_INTENT_API,compatibility.TRUSTED_PANEL_APIS)
        target=compatibility.TRUSTED_PANEL_APIS['fd2ef802733ce7fe3f6e88d10616228f653b3ec198d3b456c88f8e2281ce47c2']
        self.assertEqual(target['script_runtime.py'],'81ff66240a912dfbaa65b295e4a2c99dfa4603764a2e8d6102f8e5127825099a')
        for name,value in worker_distribution.HELPERS.items():self.assertEqual(target[name],value)
        for name,value in compatibility.ASSIGNED_BRIDGE_DEPENDENCIES.items():self.assertEqual(target[name],value)


if __name__=='__main__':unittest.main()
