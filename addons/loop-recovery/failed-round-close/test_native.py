"""Synthetic filesystem publication tests, including uncertainty and drift."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import types
import unittest
from unittest.mock import patch

from test_recovery import HERE, builder


class NativeInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.old = {'system_anr_close.py': '# synthetic parent helper\n',
                    'system_contract.py': '# synthetic contract\n', 'waiting_input.py': '# synthetic waiting\n'}
        old_helper = builder.sha(self.old['system_anr_close.py'])
        self.old['worker_input.py'] = '# boot ' + old_helper + '\n'
        old_boot = builder.sha(self.old['worker_input.py'])
        self.old['script_host.py'] = '# worker ' + old_helper + ' ' + old_boot + '\n'
        suffix = '# synthetic successor\n'
        self.new = dict(self.old, **{'system_anr_close.py': self.old['system_anr_close.py'] + suffix})
        new_helper = builder.sha(self.new['system_anr_close.py'])
        self.new['worker_input.py'] = self.old['worker_input.py'].replace(old_helper, new_helper)
        self.new['script_host.py'] = self.old['script_host.py'].replace(old_helper, new_helper).replace(old_boot, builder.sha(self.new['worker_input.py']))
        old_pins = {n: builder.sha(v) for n, v in self.old.items()}; self.pins = {n: builder.sha(v) for n, v in self.new.items()}
        source = (HERE / 'native_install.py.txt').read_text()
        for key, value in {'PINS': self.pins, 'OLD_PINS': old_pins, 'PACKAGE': 'a' * 64,
                           'OLD_PACKAGE': 'b' * 64, 'SUFFIX_BYTES': len(suffix),
                           'INTERIM_PINS': None, 'INTERIM_PACKAGE': None, 'INTERIM_SUFFIX': ''}.items():
            source = source.replace('@' + key + '@', repr(value))
        self.parent_calls = 0
        def parent(base, files, overlays, **kw):
            self.parent_calls += 1
            self.assertEqual(files, self.old)
            for name, value in self.old.items():
                if (base / name).read_text() != value:
                    raise RuntimeError('synthetic_parent_preimage_changed')
            return {'schema': 'synthetic_parent', 'validated': True}
        self.module = types.ModuleType('synthetic_native_install')
        self.module.__dict__.update(hashlib=hashlib, json=json, os=os, stat=stat, re=re,
                                    _orphan_permission_install=parent)
        exec(compile(source, '<synthetic-native-install>', 'exec'), self.module.__dict__)
        for name, value in self.old.items():
            (self.base / name).write_text(value); (self.base / name).chmod(0o755)
        (self.base / 'keeper').write_text('must stay'); (self.base / 'keeper').chmod(0o600)
        self.parent = parent; self.old_pins = old_pins; self.suffix = suffix

    def install(self):
        return self.module._failed_round_install(self.base, self.new, {}, owner=os.getuid())

    def test_complete_inverse_archive_and_exact_idempotence(self):
        contract_inode = (self.base / 'system_contract.py').stat().st_ino
        result = self.install(); self.assertEqual(self.parent_calls, 1)
        for name, value in self.new.items():
            self.assertEqual((self.base / name).read_text(), value)
        self.assertEqual((self.base / 'system_contract.py').stat().st_ino, contract_inode)
        self.assertEqual(self.install(), result); self.assertEqual(self.parent_calls, 1)
        self.assertEqual((self.base / 'keeper').read_text(), 'must stay')

    def test_mixed_preimage_refused_before_archive(self):
        (self.base / 'script_host.py').write_text('# mixed source\n')
        with self.assertRaisesRegex(RuntimeError, 'predecessor_unknown|parent_preimage'):
            self.install()
        self.assertFalse(any(p.name.startswith('.failed-round') for p in self.base.iterdir()))

    def test_partial_publication_is_never_replayed(self):
        (self.base / ('.failed-round-close-backup-' + 'a' * 64)).mkdir(mode=0o700)
        with self.assertRaisesRegex(RuntimeError, 'partial_publication_requires_review'):
            self.install()
        self.assertEqual(self.parent_calls, 0)

    def test_archive_drift_blocks_idempotent_install(self):
        self.install(); archive = self.base / ('.failed-round-close-backup-' + 'a' * 64)
        (archive / 'script_host.py').write_text('# changed archive\n')
        with self.assertRaisesRegex(RuntimeError, 'archive_changed'):
            self.install()

    def test_unrelated_file_drift_blocks_receipt(self):
        self.install(); (self.base / 'keeper').write_text('changed')
        with self.assertRaisesRegex(RuntimeError, 'installed_inventory_changed'):
            self.install()

    def test_same_bytes_new_inode_blocks_receipt(self):
        self.install(); p = self.base / 'keeper'; data = p.read_bytes(); p.unlink(); p.write_bytes(data); p.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, 'installed_inventory_changed'):
            self.install()

    def test_symlink_and_target_overlay_refused(self):
        target = self.base / 'keeper'; target.unlink(); target.symlink_to('/dev/null')
        with self.assertRaisesRegex(RuntimeError, 'untrusted_file'):
            self.install()
        target.unlink(); target.write_text('must stay'); target.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, 'overlay_forbidden'):
            self.module._failed_round_install(self.base, self.new, {'script_host.py': (b'anything', 0o755)}, owner=os.getuid())

    def test_interim_publication_is_verified_and_retained_by_successor(self):
        # Install a real synthetic interim receipt/archive, then take the
        # alternate predecessor path without rewriting its history or SDK.
        self.install(); interim_receipt = self.base / ('.failed-round-close-publication-' + 'a' * 64 + '.json')
        interim_bytes = interim_receipt.read_bytes(); interim_inode = interim_receipt.stat().st_ino
        final = dict(self.old, **{'system_anr_close.py': self.old['system_anr_close.py'] + '# final synthetic suffix\n'})
        final['worker_input.py'] = self.old['worker_input.py'].replace(self.old_pins['system_anr_close.py'], builder.sha(final['system_anr_close.py']))
        final['script_host.py'] = self.old['script_host.py'].replace(self.old_pins['system_anr_close.py'], builder.sha(final['system_anr_close.py'])).replace(self.old_pins['worker_input.py'], builder.sha(final['worker_input.py']))
        final_pins = {n: builder.sha(v) for n, v in final.items()}
        text = (HERE / 'native_install.py.txt').read_text()
        for key, value in {'PINS': final_pins, 'OLD_PINS': self.old_pins, 'PACKAGE': 'c' * 64,
                           'OLD_PACKAGE': 'b' * 64, 'SUFFIX_BYTES': len('# final synthetic suffix\n'),
                           'INTERIM_PINS': self.pins, 'INTERIM_PACKAGE': 'a' * 64, 'INTERIM_SUFFIX': self.suffix}.items():
            text = text.replace('@' + key + '@', repr(value))
        namespace = dict(self.module.__dict__); namespace['_failed_round_interim_install'] = self.module._failed_round_install
        exec(compile(text, '<synthetic-successor>', 'exec'), namespace)
        receipt = namespace['_failed_round_install'](self.base, final, {}, owner=os.getuid())
        self.assertEqual(receipt['prior_package_sha256'], 'a' * 64)
        self.assertEqual(interim_receipt.read_bytes(), interim_bytes); self.assertEqual(interim_receipt.stat().st_ino, interim_inode)
        self.assertEqual(namespace['_failed_round_install'](self.base, final, {}, owner=os.getuid()), receipt)


if __name__ == '__main__':
    unittest.main()
