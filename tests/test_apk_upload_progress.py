"""Use synthetic controller assets, without a copy of the Fleet panel."""
from hashlib import sha256
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
bridge = runpy.run_path(str(ROOT/'control/install_upstream_panel.py'))
progress = runpy.run_path(str(ROOT/'control/apk_upload_progress.py'))
JS = 'live-app-1234567890abcdef.js'
CSS = 'live-style-1234567890abcdef.css'
INDEX = 'index.html'
SOURCE = {
    INDEX: f'<script src="/static/{JS}"></script><link href="/static/{CSS}">\n'
           '                <p id="apk-upload-error"></p>\n'.encode(),
    JS: b"""let state = {apkRequest: 0, apkUninstall: null,};
function reset() {
  state.sessionGeneration += 1;
}
async function uploadApk(event) {throw 'obsolete';}
async function deployApk(event) {}
$('apk-form').addEventListener('submit', uploadApk);
""",
    CSS: b'body { display: block; }\n',
}


class UploadProgressTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.static = self.root/'static'
        self.static.mkdir()
        for name, data in SOURCE.items():
            (self.static/name).write_bytes(data)
        self.files = progress['render'](SOURCE[INDEX], {k: SOURCE[k] for k in (JS, CSS)})
        self.targets = self.files.keys() - {INDEX}
        pins = patch.dict(progress['managed'].__wrapped__.__globals__,
                          BEFORE=bridge['digests'](SOURCE), AFTER=bridge['digests'](self.files))
        pins.start()
        self.addCleanup(pins.stop)
        self.before = self.snapshot()

    def snapshot(self):
        return {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob('*') if p.is_file()}

    def apply(self, replace=bridge['replace'], **kw):
        with progress['managed'](self.root, replace, **kw) as message:
            return message

    def test_check_publish_verify_and_restore(self):
        self.assertIn('validated', self.apply(check=True))
        self.assertEqual(self.before, self.snapshot())
        self.apply()
        self.assertIn(b'id="apk-transfer-meter"', (self.static/INDEX).read_bytes())
        for name in self.targets:
            data = (self.static/name).read_bytes()
            self.assertIn(sha256(data).hexdigest()[:16], name)
            self.assertIn(name, (self.static/INDEX).read_text())
            if name.endswith('.js'):
                self.assertIn(b'xhr.upload.onprogress', data)
                self.assertIn(b'xhr.status === 201', data)
                self.assertIn(b'state.apkUpload?.abort()', data)
                self.assertNotIn(b'obsolete', data)
        after = self.snapshot()
        self.assertIn('Verified', self.apply())
        self.apply(check=True, rollback=True)
        self.assertEqual(after, self.snapshot())
        self.apply(rollback=True)
        self.assertEqual(self.before, self.snapshot())

    def test_do_not_claim_existing_install_or_unknown_html(self):
        for name, data in self.files.items():
            (self.static/name).write_bytes(data)
        live = self.snapshot()
        self.assertIn('Verified', self.apply())
        self.apply(rollback=True)
        self.assertEqual(live, self.snapshot())
        (self.static/INDEX).write_bytes(b'other UI')
        unknown = self.snapshot()
        self.assertIn('Skipped', self.apply())
        self.assertEqual(unknown, self.snapshot())

    def test_existing_asset_is_never_deleted_or_overwritten(self):
        shared = next(iter(self.targets))
        path = self.static/shared
        path.write_bytes(self.files[shared])
        old = self.snapshot()
        self.apply()
        self.apply(rollback=True)
        self.assertEqual(old, self.snapshot())
        path.write_bytes(b'foreign data')
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(b'foreign data', path.read_bytes())

    def test_linked_path_and_tampered_content_fail_before_mutation(self):
        target = self.static/next(iter(self.targets))
        target.symlink_to(self.root/'does-not-exist')
        with self.assertRaises(ValueError):
            self.apply()
        self.assertFalse((self.root/'does-not-exist').exists())
        target.unlink()
        (self.static/JS).write_bytes(b'incompatible')
        old = self.snapshot()
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(old, self.snapshot())

    def test_failed_install_and_failed_bridge_restore_previous_state(self):
        def interrupted(path, data, info):
            if path.name == INDEX:
                raise OSError('simulated publish failure')
            bridge['replace'](path, data, info)
        with self.assertRaises(OSError):
            self.apply(replace=interrupted)
        self.assertEqual(self.before, self.snapshot())
        for rollback in (False, True):
            if rollback:
                self.apply()
            old = self.snapshot()
            with self.assertRaisesRegex(RuntimeError, 'bridge failure'):
                with progress['managed'](self.root, bridge['replace'], rollback=rollback):
                    raise RuntimeError('bridge failure')
            self.assertEqual(old, self.snapshot())


if __name__ == '__main__':
    unittest.main()
