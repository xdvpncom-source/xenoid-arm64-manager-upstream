"""Install the known Fleet upload UI offline, without bundling the panel."""
from contextlib import contextmanager, ExitStack
from hashlib import sha256
import json
from pathlib import Path


ASSETS = Path(__file__).resolve().with_name('apk_progress')
MARKER = '.xenoid-apk-progress-v1'
HTML = 'index.html'
BEFORE = {
    HTML: '48c1b4be7169dafa83847a80e292bfb9c369b1d410b358f374a7ca128c7e82ce',
    'live-app-91708334f47ec50c.js': '91708334f47ec50c9512aca43f92343eeeed08e6181d5c2631afcfe2375924b9',
    'live-style-0e1f913076112455.css': '0e1f9130761124551dd14c3f543aeb401183da8ab04b9822ecc00956c0b5725f',
}
AFTER = {
    HTML: '66b4b515eb295ae2719be0e47baf959bfc2653e761315473084900b89edee35d',
    'live-app-2ba4226b807627b2.js': '2ba4226b807627b204408a50463ba9de9d0253a786362cddf7afe9cb308165fd',
    'live-style-91c58c3a00ae87a4.css': '91c58c3a00ae87a4176cd2f2ec0e40c803d5f6d85c9f510cdc5f28d25ee78482',
}
METER = """                <div id="apk-transfer" class="apk-transfer" hidden>
                  <div class="apk-transfer-heading">
                    <span id="apk-transfer-label" role="status" aria-live="polite"></span>
                    <bdi id="apk-transfer-percent" dir="ltr" aria-hidden="true"></bdi>
                  </div>
                  <progress id="apk-transfer-meter" max="100" value="0" aria-label="درصد ارسال فایل APK" aria-describedby="apk-transfer-label apk-transfer-size"></progress>
                  <bdi id="apk-transfer-size" dir="ltr"></bdi>
                </div>
"""


def read(path, expected=None):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'Expected a regular file at {path}')
    data = path.read_bytes()
    if expected and sha256(data).hexdigest() != expected:
        raise ValueError(f'Unexpected upload UI file at {path}')
    return data


def render(index, sources):
    """Fingerprint each generated asset before linking it from the index."""
    html = index.decode()
    files = {}
    anchor = '                <p id="apk-upload-error"'
    html = html.replace(anchor, METER + anchor)
    for name, source in sources.items():
        text = source.decode()
        if name.endswith('.js'):
            start = text.index('async function uploadApk(')
            end = text.index('async function deployApk(', start)
            text = text[:start] + read(ASSETS/'upload.js').decode() + '\n' + text[end:]
            text = text.replace('apkRequest: 0, apkUninstall: null,',
                                'apkRequest: 0, apkUninstall: null, apkUpload: null,')
            text = text.replace('  state.sessionGeneration += 1;', """  state.sessionGeneration += 1;
  state.apkUpload?.abort();
  $('apk-transfer').hidden = true;""")
            submit = "$('apk-form').addEventListener('submit', uploadApk);"
            text = text.replace(submit, """$('apk-file').addEventListener('change', () => {
  if (!state.apkUpload) {
    $('apk-transfer').hidden = true;
    errorAt('apk-upload-error');
  }
});
""" + submit)
        else:
            text += '\n' + read(ASSETS/'upload.css').decode()
        data = text.encode()
        target = name.rsplit('-', 1)[0] + '-' + sha256(data).hexdigest()[:16] + Path(name).suffix
        html = html.replace(name, target)
        files[target] = data
    files[HTML] = html.encode()
    return files


@contextmanager
def managed(root, replace, *, check=False, rollback=False):
    """Run inside the controller lock. Revert UI edits if the bridge fails."""
    root = root.resolve(strict=True)
    static, marker = root/'static', root/MARKER
    index = static/HTML
    if marker.is_symlink() or static.is_symlink() or index.is_symlink():
        raise ValueError('Refusing linked upload UI paths')
    saved = read(marker) if marker.exists() else None
    if saved is None and not index.exists():
        yield 'Skipped upload progress (no Fleet UI)'
        return
    current = read(index)
    digest = sha256(current).hexdigest()
    if digest == AFTER[HTML]:
        for name in AFTER.keys() - {HTML}:
            read(static/name, AFTER[name])
        if saved is None or not rollback:
            yield 'Verified existing upload progress'
            return
    elif digest != BEFORE[HTML]:
        if saved is not None:
            raise ValueError('Managed upload UI changed')
        yield 'Skipped upload progress (unknown Fleet UI version)'
        return
    elif rollback and saved is None:
        yield 'No managed upload UI to restore'
        return

    sources = {name: read(static/name, value) for name, value in BEFORE.items() if name != HTML}
    targets = AFTER.keys() - {HTML}
    created = {name for name in targets if not (static/name).exists()}
    for name in targets:
        if (static/name).is_symlink():
            raise ValueError('Refusing linked upload assets')
        if name not in created:
            read(static/name, AFTER[name])

    if saved is not None:
        backup = json.loads(saved)
        original = backup['index'].encode()
        owned = set(backup['created'])
        if sha256(original).hexdigest() != BEFORE[HTML] or not created <= owned <= targets:
            raise ValueError('Invalid upload UI backup')
    else:
        original, owned = current, created
    metadata = index.stat()
    with ExitStack() as undo:
        if rollback:
            if not check:
                if original != current:
                    replace(index, original, metadata)
                    undo.callback(replace, index, current, metadata)
                for name in owned - created:
                    path = static/name
                    data, info = read(path, AFTER[name]), path.stat()
                    path.unlink()
                    undo.callback(replace, path, data, info)
                marker.unlink()
                undo.callback(replace, marker, saved, metadata)
            yield 'Upload progress rollback validated' if check else 'Restored original upload UI'
        else:
            files = render(original, sources)
            if {k: sha256(v).hexdigest() for k, v in files.items()} != AFTER:
                raise ValueError('Unexpected generated upload UI')
            if not check:
                if saved is None:
                    data = json.dumps(dict(index=original.decode(), created=sorted(owned))).encode()
                    replace(marker, data, metadata)
                    undo.callback(marker.unlink)
                for name in created:
                    replace(static/name, files[name], metadata)
                    undo.callback((static/name).unlink)
                # Switch over only once both matching, content-addressed assets exist.
                replace(index, files[HTML], metadata)
                undo.callback(replace, index, original, metadata)
            yield 'Upload progress validated' if check else 'Installed upload progress'
        undo.pop_all()
