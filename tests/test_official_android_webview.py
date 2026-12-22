"""Exercise the Android 15 WebView repair without Docker or an Android device."""
import importlib.util
from itertools import count
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    'official_webview', Path(__file__).resolve().parents[1] / 'control/android_webview.py')
wv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wv)

STOCK = '/system/product/app/webview/webview.apk'
UPDATED = '/data/app/~~random/com.android.webview-abc/base.apk'
INSTALL = ('pm install -r --user 0 --abi arm64-v8a --pkg com.android.webview '
           '-S 198833725 < ' + STOCK)


class Guest:
    """Only permit known queries and the exact in-place replacement."""
    def __init__(self):
        self.installs = 0
        self.source = STOCK
        self.before = dict(abi='null', uid='10052', ce=1966346, de=2228377,
                           version=661308801, hidden='false')
        self.after = dict(self.before, abi='arm64-v8a')
        self.probe = Mock(return_value='ready')
        self.answers = {
            ('getprop', 'sys.boot_completed'): '1',
            ('getprop', 'ro.product.cpu.abilist'): 'arm64-v8a',
            ('am', 'get-current-user'): '0',
            ('dumpsys', 'webviewupdate'):
                'Current WebView package (name, version): (com.android.webview, 128.0.6613.88)',
            ('sha256sum', STOCK): wv.APK_SHA256 + '  ' + STOCK,
            ('sha256sum', UPDATED): wv.APK_SHA256 + '  ' + UPDATED,
        }

    def __call__(self, *args, **kwargs):
        path = UPDATED if self.installs else self.source
        if args == ('pm', 'path', '--user', '0', 'com.android.webview'):
            return 'package:' + path
        if args == ('dumpsys', 'package', 'com.android.webview'):
            return (f'  codePath={path.rsplit("/", 1)[0]}\n'
                    '  appId={uid}\n  primaryCpuAbi={abi}\n  versionCode={version} minSdk=26\n'
                    '  User 0: ceDataInode={ce} deDataInode={de} installed=true hidden={hidden} '
                    'suspended=false enabled=0\nHidden system packages:\n  primaryCpuAbi=null'
                    ).format(**(self.after if self.installs else self.before))
        if args == ('sh', '-c', INSTALL):
            self.installs += 1
            return 'Success'
        if args[:2] == ('sh', '-c') and args[3:] == ('webview-probe', path):
            return self.probe(args[2])
        return self.answers[args]


class AndroidWebViewTests(unittest.TestCase):
    def test_new_phone_repaired_once_and_verified_on_every_start(self):
        guest = Guest()
        guest.probe.side_effect = ['waiting', 'ready', 'ready']
        with patch.object(wv.time, 'sleep'):
            for changed in (True, False):
                result = wv.provision(guest, Mock())
                self.assertTrue(result['ready'])
                self.assertEqual(result['changed'], changed)
        self.assertEqual(guest.installs, 1)
        self.assertEqual(guest.probe.call_count, 3)
        probe = guest.probe.call_args.args[0]
        for token in ('webview_zygote', 'libwebviewchromium64.relro', '/maps'):
            self.assertIn(token, probe)

    def test_different_provider_or_release_left_alone(self):
        for change in ('provider', 'version'):
            guest = Guest()
            if change == 'provider':
                key = ('dumpsys', 'webviewupdate')
                guest.answers[key] = guest.answers[key].replace('com.android.', 'com.google.android.')
            else:
                guest.before['version'] += 1
            result = wv.provision(guest, Mock())
            self.assertFalse(result['applicable'])
            self.assertEqual(guest.installs, 0)

    def test_untrusted_or_unavailable_target_blocks_install(self):
        for query, answer, reason in [
                (('sha256sum', STOCK), '0' * 64, 'apk_mismatch'),
                (('am', 'get-current-user'), '10', 'profile_mismatch'),
                (('getprop', 'ro.product.cpu.abilist'), 'x86_64', 'profile_mismatch'),
                (('getprop', 'sys.boot_completed'), '0', 'boot_incomplete')]:
            guest = Guest()
            guest.answers[query] = answer
            with self.subTest(query=query), patch.object(wv.time, 'monotonic', side_effect=count(0, 60)), \
                    self.assertRaisesRegex(RuntimeError, reason):
                wv.provision(guest, Mock())
            self.assertEqual(guest.installs, 0)

    def test_waits_for_first_boot_and_provider_before_install(self):
        guest = Guest()
        boot = iter(['0', '1'])
        provider = iter(['Current WebView package is null'])

        def delayed(*args, **kwargs):
            if args == ('getprop', 'sys.boot_completed'):
                return next(boot)
            if args == ('dumpsys', 'webviewupdate'):
                return next(provider, guest(*args))
            return guest(*args, **kwargs)

        with patch.object(wv.time, 'sleep') as sleep:
            self.assertTrue(wv.provision(delayed, Mock())['ready'])
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(guest.installs, 1)

    def test_missing_provider_keeps_device_unready(self):
        guest = Guest()
        guest.answers['dumpsys', 'webviewupdate'] = 'Current WebView package is null'
        with patch.object(wv.time, 'monotonic', side_effect=count(0, 60)):
            with self.assertRaisesRegex(RuntimeError, 'provider_unavailable'):
                wv.provision(guest, Mock())
        self.assertEqual(guest.installs, 0)

    def test_hidden_or_non_stock_apk_never_replaced(self):
        guest = Guest()
        guest.before['hidden'] = 'true'
        with self.assertRaisesRegex(RuntimeError, 'package_unavailable'):
            wv.provision(guest, Mock())
        guest.before['hidden'] = 'false'
        guest.source = '/vendor/app/webview/webview.apk'
        with self.assertRaisesRegex(RuntimeError, 'unexpected_source'):
            wv.provision(guest, Mock())
        self.assertEqual(guest.installs, 0)

    def test_package_changed_while_checking_host(self):
        guest = Guest()
        with self.assertRaisesRegex(RuntimeError, 'package_changed'):
            wv.provision(guest, lambda: guest.before.update(version=999999999))
        self.assertEqual(guest.installs, 0)

    def test_install_success_is_insufficient_without_readback(self):
        for field in ('uid', 'ce', 'de', 'version', 'abi', 'digest'):
            guest = Guest()
            if field == 'digest':
                guest.answers['sha256sum', UPDATED] = '0' * 64
            else:
                guest.after[field] = '1'
            with self.subTest(field=field), self.assertRaisesRegex(
                    RuntimeError, 'identity_changed|readback_mismatch|abi_unresolved'):
                wv.provision(guest, Mock())
            self.assertEqual(guest.installs, 1)
            guest.probe.assert_not_called()

    def test_preload_timeout_does_not_repeat_install(self):
        guest = Guest()
        guest.probe.return_value = 'waiting'
        with patch.object(wv.time, 'monotonic', side_effect=count(0, 60)):
            with self.assertRaisesRegex(RuntimeError, 'preload_failed'):
                wv.provision(guest, Mock())
        self.assertEqual(guest.installs, 1)

    def test_container_restart_before_install_aborts(self):
        guest = Guest()
        cid, image = 'a' * 64, 'sha256:' + 'b' * 64
        iid, tag = '12345678-1234-4123-a123-123456789abc', 'c' * 12
        status = {'runtimeIdentity': {'containerId': cid, 'imageId': image, 'instanceId': iid},
                  'instance': {'instanceName': 'phone-1', 'resourceTag': tag}}
        labels = {'dev.xenoid.owner': 'xenoid', 'dev.xenoid.instance_name': 'phone-1',
                  'dev.xenoid.instance_id': iid, 'dev.xenoid.resource_tag': tag}
        pids = iter([123, 456])

        def docker(*args, **kwargs):
            if args == ('inspect', '--type=container', cid):
                return json.dumps([{'Id': cid, 'Image': image, 'Config': {'Labels': labels},
                                    'State': {'Pid': next(pids), 'Running': True, 'StartedAt': 'now'}}])
            self.assertEqual(args[:2], ('exec', cid))
            return guest(*args[2:], **kwargs)

        with patch.object(wv, 'docker', docker), self.assertRaisesRegex(RuntimeError, 'runtime_changed'):
            wv.ensure('1', status)
        self.assertEqual(guest.installs, 0)
