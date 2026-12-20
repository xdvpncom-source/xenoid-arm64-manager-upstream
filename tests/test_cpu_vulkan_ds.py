"""Offline-only. Pinned old reader, real DS delta, no host commands or network."""
import base64
import re
import subprocess
import tempfile
import contextlib
import json
import os
from pathlib import Path
from legacy_entrypoints import legacy_entrypoint
import shutil
import types
import unittest
from unittest.mock import patch


def load(path):
    mod = types.ModuleType(path.stem)
    mod.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec'), mod.__dict__)
    return mod


root = Path(__file__).resolve().parents[1]
src = Path(os.environ.get('XENOID_TEST_PREVIOUS', root))
fixture = load(src / 'tests/test_cpu_vulkan_v2.py')
test, vk = fixture.test, fixture.vk
public = load(fixture.module / 'public.py')
directory = root / 'addons/rootfs-graphics/cpu-vulkan-ds'
ds = load(directory / 'ds.py')
wrapper = load(directory / 'compose.py')
builder = load(directory / 'build.py')
script = (directory / 'entry.sh').read_bytes()
delta = builder.unpack(script)
offline = test.AVAILABLE and 'XENOID_TEST_VK_DELTA' in os.environ


class Contract(unittest.TestCase):
    def test_explicit_stopped_cli(self):
        flag = '--include-stopped-inheritors'
        for name, mode in wrapper.MODES.items():
            self.assertEqual(wrapper.options(public, [name]), (mode, None, False))
            for argv in ([name, flag], [flag, name]):
                self.assertEqual(wrapper.options(public, argv), (mode, None, True))
            for extra in ('--check', '--rollback-vulkan-default', '--install-only', name, flag):
                with self.assertRaisesRegex(ValueError, 'conflicting_ds_arguments'):
                    wrapper.options(public, [name, flag, extra])
        _, args, allowed = wrapper.options(public, ['--install-only', flag])
        self.assertTrue(allowed and args.install_only)
        import io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            wrapper.options(public, [flag])

    def test_hashes_and_manifest(self):
        self.assertEqual(ds.sha(delta), ds.DELTA)
        self.assertEqual(ds.sha((fixture.module / 'public.py').read_bytes()), ds.PREVIOUS_PUBLIC)
        self.assertEqual(ds.sha((fixture.module / 'install.py').read_bytes()), ds.PRIOR_INSTALLER)
        spec = vk.candidate(test.cpu, json.loads(test.SPEC))
        after = ds.candidate(test.cpu, spec)
        self.assertEqual([(a['path'], sorted(k for k in a if a[k] != b[k]))
                          for a, b in zip(spec['files'], after['files']) if a != b],
                         [(ds.VK, ['bytes', 'sha256'])])
        self.assertEqual(after['id'], ds.NEW)
        spec['id'] = 'mismatch'
        with self.assertRaisesRegex(RuntimeError, 'ds_parent'):
            ds.candidate(test.cpu, spec)


    def test_reproducible_host_entry(self):
        previous = (root / 'tests/fixtures/cpu-vulkan-v2-install.sh').read_bytes()
        older = (fixture.module / 'entry.sh').read_bytes()
        new, entry = builder.build(previous, older, delta)
        # Keep the historical DS dispatcher reproducible after changing the default.
        self.assertEqual(ds.sha(new), 'a0019dbbd730ee2a9fa56c43e589d27e0844a44d900fbfaa0531cd06bb456289')
        self.assertEqual(entry, script)
        self.assertEqual(new.split(b'# Complete source128 before')[0], previous.split(b'# Complete source128 before')[0])
        self.assertEqual(new.split(b'release=v0.1.54')[1], previous.split(b'release=v0.1.54')[1])
        for path in (legacy_entrypoint('install.sh'), directory / 'entry.sh'):
            subprocess.run(['bash', '-n', str(path)], check=True)
            result = subprocess.run(['bash', str(path), '--help'], capture_output=True, check=True)
            self.assertIn(b'--rollback-ds-default', result.stdout)
            self.assertIn(b'--include-stopped-inheritors', result.stdout)
            self.assertIn(b'--recover-vulkan-default', result.stdout)
        with self.assertRaisesRegex(ValueError, 'pinned_v2_entry_required'):
            builder.build(previous + b' ', older, delta)
        with self.assertRaisesRegex(ValueError, 'pinned_delta_required'):
            builder.build(previous, older, delta[:-1])

    @unittest.skipUnless(offline, 'Provide pinned CPU and v4 assets')
    def test_check_pinned_asset_with_local_sources_only(self):
        with tempfile.TemporaryDirectory() as name, test.local_owner():
            folder = Path(name).resolve(strict=True)
            inputs = folder / 'sources'
            inputs.mkdir(mode=0o700)
            for path in test.PARENTS.iterdir():
                if path.is_file():
                    (inputs / path.name).symlink_to(path.resolve())
            for path in (test.MODULE / 'candidate.json', test.ASSETS / 'xenoid-cpu-libraries.tar.xz'):
                (inputs / path.name).symlink_to(path.resolve())
            outer = re.findall(rb"^(cat|base64 --decode) > ([a-z0-9A-Z._-]+) <<'(XENOID_(?:DELTA|FILE))'\n(.*?)^\3$", script, re.M | re.S)
            files = {k.decode(): (base64.b64decode(v) if cmd.startswith(b'base64') else v)
                     for cmd, k, border, v in outer}
            pins = {k.decode(): h.decode() for h, k in re.findall(rb'^([a-f0-9]{64})  ([a-z0-9A-Z._-]+)$', script.split(b"sha256sum --check --status <<'XENOID_SUMS'")[-1], re.M)}
            self.assertEqual(len(files), 11)
            self.assertEqual(pins, {k: ds.sha(raw) for k,raw in files.items()})
            for k, raw in files.items():
                (folder / k).write_bytes(raw)
            actual = load(folder / 'compose.py')
            with patch.dict(os.environ, XENOID_SUCCESSOR_ASSETS=str(inputs)), patch.object(
                    subprocess, 'Popen', side_effect=AssertionError('unexpected host command')):
                result = actual.run(folder, ['--check'])
            for k in ('ok', 'check', 'cpuQualified', 'cpuDefaultChecked', 'vulkanChecked',
                      'successorChecked', 'successorQualified'):
                self.assertTrue(result[k])
            self.assertFalse(result['defaultActivated'])
            self.assertFalse(result['runtimeCommandsExecuted'])
            self.assertEqual(result['vulkanPatchId'], ds.NEW)
            self.assertEqual(result['dsDriverSha256'], ds.VULKAN)
            self.assertEqual(result['vulkanSourceSha256'], builder.ARCHIVE_PIN)


@unittest.skipUnless(offline, 'Provide pinned CPU and v4 assets')
class Transition(unittest.TestCase):
    """Reuse a single tree so at most four full payloads coexist in temporary storage."""
    hook = fixture.Native.hook
    provision = fixture.Native.provision
    run_pair = fixture.Native.run_pair
    fixture_receipt = fixture.Native.fixture_receipt

    @classmethod
    def setUpClass(cls):
        fixture.Native.setUpClass.__func__(cls)
        for file in cls.work.glob('*.tar.*'):
            file.unlink()

    def setUp(self):
        test.Tests.setUp(self)
        self.provision()
        shutil.rmtree(self.work / 'parent-payload')
        shutil.copytree(self.work / 'reader/src', self.root / 'src')
        self.owner = self.top / 'functional-cpu-pair'
        self.child = self.top / ds.PARENT
        self.journal = self.top / ds.OWNER / 'state.json'
        self.history = self.owner / 'state.json'
        self.registered, self.stopped = set(), frozenset()
        self.cpu.write(self.top / 'xenoid-fleet', b'fixture', 0o700)
        self.cpu.write(self.top / 'functional-default/install.lock', b'', 0o600)
        self.created = []
        self.host = types.SimpleNamespace(
            upstream=self.root, base=self.top / 'panel-scripts', state=self.top / 'functional-default',
            readers_pending=lambda: False, own_reader_plan=False,
            snapshot=lambda: ('base', 'data', 'touch'), compare=self.assertEqual,
            P=types.SimpleNamespace(hold=lambda root: contextlib.nullcontext(), STATE=self.top, ROOT=self.root,
                snapshot=lambda root: ('base', 'data', 'touch'), compare=self.assertEqual,
                scope=lambda: ([], None, {}, [])))
        self.release = json.loads((self.work / 'functional-successor-release.json').read_bytes())
        candidate = self.release['candidate']
        observation = dict(ok=True, readOnly=True, state='committed', nativeFilesVerified=128,
                           manifestSha256=candidate['sdk'], nativeManifestSha256=candidate['native'],
                           sdkSha256=candidate['workerSha256'], sdkChanges=0, registrationChanges=0)
        self.observer = types.SimpleNamespace(observe=lambda: observation,
                                              report={'readerSha256': candidate['readerSha256']})

    def run_public(self, *argv):
        def previous():
            return dict(ok=True, patchId=self.parent['id'], defaultAfter=self.initial)

        def main(args):
            result = self.v4.transaction(self.host, self.observer, self.release, fresh_default=previous)
            if result['hostSourceReady'] and not args.install_only:
                with contextlib.contextmanager(self.f.graphics)(self.root) as (g, _):
                    self.created.append(g.manifest(self.root, state_path=self.state)['id'])
            return result
        with patch.object(self.v4, 'main', main), patch.object(self.cpu, 'PREFIX', self.top), \
             patch.object(self.v4, 'route', return_value='successor'):
            return wrapper.compose(ds, public, vk, self.cpu, self.v4, self.f, self.spec, self.work,
                                   public.options(argv), self.delta, delta)['futureGraphicsDefault']

    def operate(self, mode, older=False):
        return ds.invoke(vk, self.cpu, self.f, self.host.P, self.delta, delta, mode, older=older)

    def test_native_roundtrip(self):
        with self.assertRaisesRegex(RuntimeError, 'delta_input'):
            ds.rebuild(self.new_vk, delta[:-1])
        wrapper.validate(ds, public, vk, self.cpu, self.f, self.work, self.spec, self.delta, delta)
        verified = ds.rebuild(self.new_vk, delta)
        self.assertEqual(ds.sha(verified), ds.VULKAN)
        self.assertEqual(vk.abi(verified, vk.VK), vk.abi(self.new_vk, vk.VK))
        self.assertEqual(ds.sha((self.work / 'payload' / ds.VK).read_bytes()), vk.BASELINE)
        # Reuse only the verified in-memory deltas during simulated interruptions.
        for module, raw in ((vk, self.new_vk), (ds, verified)):
            replacement = patch.object(module, 'rebuild', return_value=raw)
            replacement.start()
            self.addCleanup(replacement.stop)
        with contextlib.contextmanager(self.f.graphics)(self.root) as (g, _):
            self.g = g
            self.run_pair()
            self.seed_v2()
        self.exercise()

    def seed_v2(self):
        shutil.rmtree(self.work / 'payload')
        self.assertTrue(fixture.Native.action(self, 'stage')['staged'])
        self.assertEqual(fixture.Native.action(self, 'select-default')['patchId'], vk.NEW)

    def exercise(self):
        prior = (self.child / 'state.json').read_bytes()
        grand = self.f.read(self.history)
        initial = self.f.pointer_snapshot(self.g, self.root)
        with vk.install_lock(self.top / 'functional-default/install.lock'), self.assertRaises(BlockingIOError):
            self.operate('stage')
        with self.assertRaisesRegex(RuntimeError, 'unregistered_inheritor'):
            ds.handoff(vk, self.cpu, self.f, self.g, self.root, self.instances, self.registered,
                       {'unbound'}, self.hook, self.delta, delta, 'stage')
        with patch.object(os, 'statvfs', return_value=types.SimpleNamespace(f_bavail=0, f_frsize=1)), \
             self.assertRaisesRegex(RuntimeError, 'staging_space'):
            self.operate('stage')
        self.assertEqual(self.f.pointer_snapshot(self.g, self.root), initial)
        name = 'b1111111-2222-3333-4444-555555555555'
        recorded = self.fixture_receipt(name, self.v2) / self.g.RECEIPT
        receipt = self.f.read(recorded)
        rename = os.rename
        def fail(src, dest):
            if str(dest).endswith(ds.VK):
                raise OSError('staging interrupted')
            return rename(src, dest)
        with patch.object(os, 'rename', fail), self.assertRaisesRegex(OSError, 'staging interrupted'):
            self.operate('stage')
        self.assertEqual(self.f.pointer_snapshot(self.g, self.root), initial)
        self.assertTrue(self.operate('stage')['staged'])
        self.assertFalse(self.operate('stage')['changed'])
        self.assertEqual(self.f.pointer_snapshot(self.g, self.root), initial)
        self.assertEqual(self.run_public()['patchId'], ds.NEW)
        self.assertEqual(self.created, [ds.NEW])
        self.assertFalse(self.run_public('--install-only')['changed'])
        self.assertFalse(self.operate('select-default')['changed'])
        self.assertTrue(self.operate('status')['rollbackAvailable'])
        with self.assertRaisesRegex(RuntimeError, 'restore_ds_first'):
            self.operate('rollback', older=True)
        with self.assertRaisesRegex(RuntimeError, 'restore_ds_first'):
            self.run_public('--rollback-cpu-default')
        self.assertEqual((self.child / 'state.json').read_bytes(), prior)
        self.assertEqual(self.operate('rollback')['patchId'], vk.NEW)
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.operate('status', older=True)['patchId'], vk.NEW)

        original_replace = os.replace
        for mode, target, after, final in (
            ('select-default', self.pointer, False, ds.NEW),
            ('rollback', self.pointer, True, vk.NEW),
            ('select-default', self.pointer, True, ds.NEW),
            ('rollback', self.child / 'state.json', False, vk.NEW),
            ('select-default', self.pointer, True, ds.NEW),
            ('rollback', self.child / 'state.json', True, vk.NEW),
        ):
            def crash(a, b):
                if Path(b) == target:
                    if after:
                        original_replace(a, b)
                    raise OSError('simulated_interruption')
                return original_replace(a, b)

            with patch.object(os, 'replace', crash), self.assertRaisesRegex(OSError, 'simulated_interruption'):
                self.operate(mode)
            self.assertFalse(self.operate('status')['ok'])
            with self.assertRaisesRegex(RuntimeError, 'explicit_recovery_required'):
                self.run_public()
            self.assertEqual(self.created, [ds.NEW])
            self.assertEqual(self.operate('recover')['patchId'], final)
            self.assertEqual(self.operate('status')['patchId'], final)
        self.assertEqual(self.operate('status', older=True)['patchId'], vk.NEW)
        self.assertEqual(self.f.read(self.history), grand)
        self.assertEqual(self.f.read(recorded), receipt)
        self.assertEqual(self.base.read_bytes(), self.base_data)
        self.assertEqual(self.operate('rollback', older=True)['patchId'], self.cpu.CURRENT)
        self.assertEqual(self.f.read(recorded), receipt)


@unittest.skipUnless(offline, 'Provide pinned CPU and v4 assets')
class FirstInstall(unittest.TestCase):
    hook = Transition.hook
    provision = Transition.provision
    setUp = Transition.setUp
    run_public = Transition.run_public
    operate = Transition.operate

    @classmethod
    def setUpClass(cls):
        Transition.setUpClass.__func__(cls)

    def test_from_v4_through_both_cpu_generations_to_ds(self):
        default = public.default
        def discard_extracted_copy(*args, **kwargs):
            result = default(*args, **kwargs)
            self.assertEqual(result['patchId'], vk.NEW)
            shutil.rmtree(self.work / 'payload')
            return result
        with patch.object(public, 'default', discard_extracted_copy):
            self.assertEqual(self.run_public()['patchId'], ds.NEW)
        self.assertEqual(self.created, [ds.NEW])
        self.assertEqual(self.base.read_bytes(), self.base_data)
        self.assertEqual(self.operate('status')['patchId'], ds.NEW)
        receipt = self.child / 'state.json'
        current = self.f.pointer_snapshot(self.g, self.root)
        self.g._write_bytes(receipt, receipt.read_bytes())
        with self.assertRaisesRegex(RuntimeError, 'owned_pointer_changed'):
            self.operate('rollback')
        self.assertEqual(self.f.pointer_snapshot(self.g, self.root), current)


@unittest.skipUnless(offline, 'Provide pinned CPU and v4 assets')
class Stopped(unittest.TestCase):
    """Pinned provider and reader. Only the external Docker/systemd inputs are simulated."""
    hook = Transition.hook
    provision = Transition.provision
    setUp = Transition.setUp
    run_public = Transition.run_public
    seed_v2 = Transition.seed_v2
    run_pair = Transition.run_pair
    fixture_receipt = Transition.fixture_receipt

    @classmethod
    def setUpClass(cls):
        Transition.setUpClass.__func__(cls)

    def test_locked_running_three_inherited_two_disabled(self):
        verified = ds.rebuild(self.new_vk, delta)
        for module, raw in ((vk, self.new_vk), (ds, verified)):
            replacement = patch.object(module, 'rebuild', return_value=raw)
            replacement.start()
            self.addCleanup(replacement.stop)
        self.run_pair()
        self.seed_v2()
        # Existing bound devices already have the immutable DS generation staged.
        self.assertTrue(ds.invoke(vk,self.cpu,self.f,self.host.P,self.delta,delta,'stage')['staged'])
        _, _, provider, _ = vk.inputs(self.assets)
        provider.STATE, provider.ROOT = self.top, self.root
        self.host.P = provider
        self.host.snapshot = lambda: provider.snapshot(self.root)
        self.host.compare = provider.compare
        instances = self.instances
        ids = ['%08x-2222-3333-4444-555555555555' % i for i in range(1,7)]
        containers, leases = [], {}
        write = self.cpu.write
        canonical = self.g.canonical
        for i,k in enumerate(ids):
            resource = 'test-' + str(i)
            name = 'guest-' + str(i)
            vol = 'data-' + str(i)
            location = self.top / ('fixture-volume-' + str(i))
            c = {'id': '%064x' % (i+1), 'image': 'fixture', 'resource': resource,
                 'instance': k, 'owner': 'xenoid', 'name': '/xenoid-android-' + resource,
                 'running': i==0, 'pid': 100 if i==0 else 0,
                 'mounts': [{'Destination':'/data', 'Type':'volume', 'Name':vol, 'Source':str(location)}]}
            containers.append(c)
            leases[k] = {'instance_id': k, 'instance_name': name, 'resource_tag':resource,
                         'volume_name':vol, 'state':'committed'}
            folder = instances / k
            write(folder/'operation.lock', b'', 0o600)
            write(folder/'allocation.json', canonical(leases[k]), 0o600)
            if i==0:
                self.fixture_receipt(k, ds.candidate(self.cpu, self.v2))
                for path in (folder/'device-identity.json',folder/'storage.json',
                             self.root/'.xenoid/instances'/name/'config.json'):
                    write(path,b'{}',0o600)
                for image in ('xenoid-data.img','xenoid-rootfs.img'):
                    header=bytes(1080)+bytes.fromhex('53ef')+bytes(62)
                    write(location/image,header,0o600)
            elif i>=4:
                write(folder/'graphics-patch'/self.g.DISABLED,canonical({'schema':self.g.DISABLED_SCHEMA,
                      'enabled':False,'patchId':vk.NEW}),0o600)
        write(self.top/'registry.json',canonical({'leases':leases}),0o600)
        provider.inspect_owned = lambda: json.loads(json.dumps(containers))
        provider.sdk_enablement = lambda: []
        def check_input(cid):
            self.assertEqual(cid, containers[0]['id'])
            return {'runningFixture':True}
        provider.input_snapshot = check_input
        def snapshot():
            return [{str(k):self.f.read(k,65536)[1] for k in instances.rglob('*') if k.is_file()},
                    provider.scope(), provider.snapshot(self.root)]
        def operation(mode, include=False, older=False):
            return ds.invoke(vk,self.cpu,self.f,provider,self.delta,delta,mode,include=include,older=older)
        def verify(expected):
            self.assertEqual(before, snapshot())
            with contextlib.contextmanager(self.f.graphics)(self.root) as (g, _):
                for k in ids[1:4]:
                    state = instances/k/'graphics-patch'
                    self.assertFalse(os.path.lexists(state))
                    self.assertEqual(g.manifest(self.root,state_path=state)['id'],expected)
                for k in ids[4:]:
                    self.assertFalse(self.f.recorded_selection(g,self.root,instances/k/'graphics-patch')['enabled'])
        before=snapshot()
        pointer=self.f.pointer_snapshot(self.g,self.root)
        for path, scope in ((self.top/'functional-default/install.lock','install'),
                            (instances/ids[0]/'operation.lock','running'),
                            (instances/ids[1]/'operation.lock','stopped'),
                            (instances/ids[-1]/'operation.lock','stopped')):
            with vk.install_lock(path):
                try:
                    operation('status')
                except BlockingIOError as exc:
                    self.assertEqual(wrapper.error_result(exc), {'ok':False,'error':'busy','lockScope':scope})
                else:
                    self.fail('unexpected second operation lock')
            self.assertEqual(self.f.pointer_snapshot(self.g,self.root),pointer)
        # Releasing the external lock is sufficient. No lock is retried or bypassed.
        result=operation('status')
        self.assertEqual(result['stoppedInheritors'],3)
        self.assertFalse(result['futureInstancesOnly'])
        self.assertFalse(result['existingInstancesChanged'])
        self.assertEqual(result['stoppedDefaultSelectionsChanged'],0)
        self.assertEqual(operation('stage')['stoppedDefaultSelectionsChanged'],0)
        with self.assertRaisesRegex(RuntimeError,'explicit_stopped_inheritance_required'):
            operation('select-default')
        with self.assertRaisesRegex(RuntimeError,'explicit_stopped_inheritance_required'):
            self.run_public()
        self.assertEqual(self.created,[])
        verify(vk.NEW)
        with vk.install_lock(self.top/'functional-default/install.lock'):
            result = self.run_public('--install-only','--include-stopped-inheritors')
        self.assertEqual(result['patchId'],ds.NEW)
        self.assertEqual(result['stoppedDefaultSelectionsChanged'],3)
        self.assertEqual(self.created,[])
        selected = json.loads(self.journal.read_bytes())
        self.assertEqual(selected['stoppedInheritance']['count'],3)
        self.assertEqual(selected['before']['value']['patchId'],vk.NEW)
        self.assertEqual(selected['after']['value']['patchId'],ds.NEW)
        verify(ds.NEW)
        with self.assertRaisesRegex(RuntimeError,'explicit_stopped_inheritance_required'):
            operation('rollback')
        # The original v4 reader plan owns all running locks in this branch.
        with vk.install_lock(self.top/'functional-default/install.lock'), provider.hold(self.root):
            self.host.own_reader_plan=True
            try:
                self.assertFalse(self.run_public('--install-only','--include-stopped-inheritors')['changed'])
            finally:
                self.host.own_reader_plan=False
        original=os.replace
        def crash(a,b):
            original(a,b)
            if Path(b)==self.pointer:
                raise OSError('simulated_interruption')
        with patch.object(os,'replace',crash), self.assertRaisesRegex(OSError,'simulated_interruption'):
            operation('rollback',True)
        self.assertFalse(operation('status')['ok'])
        with self.assertRaisesRegex(RuntimeError,'explicit_stopped_inheritance_required'):
            operation('recover')
        # Change only a captured physical reference in a synthetic read to prove
        # that a stale allocation cannot be used to finish a pending transition.
        read=self.f.read
        def mismatched(path,*args,**kwargs):
            data,ref=read(path,*args,**kwargs)
            if Path(path)==instances/ids[2]/'allocation.json':
                ref={**ref,'testMismatch':True}
            return data,ref
        with patch.object(self.f,'read',mismatched), self.assertRaisesRegex(RuntimeError,'recovery_inheritance_changed'):
            operation('recover',True)
        self.assertEqual(operation('recover',True)['patchId'],vk.NEW)
        self.assertFalse(self.journal.exists())
        self.assertEqual(operation('status',older=True)['stoppedInheritors'],3)
        verify(vk.NEW)
        self.assertEqual(operation('select-default',True)['patchId'],ds.NEW)
        self.assertEqual(operation('rollback',True)['patchId'],vk.NEW)
        verify(vk.NEW)


if __name__ == '__main__':
    unittest.main()
