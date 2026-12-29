"""Offline installer fences and immutable existing files; no service actions."""
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

import worker_input_install as i


class Install(unittest.TestCase):
    def setUp(self):
        self.temp=self.enterContext(tempfile.TemporaryDirectory());root=Path(self.temp)
        self.panel=root/'panel';self.panel.mkdir();self.companion=root/'companion';self.companion.mkdir();self.archive=root/'archive'
        self.uid=os.geteuid();(self.panel/'device_scripts.py').write_text('old')
        for name in i.OLD_COMPANION:(self.companion/name).write_bytes((i.HERE/name).read_bytes())
        self.sdk=self.panel/'script_runtime.py';self.sdk.write_text('SDK');self.sdk.chmod(0o755)
        self.extra=self.companion/'debug_extension.py';self.extra.write_text('keep')
        self.enterContext(patch.object(i.compatibility,'validate_panel'))
        self.enterContext(patch.object(i.patch,'patch',side_effect=lambda raw:'new'if raw in('old','new')else self.fail('unexpected controller')))
    def plan(self,hosts=None):return i.plan(self.panel,self.companion,hosts,owner=self.uid)
    def test_apply_and_repeat_preserve_sdk_extra_inodes_and_original_backup(self):
        sdk=self.sdk.stat().st_ino;extra=self.extra.stat().st_ino
        value=self.plan([7]);result=i.apply(value,self.archive,quiet=lambda:None)
        self.assertTrue(result['changed']);self.assertEqual(self.sdk.stat().st_ino,sdk);self.assertEqual(self.extra.stat().st_ino,extra)
        backup=Path(result['archive']);before={p.name:p.read_bytes()for p in backup.iterdir()}
        self.assertFalse(i.apply(self.plan(None),self.archive,quiet=lambda:None)['changed'])
        self.assertEqual(before,{p.name:p.read_bytes()for p in backup.iterdir()})
        self.assertEqual(json.loads((self.panel/i.distribution.REGISTRY).read_text())['hosts'],[7])
    def test_explicit_new_registry_does_not_replace_code_or_old_backup(self):
        first=i.apply(self.plan([7]),self.archive,quiet=lambda:None);inode=(self.panel/'device_scripts.py').stat().st_ino
        i.apply(self.plan([7,9]),self.archive,quiet=lambda:None)
        self.assertEqual((self.panel/'device_scripts.py').stat().st_ino,inode);self.assertTrue(Path(first['archive']).exists())
    def test_active_service_or_unrelated_change_prevents_writes(self):
        value=self.plan([7]);self.sdk.write_text('changed')
        with self.assertRaisesRegex(RuntimeError,'unrelated_changed'):i.apply(value,self.archive,quiet=lambda:None)
        self.assertEqual((self.panel/'device_scripts.py').read_text(),'old')
        with self.assertRaises(RuntimeError):i.apply(self.plan([7]),self.archive,quiet=lambda:(_ for _ in()).throw(RuntimeError('busy')))
        self.assertEqual((self.panel/'device_scripts.py').read_text(),'old')
    def test_unknown_existing_helper_and_companion_are_not_replaced(self):
        (self.panel/'worker_input.py').write_text('unreviewed')
        with self.assertRaisesRegex(RuntimeError,'helper_changed'):self.plan([7])
        (self.panel/'worker_input.py').unlink();(self.companion/'host.py').write_text('unknown')
        with self.assertRaisesRegex(RuntimeError,'companion_variant'):self.plan([7])
    def test_root_symlink_is_resolved_once_and_replacement_blocks(self):
        alias=Path(self.temp)/'current';alias.symlink_to(self.panel,target_is_directory=True)
        value=i.plan(alias,self.companion,[7],owner=self.uid);alias.unlink();alias.symlink_to(self.companion,target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError,'panel_changed'):i.apply(value,self.archive,quiet=lambda:None)
    def test_target_mode_is_repaired_only_with_named_target(self):
        i.apply(self.plan([7]),self.archive,quiet=lambda:None)
        target=self.panel/'worker_input.py';target.chmod(0o640)
        # A distinct explicit configuration produces a new once-only archive.
        i.apply(self.plan([7,8]),self.archive,quiet=lambda:None)
        self.assertEqual(target.stat().st_mode&0o777,0o644)
    def test_unknown_registry_is_rejected_before_publication(self):
        value={'schema':'dev.xenoid.worker-input-distribution/v1','bundle_id':i.distribution.BUNDLE_ID,'hosts':[7,7]}
        (self.panel/i.distribution.REGISTRY).write_text(json.dumps(value))
        with self.assertRaisesRegex(RuntimeError,'registry_variant'):self.plan(None)
        self.assertEqual((self.panel/'device_scripts.py').read_text(),'old')
    def test_uncertain_partial_install_is_not_replayed(self):
        value=self.plan([7]);original=i.atomic;count=[0]
        def partial(*args,**kwargs):
            count[0]+=1
            if count[0]==2:raise OSError('simulated interruption')
            return original(*args,**kwargs)
        with patch.object(i,'atomic',side_effect=partial),self.assertRaises(OSError):i.apply(value,self.archive,quiet=lambda:None)
        with self.assertRaises(FileExistsError):i.apply(self.plan([7]),self.archive,quiet=lambda:None)
        self.assertEqual((self.panel/'device_scripts.py').read_text(),'old')


    def test_previous_worker_input_companion_upgrades_without_enabling_generic(self):
        markers={'host.py':('\n# Full SDK81ff/F5/be bundle plus the reviewed generic worker and helpers.\n','\ndef _worker_input_source(path):\n'),
                 'compatibility.py':('\n# One complete new controller bundle; original variants remain unchanged.\n','\n\ndef need(condition, reason):\n')}
        for name,(start,end)in markers.items():
            # The active companion now includes additional controller profiles.
            # Reconstruct the historical input only from its frozen successor.
            value=(i.HERE/'orphan-permission-task'/'bases'/('f88-'+name+'.txt')).read_text()
            a=value.index(start);b=value.index(end,a);old=(value[:a]+value[b:]).encode()
            self.assertEqual(i.sha(old),i.PREVIOUS_COMPANION[name]);(self.companion/name).write_bytes(old)
        plan=self.plan(None)
        self.assertEqual(json.loads(plan['desired'][plan['root']/i.distribution.REGISTRY])['hosts'],[])
        self.assertNotIn(plan['root']/'.stale-system-close-config.json',plan['desired'])
        for name in markers:self.assertEqual(plan['desired'][self.companion/name],(i.HERE/name).read_bytes())


class Quiet(unittest.TestCase):
    @staticmethod
    def stopped(name):
        if name=='xenoid-qa-recovery.timer':
            return 'ActiveState=inactive\nSubState=dead\nJob=\n'
        return 'ActiveState=inactive\nSubState=dead\nMainPID=0\nControlPID=0\nJob=\nControlGroup=\n'
    def test_real_processless_timer_properties_are_accepted(self):
        with tempfile.TemporaryDirectory()as root:
            calls=[]
            def run(args,**kw):
                calls.append(args[2]);return types.SimpleNamespace(returncode=0,stderr='',stdout=self.stopped(args[2]))
            i.quiet_services(run,Path(root))
            self.assertEqual(calls,[name for name in i.UNITS for _ in range(2)])
    def test_missing_service_cgroup_field_is_not_timer_exception(self):
        with tempfile.TemporaryDirectory()as root:
            def run(args,**kw):return types.SimpleNamespace(returncode=0,stderr='',stdout=self.stopped(args[2]).replace('ControlGroup=\n',''))
            with self.assertRaisesRegex(RuntimeError,'unit_unknown'):i.quiet_services(run,Path(root))
    def test_missing_service_pid_field_is_rejected(self):
        with tempfile.TemporaryDirectory()as root:
            def run(args,**kw):return types.SimpleNamespace(returncode=0,stderr='',stdout=self.stopped(args[2]).replace('MainPID=0\n',''))
            with self.assertRaisesRegex(RuntimeError,'unit_active'):i.quiet_services(run,Path(root))
    def test_timer_reported_nonzero_pid_is_rejected(self):
        with tempfile.TemporaryDirectory()as root:
            def run(args,**kw):
                text=self.stopped(args[2])+('MainPID=123\n'if args[2].endswith('.timer')else'')
                return types.SimpleNamespace(returncode=0,stderr='',stdout=text)
            with self.assertRaisesRegex(RuntimeError,'unit_active'):i.quiet_services(run,Path(root))
    def test_timer_missing_cgroup_still_checks_canonical_children(self):
        with tempfile.TemporaryDirectory()as root:
            path=Path(root)/'system.slice'/'xenoid-qa-recovery.timer';(path/'child').mkdir(parents=True)
            (path/'cgroup.events').write_text('populated 0\n');(path/'cgroup.procs').write_text('');(path/'child/cgroup.procs').write_text('42\n')
            def run(args,**kw):return types.SimpleNamespace(returncode=0,stderr='',stdout=self.stopped(args[2]))
            with self.assertRaisesRegex(RuntimeError,'cgroup_populated'):i.quiet_services(run,Path(root))
    def test_failed_service_with_live_nested_child_blocks(self):
        with tempfile.TemporaryDirectory()as root:
            path=Path(root)/'system.slice'/i.UNITS[0];(path/'child').mkdir(parents=True)
            (path/'cgroup.events').write_text('populated 0\n');(path/'cgroup.procs').write_text('');(path/'child/cgroup.procs').write_text('42\n')
            def run(args,**kw):return types.SimpleNamespace(returncode=0,stderr='',stdout='ActiveState=failed\nSubState=failed\nMainPID=0\nControlPID=0\nJob=\nControlGroup=\n')
            with self.assertRaisesRegex(RuntimeError,'cgroup_populated'):i.quiet_services(run,Path(root))


if __name__=='__main__':unittest.main()
