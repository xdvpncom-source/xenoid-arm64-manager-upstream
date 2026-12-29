"""Pure argument checks and local shells with all Android commands replaced."""
import ast
import builtins
import copy
import hashlib
import importlib.util
import math
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest import mock

HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('public_generic_helper',HERE/'system_anr_close.py')
helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
c=__import__('types').ModuleType('embedded_cleanup_contract');exec(compile(helper.CLEANUP_COMMAND_SOURCE,'<embedded-pure-contract>','exec'),c.__dict__)

def proof(other=False):
    # Explicit synthetic generic identities; not a native accepted result.
    value={'schema':'dev.xenoid.generic-assigned-anr-current-proof/v1',
        'target':{'device_id':3,'run_id':'a'*32,'container_id':'b'*64},
        'package':'com.example.primary','runtime_epoch':'c'*64,'config_sha256':'d'*64,
        'apk':{'path':'/data/app/~~fixture/com.example.primary-fixture/base.apk',
               'sha256':'e'*64,'size':123444,'user':0,'uid':10111,'version':45},
        'app':{'pid':8111,'start_ticks':123456,'uid':10111,'cmdline_package_match':True},
        'pair':{'schema':'dev.xenoid.system-anr-pair/v1','system_pid':501,'system_uid':1000,
                'display_id':0,'user':0,'system_token':'abc001','app_token':'abc002',
                'geometry':[1440,3120,0],'system_frame':[37,1221,1403,1898],
                'app_frame':[37,1175,1403,1860]},
        'system_owner':{'pid':501,'start_ticks':55555},
        'drain':{'worker_children':0,'managed_ui_reader_processes':0}}
    if other:
        value['target']={'device_id':9,'run_id':'1'*32,'container_id':'2'*64}
        value['package']='org.example.assigned_vpn'
        value['apk']={'path':'/data/app/~~different/org.example.assigned_vpn-other/base.apk',
                      'sha256':'7'*64,'size':123456,'user':0,'uid':10123,'version':0}
        value['app']={'pid':8722,'start_ticks':9876543,'uid':10123,'cmdline_package_match':True}
        value['system_owner']={'pid':222,'start_ticks':654321}
        value['pair'].update(system_pid=222,system_token='face123',app_token='abc123')
    if other=='underscore':
        value['package']='_org._example._assigned_vpn'
        value['apk']['path']='/data/app/~~different/_org._example._assigned_vpn-other/base.apk'
    return value


class Factory(unittest.TestCase):
    def test_dynamic_other_package_identity_becomes_only_quoted_arguments(self):
        for other in (False,True,'underscore'):
            p=proof(other);plan=c.command(p,120.9,clock=lambda:100)
            self.assertEqual(set(plan),{'args','timeout','script_sha256'})
            self.assertEqual(plan['timeout'],20)
            self.assertEqual(plan['args'][:6],['sh','-c',c.WRAPPER,'xenoid-assigned-anr-budget',c.SCRIPT,'18'])
            self.assertEqual(plan['args'][6:],[p['package'],p['apk']['path'],str(p['apk']['uid']),
                str(p['apk']['version']),p['apk']['sha256'],str(p['app']['pid']),str(p['app']['start_ticks']),
                'Window{'+p['pair']['system_token']+' u0 Application Not Responding: system}'])
            self.assertEqual(plan['script_sha256'],hashlib.sha256(c.SCRIPT.encode()).hexdigest())
        self.assertNotIn('com.example.primary',c.SCRIPT)
        self.assertNotIn('org.example',c.SCRIPT)

    def test_deadline_is_finite_floored_bounded_and_reserves_guest_margin(self):
        self.assertEqual(c.command(proof(True),109.9,clock=lambda:100)['timeout'],9)
        self.assertEqual(c.command(proof(True),109.9,clock=lambda:100)['args'][5],'7')
        for deadline,now in ((104.99,100),(math.nan,0),(math.inf,0),(True,0),(10,math.nan),(10,-1)):
            with self.subTest(deadline=str(deadline)),self.assertRaises(ValueError):
                c.command(proof(),deadline,clock=lambda:now)

    def test_invalid_assignment_process_or_pair_cannot_form_command(self):
        changes=[('target','device_id',True),('target','run_id','z'*32),('target','container_id','a'*63),
            ('apk','path','/data/app/a..b/base.apk'),('apk','path','/data/app/../base.apk'),
            ('apk','path','/data/app/a/base.apk;touch /tmp/never'),('apk','sha256','G'*64),
            ('apk','size',0),('apk','size',True),('apk','user',True),('apk','user',10),
            ('apk','uid',1000),('apk','uid',True),('apk','version',True),('apk','version',-1),
            ('app','uid',10123),('app','pid',True),('app','start_ticks',0),
            ('app','cmdline_package_match',False),('pair','system_token','b41;bad'),
            ('pair','app_token','abc001'),('pair','system_uid',10111),
            ('pair','system_pid',999),('pair','display_id',True),('pair','user',10),
            ('pair','system_frame',[0,0,9999,9999]),('drain','worker_children',1),
            ('drain','managed_ui_reader_processes',True)]
        for group,key,value in changes:
            p=proof();p[group][key]=value
            with self.subTest(group=group,key=key),self.assertRaises(ValueError):
                c.command(p,120,clock=lambda:100)
        for package in ('android','system_server','com.valid;bad','com.example/other','com.example\nother','a'*256):
            p=proof();p['package']=package
            with self.subTest(package=package),self.assertRaises(ValueError):
                c.command(p,120,clock=lambda:100)
        p=proof();p['target']['host_id']=777
        with self.assertRaises(ValueError):c.command(p,120,clock=lambda:100)

    def test_exact_ff44_and_original_27b_script_projection(self):
        self.assertEqual(c.SCRIPT_SHA,'927e047a1da5bb51222a5709f15671297871dc76edc4dac448f5cf5fb642e910')
        source=HERE.parents[1]/'assigned-vpn/assigned_vpn.py'
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(),c.SOURCE_SHA)
        cls=next(n for n in ast.parse(source.read_bytes()).body if isinstance(n,ast.ClassDef)and n.name=='Cycle')
        fn=next(n for n in cls.body if isinstance(n,ast.FunctionDef)and n.name=='cleanup_failed_attempt')
        original=ast.literal_eval(next(n.value for n in fn.body if isinstance(n,ast.Assign)
            and any(isinstance(v,ast.Name)and v.id=='body'for v in n.targets)))
        self.assertEqual(original,c.ORIGINAL_SCRIPT)
        self.assertEqual(c.SCRIPT.replace(c.FOCUS_GUARD,c.FOCUS_ANCHOR,1).replace(c.CLOSE_GUARD,c.CLOSE_ANCHOR,1),original)
        self.assertEqual(c.SCRIPT.count('am force-stop --user 0 "$1"'),1)
        for forbidden in ('pm clear','killall','settings put','setprop','input tap','uiautomator'):
            self.assertNotIn(forbidden,c.SCRIPT)

    def test_no_import_or_factory_io_process_claim_and_valid_shell_syntax(self):
        source=helper.CLEANUP_COMMAND_SOURCE.decode()
        with mock.patch.object(builtins,'open',side_effect=AssertionError('no read')),mock.patch.object(os,'open',side_effect=AssertionError('no write')),mock.patch.object(subprocess,'run',side_effect=AssertionError('no process')):
            ns={'__name__':'inert_dynamic_cleanup'}
            exec(compile(source,'<inert-dynamic-cleanup>','exec'),ns)
            self.assertEqual(ns['command'](proof(True),120,clock=lambda:100)['timeout'],20)
        for script in(c.SCRIPT,c.WRAPPER):
            reply=subprocess.run(['/bin/sh','-n'],input=script.encode(),capture_output=True,check=False)
            self.assertEqual(reply.returncode,0,reply.stderr.decode())


class ShellFixture(unittest.TestCase):
    def run_script(self,mode,other=True):
        p=proof(other);plan=c.command(p,120,clock=lambda:100)
        with tempfile.TemporaryDirectory()as folder:
            root=Path(folder)
            (root/'uptime').write_text('12345.99 0\n')
            for name in ('pid-count','wm-count','identity-count'):(root/name).write_text('0\n')
            script=c.SCRIPT.replace('/proc/uptime',shlex.quote(str(root/'uptime')))
            env={'FIXTURE':str(root),'MODE':mode,'PACKAGE':p['package'],'APK_PATH':p['apk']['path'],
                 'APK_HASH':p['apk']['sha256'],'APP_UID':str(p['apk']['uid']),
                 'APP_VERSION':str(p['apk']['version']),'APP_PID':str(p['app']['pid']),
                 'APP_START':str(p['app']['start_ticks']),
                 'SYSTEM_TOKEN':p['pair']['system_token']}
            prefix=''.join(k+'='+shlex.quote(v)+'\n'for k,v in env.items())+r'''
stopped=0
pidof() {
 [ "$1" = "$PACKAGE" ] || return 99
 read n < "$FIXTURE/pid-count"; n=$((n+1)); printf '%s\n' "$n" > "$FIXTURE/pid-count"
 if [ "$stopped" = 1 ]; then return 1; fi
 if [ "$MODE" = changed_pid ] && [ "$n" -ge 3 ]; then printf '%s\n' "$((APP_PID+1))"
 else printf '%s\n' "$APP_PID"; fi
}
am() {
 if [ "$1" = get-current-user ] && [ "$#" = 1 ]; then
  if [ "$MODE" = wrong_user ]; then printf '10\n'; else printf '0\n'; fi
 elif [ "$#" = 4 ] && [ "$1" = force-stop ] && [ "$2" = --user ] && [ "$3" = 0 ] && [ "$4" = "$PACKAGE" ]; then
  printf 'MOCK_FORCE_STOP\n'
  if [ "$MODE" = mutation_failed ]; then return 9; fi
  if [ "$MODE" != still_alive ]; then stopped=1; fi
 else return 99; fi
}
cmd() {
 if [ "$#" = 5 ] && [ "$1 $2 $3 $4" = 'package path --user 0' ] && [ "$5" = "$PACKAGE" ]; then
  if [ "$MODE" = wrong_path ]; then printf 'package:/data/app/foreign/base.apk\n'; else printf 'package:%s\n' "$APK_PATH"; fi
 elif [ "$#" = 7 ] && [ "$1 $2 $3 $4 $5 $6" = 'package list packages -U --show-versioncode --user' ] && [ "$7" = 0 ]; then return 99
 elif [ "$#" = 8 ] && [ "$1 $2 $3 $4 $5 $6 $7" = 'package list packages -U --show-versioncode --user 0' ] && [ "$8" = "$PACKAGE" ]; then
  version=$APP_VERSION; uid=$APP_UID
  if [ "$MODE" = wrong_version ]; then version=$((version+1)); fi
  if [ "$MODE" = wrong_uid ]; then uid=$((uid+1)); fi
  if [ "$MODE" = package_command_nonzero ]; then
   printf 'package:%s versionCode:%s uid:%s\n' "$PACKAGE" "$version" "$uid"; return 7
  fi
  if [ "$MODE" = malformed_target ]; then
   printf 'package:%s versionCode:%s uid:%s extra:invalid\n' "$PACKAGE" "$version" "$uid"; return 0
  fi
  if [ "$MODE" = prefix_other ]; then
   printf 'package:%s.pro versionCode:99 uid:10321\n' "$PACKAGE"
  fi
  if [ "$MODE" = duplicate_target ]; then
   printf 'package:%s versionCode:%s uid:%s\n' "$PACKAGE" "$version" "$uid"
  fi
  printf 'package:%s versionCode:%s uid:%s\n' "$PACKAGE" "$version" "$uid"
 else return 99; fi
}
dumpsys() {
 [ "$*" = 'window displays' ] || return 99
 read n < "$FIXTURE/wm-count"; n=$((n+1)); printf '%s\n' "$n" > "$FIXTURE/wm-count"
 if [ "$MODE" = license ]; then printf 'com.pairip.licensecheck.LicenseActivity\n'; fi
 if [ "$MODE" = foreign_focus ] || { [ "$MODE" = focus_change ] && [ "$n" -ge 2 ]; }; then
  printf 'mCurrentFocus=Window{fffffff u0 com.other/.MainActivity}\n'
 else printf 'mCurrentFocus=Window{%s u0 Application Not Responding: system}\n' "$SYSTEM_TOKEN"; fi
}
sha256sum() {
 [ "$1" = "$APK_PATH" ] || return 99
 if [ "$MODE" = wrong_hash ]; then printf '%s  %s\n' ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff "$1"
 else printf '%s  %s\n' "$APK_HASH" "$1"; fi
}
cat() {
 [ "$1" = "/proc/$APP_PID/stat" ] || return 99
 start=$APP_START; if [ "$MODE" = changed_start ]; then start=$((start+1)); fi
 if [ "$MODE" = late_deadline ]; then printf '99999.0 0\n' > "$FIXTURE/uptime"; fi
 printf '%s (assigned app) S' "$APP_PID"
 i=0; while [ "$i" -lt 18 ]; do printf ' 0'; i=$((i+1)); done
 printf ' %s 0 0\n' "$start"
}
'''
            if mode=='early_deadline':(root/'uptime').write_text('99999.0 0\n')
            args=[p['package'],p['apk']['path'],str(p['apk']['uid']),str(p['apk']['version']),
                p['apk']['sha256'],str(p['app']['pid']),'12399',str(p['app']['start_ticks']),
                'Window{'+p['pair']['system_token']+' u0 Application Not Responding: system}']
            reply=subprocess.run(['/bin/sh','-c',prefix+script,'local-mocked-only',*args],
                capture_output=True,timeout=3,check=False)
            self.assertEqual(reply.returncode,0,reply.stderr.decode())
            return reply.stdout.decode()

    def test_exact_different_assignment_closes_only_that_mock_package_once(self):
        for other in (False,True,'underscore'):
            with self.subTest(other=other):
                text=self.run_script('success',other)
                self.assertEqual(text.count('MOCK_FORCE_STOP'),1)
                self.assertTrue(text.endswith('CLEANUP_CLOSED\n'))

    def test_exact_package_filter_ignores_prefix_other_package(self):
        for other in (False,True,'underscore'):
            with self.subTest(other=other):
                text=self.run_script('prefix_other',other)
                self.assertEqual(text.count('MOCK_FORCE_STOP'),1)
                self.assertTrue(text.endswith('CLEANUP_CLOSED\n'))

    def test_duplicate_malformed_target_or_nonzero_listing_never_closes(self):
        for mode in ('duplicate_target','malformed_target','package_command_nonzero'):
            with self.subTest(mode=mode):
                text=self.run_script(mode,'underscore')
                self.assertNotIn('MOCK_FORCE_STOP',text)
                self.assertTrue(text.endswith('CLEANUP_SKIPPED\n'))

    def test_final_pid_or_start_reuse_skips_before_mocked_mutator(self):
        for mode in ('changed_pid','changed_start'):
            with self.subTest(mode=mode):
                text=self.run_script(mode);self.assertNotIn('MOCK_FORCE_STOP',text)
                self.assertIn('CLEANUP_SKIPPED',text)

    def test_foreign_or_changed_focus_and_license_never_close(self):
        for mode in ('foreign_focus','focus_change','license'):
            with self.subTest(mode=mode):self.assertNotIn('MOCK_FORCE_STOP',self.run_script(mode))

    def test_assignment_hash_and_deadlines_never_close_on_mismatch(self):
        for mode in ('wrong_user','wrong_path','wrong_uid','wrong_version','wrong_hash','early_deadline','late_deadline'):
            with self.subTest(mode=mode):self.assertNotIn('MOCK_FORCE_STOP',self.run_script(mode))

    def test_exact_typed_terminal_output_needs_mutator_success_and_absence(self):
        for mode in ('still_alive','mutation_failed'):
            with self.subTest(mode=mode):
                text=self.run_script(mode);self.assertEqual(text.count('MOCK_FORCE_STOP'),1)
                self.assertTrue(text.endswith('CLEANUP_UNCONFIRMED\n'))
                self.assertNotIn('CLEANUP_CLOSED',text)


if __name__=='__main__':unittest.main()
