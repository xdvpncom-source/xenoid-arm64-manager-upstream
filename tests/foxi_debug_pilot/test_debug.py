import builtins
import symtable
import types
import unittest

from test_debug_vpn import Device, load_loop
from . import ROOT


src = (ROOT / "addons/foxi-network/debug-pilot/foxi-debug-vpn.py").read_text(encoding="utf-8")
e = load_loop(src)


def verify(t):
    for k in t.get_symbols():
        if k.is_global() and k.is_referenced():
            assert k.get_name() in vars(builtins) or k.get_name() in e,k
    for ch in t.get_children(): verify(ch)
verify(symtable.symtable(src,'loop','exec'))


class Dev(Device):
    sha=e['DEBUG_APK_SHA256']
    focus_command=e['CRASH_FOCUS_COMMAND']
    def log(self,x):self.logs.append(x)
    def __init__(self):self.logs=[]
class TestNetwork(unittest.TestCase):
    def setUp(self):
        self.dev=Dev()
        self.c=e['Cycle'](self.dev)
        self.t=0
        e['time']=types.SimpleNamespace(monotonic=lambda:self.t)
    def test_debug(self):
        self.assertEqual(e["DEBUG_APK_SHA256"], "99c151f5f6ed87661cef7b564c7fe03a1b5c1d6e46e2aad6c9df7d132246816a")
        self.assertEqual(e["RUN_SETTINGS"]["repeat_count"], 3)
        self.assertFalse(self.c.check.poll(300))
        self.t=4
        self.assertFalse(self.c.check.poll(300))
        self.t=5
        self.assertTrue(self.c.check.poll(300))
    def test_wrong_digest(self):
        self.dev.sha = '0' * 64
        with self.assertRaises(e['DebugBuildRequired']):e['Cycle'](self.dev)
    def test_unrelated(self):
        self.dev.dump=self.dev.dump.replace('10123','10127')
        self.assertFalse(self.c.check.poll(300))
        self.t=8
        self.assertFalse(self.c.check.poll(300))
    def test_unvalidated(self):
        self.dev.dump=self.dev.dump.replace('&VALIDATED','')
        self.assertFalse(self.c.check.poll(300))
        self.t=8
        self.assertFalse(self.c.check.poll(300))
    def test_change(self):
        self.assertFalse(self.c.check.poll(300))
        self.t=7
        self.dev.dump=self.dev.dump.replace('123456789','223456789')
        self.assertFalse(self.c.check.poll(300))
    def test_permission(self):
        self.dev.grant="ACTIVATE_VPN: ignore"
        self.assertFalse(self.c.check.poll(300))
        self.t=8
        self.assertFalse(self.c.check.poll(300))
    def test_only_connect(self):
        pkg=e['DEBUG_PACKAGE']
        ctrl=dict(package=pkg,window_type='TYPE_APPLICATION',display_id=0,window_id=8,window_layer=2,enabled=True,clickable=True,window_active=True,window_focused=True,bounds=[10,20,90,120],content_desc='Connect')
        root=dict(ctrl,root_node_present_in_XML=True,root_package=pkg,window_bounds=[0,0,120,400])
        proof=dict(schema='xenoid.wm-focus-observation/v1',elapsed_seconds=1,token='a123',user=0,display_id=0,package=pkg,component=e['MAIN'],active_application_windows=1,exact_match=True,geometry_match=True,hierarchy_state='available')
        w=dict(stable=True,focus_observation=proof,component=e['MAIN'],display_id=0,package=pkg,controls=[ctrl],windows=[root])
        self.assertIsNotNone(self.c.visible_action(w))
        for change in (dict(component=pkg+'/com.google.android.gms.ads.AdActivity'),dict(package='other'),dict(stable=False),dict(controls=[ctrl,ctrl]),dict(controls=[dict(ctrl,package='other')]),dict(controls=[dict(ctrl,content_desc='Buy')]),dict(controls=[ctrl,dict(ctrl,class_name='android.webkit.WebView')])):
            self.assertIsNone(self.c.visible_action(dict(w,**change)))
        pkg="com.android.permissioncontroller"
        component=pkg+"/com.android.permissioncontroller.permission.ui.GrantPermissionsActivity"
        deny=dict(ctrl,package=pkg,resource_id=pkg+":id/permission_deny_button",content_desc="Don't allow")
        dialog=dict(ctrl,package=pkg,resource_id=pkg+":id/grant_dialog",content_desc="",bounds=[0,0,120,400],class_name="android.widget.LinearLayout")
        w.update(package=pkg,component=component,focus_observation=dict(proof,package=pkg,component=component),
                 windows=[dict(root,root_package=pkg)],controls=[deny,dialog,{"text":"Allow Foxi to send you notifications?"}])
        self.assertIsNone(self.c.visible_action(w))
        self.assertIsNone(self.c.optional_notice(w))
        w["controls"].append(dict(deny,resource_id=pkg+":id/permission_allow_button"))
        self.assertIsNotNone(self.c.optional_notice(w))
        deny["resource_id"]=pkg+":id/permission_deny_and_dont_ask_again_button"
        self.assertIsNotNone(self.c.optional_notice(w))
        self.assertIsNone(self.c.visible_action(w))
        self.assertIsNone(self.c.optional_notice(dict(w,stable=False)))
    def test_connection_flow(self):
        actions=[]
        def wait(sec): self.t+=sec
        e['time']=types.SimpleNamespace(monotonic=lambda:self.t, sleep=wait)
        self.dev.configure_run=lambda **kw:None
        self.dev.app_open=lambda:actions.append('open')
        self.dev.app_close=lambda:actions.append('close')
        self.dev.tap=lambda x,y:actions.append('connect')
        def screen():
            pkg=e['DEBUG_PACKAGE']
            c=dict(package=pkg,window_type='TYPE_APPLICATION',display_id=0,window_id=8,window_layer=2,enabled=True,clickable=True,window_active=True,window_focused=True,bounds=[10,20,90,120],content_desc='Connect')
            w=dict(c,root_node_present_in_XML=True,root_package=pkg,window_bounds=[0,0,120,400])
            p=dict(schema='xenoid.wm-focus-observation/v1',elapsed_seconds=1,token='a123',user=0,display_id=0,package=pkg,component=e['MAIN'],active_application_windows=1,exact_match=True,geometry_match=True,hierarchy_state='available')
            return dict(stable=True,focus_observation=p,component=e['MAIN'],display_id=0,package=pkg,controls=[c],windows=[w])
        self.dev.inspect_window=lambda **kw:screen()
        self.dev.focus="mCurrentFocus=Window{a123 u0 "+e["MAIN"]+"}"
        self.c.run(300)
        self.assertEqual(actions,['close','open','connect','close'])
        self.assertEqual(self.dev.logs[-1],'QA cycle completed successfully')
        self.assertTrue(self.t>=5)
        self.assertEqual(self.c.check.probes,2)
        self.assertIn("Verified Foxi home before cleanup",self.dev.logs)
    def test_unrelated_prompt(self):
        self.assertFalse(e['vpn_request_matches']('',self.c.package,10123,0,0))
        self.assertFalse(self.c.vpn_prompt(dict(package='com.android.vpndialogs')))
    def test_license_hold(self):
        self.dev.focus='mCurrentFocus=Window{f u0 com.foxivpn.company/com.pairip.licensecheck.LicenseActivity}'
        with self.assertRaises(e['PlayLicenseRequired']): self.c.check_target_crash()
    def test_expired(self):
        self.t=300
        with self.assertRaises(e['AttemptExpired']): self.c.check.poll(300)
if __name__=='__main__':unittest.main()
