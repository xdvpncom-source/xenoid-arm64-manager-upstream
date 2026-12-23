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


class ConnectionDevice(Dev):
    """Simulated user-0 device. All evidence is local to this test."""

    start_ms = 1798065191000
    pid = "1234"
    marker_pid = pid
    marker_delay_ms = 988
    marker_message = "[KeyAd] general verified node=fake kind=fake"
    status = "Connected"
    button = "Disconnect"
    status_field = "content_desc"
    button_field = "text"
    focus = "mCurrentFocus=Window{a123 u0 " + e["MAIN"] + "}"

    def __init__(self):
        super().__init__()
        self.now = 0.0
        self.clock = types.SimpleNamespace(monotonic=lambda: self.now, sleep=self.sleep)
        self.actions = []
        self.events = []
        self.tapped_ms = None
        self.reads = []
        self.status_changes = {}
        self.button_changes = {}

    def sleep(self, seconds):
        self.now += seconds

    def millis(self):
        return self.start_ms + int(self.now * 1000)

    def configure_run(self, **kw):
        pass

    def app_open(self):
        self.actions.append("open")

    def app_close(self):
        self.actions.append("close")

    def tap(self, x, y):
        self.actions.append("connect")
        self.events.append("tap")
        self.tapped_ms = self.millis()

    def adb(self, args, timeout):
        if args == ["shell", "pidof", e["DEBUG_PACKAGE"]]:
            self.events.append("pid")
            return self.pid
        if args == ["shell", "date", "+%s%3N"]:
            self.events.append("date")
            return str(self.millis())
        if args[:2] == ["shell", "logcat"]:
            expected = ["shell", "logcat", "-d", "-b", "main", "-v", "epoch", "-t", "8000",
                        "--uid=10123", "--pid=1234", "-e", "general.verified", "-s", "flutter:I"]
            if args != expected or not 0 < timeout <= 10:
                raise AssertionError("Unexpected log query")
            self.reads.append(self.millis())
            if self.tapped_ms is None:
                return ""
            stamp = self.tapped_ms + self.marker_delay_ms
            if stamp > self.millis() or not self.marker_message:
                return ""
            sec, ms = divmod(stamp, 1000)
            return f"{sec}.{ms:03}  {self.marker_pid}  {self.marker_pid} I flutter : {self.marker_message}"
        return super().adb(args, timeout)

    def inspect_window(self, **kw):
        self.sleep(0.1)
        pkg = self.app_package()
        common = dict(package=pkg, window_type="TYPE_APPLICATION", display_id=0, window_id=8,
                      window_layer=2, window_active=True, window_focused=True, visible=True)
        root = dict(common, root_node_present_in_XML=True, root_package=pkg,
                    window_bounds=[0, 0, 120, 400])
        proof = dict(schema="xenoid.wm-focus-observation/v1", elapsed_seconds=1, token="a123",
                     user=0, display_id=0, package=pkg, component=e["MAIN"],
                     active_application_windows=1, exact_match=True, geometry_match=True,
                     hierarchy_state="available")
        button = dict(common, enabled=True, clickable=True, bounds=[10, 20, 90, 120],
                      class_name="android.widget.Button", content_desc="Connect")
        nodes = [button]
        if self.tapped_ms is not None:
            button.pop("content_desc")
            button[self.button_field] = self.button
            button.update(self.button_changes)
            status = dict(common, enabled=False, clickable=False, bounds=[10, 140, 90, 180],
                          class_name="android.view.View")
            status[self.status_field] = self.status
            status.update(self.status_changes)
            nodes.append(status)
        return dict(stable=True, focus_observation=proof, component=e["MAIN"], display_id=0,
                    package=pkg, controls=nodes, windows=[root])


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
        dev = ConnectionDevice()
        e["time"] = dev.clock
        cycle = e["Cycle"](dev)
        cycle.run(300)
        self.assertEqual(dev.actions, ["open", "connect", "close"])
        self.assertTrue({"date", "pid"}.issubset(dev.events[:dev.events.index("tap")]))
        self.assertTrue(dev.reads)
        self.assertGreaterEqual(dev.now, 5)
        self.assertGreaterEqual(cycle.check.probes, 2)
        self.assertEqual(dev.logs[-1], "QA cycle completed successfully")
        self.assertFalse(any("node=fake" in row for row in dev.logs))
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
