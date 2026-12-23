from .test_close import overlay
from .test_debug import Dev, e
import types,unittest,copy

class FollowUp(unittest.TestCase):
    def setUp(self):
        self.dev=Dev()
        self.c=e['Cycle'](self.dev)
        self.t=0
        self.actions=[]
        e['time']=types.SimpleNamespace(monotonic=lambda:self.t, sleep=self.delay)
        self.dev.back=lambda:self.actions.append("back")
        self.dev.inspect_window=lambda **kw:copy.deepcopy(self.w)
    def delay(self,sec):self.t+=sec
    def test_disconnect_between_reads(self):
        self.assertFalse(self.c.check.poll(300))
        self.dev.grant="ACTIVATE_VPN: ignore"
        self.t=5
        self.assertFalse(self.c.check.poll(300))
        self.dev.grant="ACTIVATE_VPN: allow"
        self.t=11
        self.assertFalse(self.c.check.poll(300))
        self.t=17
        self.assertTrue(self.c.check.poll(300))
    def test_observation_gap(self):
        self.assertFalse(self.c.check.poll(300))
        self.t=16
        self.assertFalse(self.c.check.poll(300))
        self.t=21
        self.assertTrue(self.c.check.poll(300))
    def test_uid_change(self):
        self.assertFalse(self.c.check.poll(300))
        self.dev.uid='10558'
        self.t=6
        with self.assertRaises(e['DebugBuildRequired']): self.c.check.poll(300)
    def test_focused_other_screen_independent_route(self):
        self.dev.focus='mCurrentFocus=Window{f u0 com.foxivpn.company/com.google.android.gms.ads.AdActivity}'
        self.assertFalse(self.c.check.poll(300))
        self.t=6
        self.assertTrue(self.c.check.poll(300))
    def test_announcement(self):
        self.w=overlay()
        pkg='com.android.permissioncontroller'
        component=pkg+'/com.android.permissioncontroller.permission.ui.GrantPermissionsActivity'
        self.dev.focus='mCurrentFocus=Window{a123 u0 '+component+'}'
        self.w.update(package=pkg,component=component)
        self.w['focus_observation'].update(package=pkg,component=component)
        self.w['controls']=[dict(self.w['controls'][0],clickable=True,package=pkg,resource_id=pkg+':id/'+v,content_desc='Allow Foxi VPN notifications') for v in ['permission_allow_button','permission_deny_and_dont_ask_again_button']]
        self.c.process(self.w,300)
        self.c.process(self.w,300)
        self.assertEqual(self.actions,['back'])
    def test_disclosure_not_consent(self):
        self.w=overlay()
        self.w['component']=self.w['focus_observation']['component']=e['MAIN']
        self.w['controls'][0].update(text='Data Collection Disclosure',content_desc='Agree and continue')
        self.dev.focus="mCurrentFocus=Window{a123 u0 "+e['MAIN']+"}"
        self.c.process(self.w,300)
        self.c.process(self.w,300)
        self.assertEqual(self.actions,['back'])

    def test_multiple_sheets(self):
        self.w=overlay()
        self.w['component']=self.w['focus_observation']['component']=e['MAIN']
        c=self.w['controls'][0]
        c.update(text='Data Collection Disclosure',content_desc='Agree and continue')
        self.dev.focus="mCurrentFocus=Window{a123 u0 "+e['MAIN']+"}"
        self.c.process(self.w,300)
        self.w['controls']=[dict(c,text="",content_desc=l,enabled=i<2) for i,l in enumerate(("Enjoying Foxi VPN?", "Tap the stars and tell us how your connection feels.", "Choose stars"))]
        self.c.process(self.w,300)
        self.c.process(self.w,300)
        self.assertEqual(self.actions,['back','back'])
