import copy, runpy, sys, types, unittest
from unittest.mock import patch
from . import ROOT
from .test_close import overlay
from .test_debug import Dev, src

sdk = runpy.run_path(str(ROOT / "qa/script_runtime.py"))


class Sim(Dev,sdk["Device"]):
    def inspect_window(self,**kw):
        self.delay(self.read)
        return copy.deepcopy(self.snap)
    def tap(self,x,y):
        self.actions.append(("native",self.clock,x,y))
    def back(self):
        self.actions.append(("back",self.clock))
    def delay(self,sec):
        self.clock+=sec
    def configure_run(self,**kw): pass
    def app_close(self): self.actions.append(("stop",self.clock))
    def app_open(self): self.actions.append(("open",self.clock))

e={"__name__":"test_pilot"}
with patch.dict(sys.modules, {"xenoid_device":types.SimpleNamespace(Device=Sim)}):
    exec(compile(src,"single-device-qa","exec"),e)

def close_window():
    w=overlay()
    w["controls"][0].update(class_name="android.widget.ImageButton",content_desc="Interstitial close button",
                            clickable=True,bounds=[475,8,537,70])
    w["windows"][0]["window_bounds"]=[0,0,540,1100]
    return w

class TestCloseAndHome(unittest.TestCase):
    def setUp(self):
        self.d=d=e['PilotDevice']()
        d.clock=0
        d.actions=[]
        d.read=2
        e['time']=types.SimpleNamespace(monotonic=lambda:d.clock,sleep=d.delay)
        self.c=e['Cycle'](d)
        self.start=close_window()
        d.snap=close_window()
        d.snap["native_navigation_observation"]="xenoid-native-navigation/v1:next"
        d.focus="mCurrentFocus=Window{a123 u0 "+d.snap["component"]+"}"
    def test_native_close_with_real_sdk(self):
        self.c.process(self.start,300)
        self.assertEqual(self.d.actions,[("native",5,506,39)])
    def test_reject_expired(self):
        self.d.read=7
        self.c.process(self.start,300)
        self.assertFalse(self.d.actions)
    def test_new_reader_window(self):
        self.d.snap['controls'][0]['window_id']=88
        self.d.snap['windows'][0]['window_id']=88
        self.c.process(self.start,300)
        self.assertEqual(self.d.actions,[("native",5,506,39)])
    def test_mismatched_root(self):
        self.d.snap['controls'][0]['window_id']=88
        self.c.process(self.start,300)
        self.assertFalse(self.d.actions)
    def test_changed_window_token(self):
        self.d.snap['focus_observation']['token']='ff23'
        self.c.process(self.start,300)
        self.assertFalse(self.d.actions)
    def test_explicit_foreground_close_button(self):
        for w in (self.start,self.d.snap):
            c=w["controls"][0]
            w["windows"][0]["window_bounds"]=[0,0,1440,3120]
            c.update(class_name="android.widget.Button",text="Close",content_desc="",bounds=[77,77,168,168])
            bg=dict(c,class_name="android.view.View",text="",bounds=[38,38,1403,1403])
            w["controls"].insert(0,bg)
        self.c.process(self.start,300)
        self.assertEqual(self.d.actions,[("native",5,122,122)])
        for changes in (dict(text="Install"),dict(class_name="android.widget.Button"),
                        dict(bounds=[77,77,168,168]),dict(window_id=6)):
            w=copy.deepcopy(self.start)
            w["controls"][0].update(changes)
            self.assertIsNone(self.c.native_close(w,self.c.close_marker(w)))
    def test_slow_reader(self):
        self.d.read=6.2
        self.c.process(self.start,300)
        self.assertAlmostEqual(self.d.actions[0][1],9.2)
    def test_isolated_header_label(self):
        for w in (self.start,self.d.snap):
            w["windows"][0]["window_bounds"]=[0,0,1440,3120]
            head=dict(w["controls"][0],class_name="android.widget.TextView",clickable=False,
                      text="Close",content_desc="",bounds=[91,52,217,115])
            action=dict(head,text="Install",class_name="android.view.View",clickable=True,
                        bounds=[497,1981,945,2156])
            w["controls"]=[head,action]
        self.c.process(self.start,300)
        self.assertEqual(self.d.actions,[("native",5,154,83)])
        for box in ([89,52,222,115],[0,0,1440,3120],[20,166,320,400]):
            self.start["controls"][1]["bounds"]=box
            self.assertIsNone(self.c.native_close(self.start,self.c.close_marker(self.start)))
    def test_explicit_dismissal_below_another_action(self):
        for w in (self.start,self.d.snap):
            w["windows"][0]["window_bounds"]=[0,0,1440,3120]
            row=dict(w["controls"][0],class_name="android.view.View",clickable=True,
                     text="",content_desc="Close",bounds=[126,2264,1319,2415])
            label=dict(row,class_name="android.widget.TextView",clickable=False,
                       text="Close",content_desc="",bounds=[168,2324,1277,2376])
            side=dict(row,content_desc="",bounds=[721,1795,1440,3120])
            above=dict(row,content_desc="Install",bounds=[126,2138,1319,2268])
            w["controls"]=[side,above,row,label]
        self.c.process(self.start,300)
        self.assertEqual(len(self.d.actions),1)
        how,when,x,y=self.d.actions[0]
        self.assertEqual((how,when),("native",5))
        self.assertTrue(168<x<721 and 2324<y<2376)
        self.start["controls"][1]["bounds"]=[126,2138,1319,2415]
        self.assertIsNone(self.c.native_close(self.start,self.c.close_marker(self.start)))
    def test_exact_wrapper_excludes_content(self):
        for w in (self.start,self.d.snap):
            c=w["controls"][0]
            w["windows"][0]["window_bounds"]=[0,0,1440,3120]
            c.update(bounds=[1195,0,1440,245])
            bg=dict(c,class_name="android.view.View",content_desc="",bounds=[0,119,1440,3006])
            frame=dict(c,class_name="android.widget.FrameLayout",content_desc="")
            w["controls"]=[bg,frame,c]
        self.c.process(self.start,300)
        self.assertEqual(self.d.actions,[("native",5,1317,59)])
        self.assertLess(self.d.actions[0][3],119)
        for n,change in ((0,dict(bounds=[0,0,1440,3006])),(1,dict(content_desc="Install")),
                         (1,dict(bounds=[1194,0,1440,245])),(1,dict(window_id=99))):
            w=copy.deepcopy(self.start)
            w["controls"][n].update(change)
            self.assertIsNone(self.c.native_close(w,self.c.close_marker(w)))
    def test_reject_focus_change(self):
        self.d.focus="mCurrentFocus=null"
        self.c.process(self.start,300)
        self.assertFalse(self.d.actions)
    def test_reject_changed_target(self):
        self.d.snap["controls"][0]["content_desc"]="Install"
        self.c.process(self.start,300)
        self.assertFalse(self.d.actions)
    def test_reject_other_hit_area(self):
        self.d.snap["controls"].append(dict(self.d.snap["controls"][0],content_desc="Get"))
        self.c.process(self.start,300)
        self.assertFalse(self.d.actions)
    def test_not_native(self):
        self.start["controls"][0]["class_name"]="android.view.View"
        self.d.snap["controls"][0]["class_name"]="android.view.View"
        self.c.process(self.start,300)
        self.assertEqual(self.d.actions,[("back",5)])
    def test_no_webview(self):
        w=self.d.snap
        self.assertFalse(self.c.confirmed_home(w))
        w["component"]=w["focus_observation"]["component"]=e["MAIN"]
        self.assertFalse(self.c.confirmed_home(w))
        self.d.focus="mCurrentFocus=Window{a123 u0 "+e["MAIN"]+"}"
        w["controls"]=[{"class_name":"android.webkit.WebView"}]
        self.assertFalse(self.c.confirmed_home(w))
        w["controls"]=[{"class_name":"android.widget.Button","text":"Disconnect"}]
        self.assertTrue(self.c.confirmed_home(w))
        w['focus_observation']['elapsed_seconds']=6
        self.assertFalse(self.c.confirmed_home(w))
    def test_never_complete_with_overlay(self):
        self.c.sent=True
        self.d.snap["controls"]=[]
        with self.assertRaises(e["AttemptExpired"]):
            self.c.run(42)
        self.assertEqual(self.d.actions,[("stop",0),("open",0)])
        self.assertNotIn("QA cycle completed successfully",self.d.logs)
        self.assertTrue(any("return to Foxi still pending" in l for l in self.d.logs))
