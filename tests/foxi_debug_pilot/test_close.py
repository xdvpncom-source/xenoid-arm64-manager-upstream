from .test_debug import Dev, e
import types,unittest,copy

def overlay():
    pkg=e['DEBUG_PACKAGE']
    name=pkg+'/com.google.android.gms.ads.AdActivity'
    ctrl=dict(package=pkg,window_type='TYPE_APPLICATION',display_id=0,window_id=8,window_layer=2,enabled=True,clickable=False,window_active=True,window_focused=True,bounds=[10,20,90,120],content_desc='Close')
    root=dict(ctrl,root_node_present_in_XML=True,root_package=pkg,window_bounds=[0,0,120,400])
    proof=dict(schema='xenoid.wm-focus-observation/v1',elapsed_seconds=1,token='a123',user=0,display_id=0,package=pkg,component=name,active_application_windows=1,exact_match=True,geometry_match=True,hierarchy_state='available')
    return dict(stable=True,focus_observation=proof,component=name,display_id=0,package=pkg,controls=[ctrl],windows=[root],native_navigation_observation='xenoid-native-navigation/v1:original')

class Closing(unittest.TestCase):
    def setUp(self):
        self.dev=Dev()
        self.c=e['Cycle'](self.dev)
        self.t=0
        self.actions=[]
        e['time']=types.SimpleNamespace(monotonic=lambda:self.t, sleep=self.delay)
        self.second=overlay()
        self.second["native_navigation_observation"]='xenoid-native-navigation/v1:fresh'
        self.dev.back=lambda:self.action({},'back')
        self.dev.focus="mCurrentFocus=Window{a123 u0 "+self.second['component']+"}"
        self.dev.inspect_window=self.inspect
        self.read=1.5
    def delay(self,sec):self.t+=sec
    def inspect(self,**kw):
        self.delay(self.read)
        return self.second
    def action(self,w,a):
        self.actions.append((self.t,a))
        return dict(handled=True,input_sent=True,action='back',official_backend='xenoid_native')
    def test_recheck_and_back_only_once(self):
        self.c.process(overlay(),300)
        self.c.process(overlay(),300)
        self.assertEqual(self.actions,[(5,"back")])
    def test_named_icon(self):
        for lab in ["Interstitial close button","Close button","Cerrar anuncio"]:
            w=overlay()
            w["controls"][0].update(content_desc=lab,clickable=True,class_name="android.widget.ImageButton")
            self.assertIsNotNone(self.c.close_marker(w))
            w["controls"][0]["text"]="Install"
            self.assertIsNone(self.c.close_marker(w))
    def test_two_stage(self):
        self.c.process(overlay(),300)
        self.t+=2
        w=overlay()
        w['native_navigation_observation']='xenoid-native-navigation/v1:second'
        self.second['native_navigation_observation']='xenoid-native-navigation/v1:verified2'
        self.c.process(w,300)
        self.t+=2
        w['native_navigation_observation']='xenoid-native-navigation/v1:third'
        self.second['native_navigation_observation']='xenoid-native-navigation/v1:verified3'
        self.c.process(w,300)
        self.assertEqual(self.actions,[(5,"back"), (13.5,"back")])
    def test_same_control_uses_original_clock(self):
        first=copy.deepcopy(self.second)
        other=copy.deepcopy(first)
        other['native_navigation_observation']='xenoid-native-navigation/v1:after'
        reads=iter([first,other])
        def read(**kw):
            self.delay(2.2)
            return next(reads)
        self.dev.inspect_window=read
        self.c.process(overlay(),300)
        self.assertEqual(self.actions,[(5.2,"back"),(7.4,"back")])
        self.c.process(overlay(),300)
        self.assertEqual(len(self.actions),2)
    def test_new_end_card_never_receives_old_input(self):
        for change in (dict(content_desc="Install"),dict(bounds=[5,6,45,46]),
                       dict(class_name="android.widget.Button")):
            self.setUp()
            other=copy.deepcopy(self.second)
            other['native_navigation_observation']='xenoid-native-navigation/v1:after'
            other['controls'][0].update(change)
            reads=iter([self.second,other])
            def read(**kw):
                self.delay(2)
                return next(reads)
            self.dev.inspect_window=read
            self.c.process(overlay(),300)
            self.assertEqual(self.actions,[(5,"back")])
    def test_wait_expired(self):
        self.read=7.1
        self.c.process(overlay(),300)
        self.assertFalse(self.actions)
    def test_skip_is_only_a_back_signal(self):
        w=overlay()
        for win in (w,self.second):
            win["controls"][0].update(class_name="android.widget.Button",clickable=True,content_desc="Skip")
        self.c.process(w,300)
        self.assertEqual(self.actions,[(5,"back")])
        for k in (dict(content_desc="Skip in 5"),dict(text="Install"),dict(clickable=False),dict(class_name="android.view.View")):
            b=copy.deepcopy(w)
            b["controls"][0].update(k)
            self.assertIsNone(self.c.close_marker(b))
    def test_stale(self):
        self.second['focus_observation']['token']='a122'
        self.c.process(overlay(),300)
        self.assertFalse(self.actions)
    def test_no_guess(self):
        for reason in ('install','close in 5','click','learn more','', 'continue','get','skip'):
            a=overlay()
            a['controls'][0]['content_desc']=reason
            self.assertIsNone(self.c.close_marker(a))
        self.assertFalse(self.actions)
    def test_ambiguous(self):
        w=overlay();w['controls']*=2
        self.assertIsNone(self.c.close_marker(w))
    def test_one_button_repeated_as_its_text(self):
        w=overlay()
        for win in (w,self.second):
            win["windows"][0]["window_bounds"]=[0,0,1440,3120]
            row=win["controls"][0]
            row.update(class_name="android.view.View",clickable=True,bounds=[126,2264,1319,2415])
            win["controls"].append(dict(row,class_name="android.widget.TextView",clickable=False,
                text="Close",content_desc="",bounds=[168,2324,1277,2376]))
        self.c.process(w,300)
        self.assertEqual(self.actions,[(5,"back")])
        for change in (dict(clickable=True),dict(bounds=[110,2100,1240,2120]),
                       dict(text="Close ad"),dict(class_name="android.widget.Button")):
            other=copy.deepcopy(w)
            other["controls"][1].update(change)
            self.assertIsNone(self.c.close_marker(other))
    def test_wrong_owner(self):
        w=overlay();w['controls'][0]['package']='other'
        self.assertIsNone(self.c.close_marker(w))
    def test_vanished(self):
        self.second['controls']=[]
        self.c.process(overlay(),300)
        self.assertFalse(self.actions)
    def test_id_rotation(self):
        self.second['controls'][0]['window_id']=15
        self.second['windows'][0]['window_id']=15
        self.c.process(overlay(),300)
        self.assertEqual(len(self.actions),1)
    def test_wm_moved(self):
        self.dev.focus="mCurrentFocus=Window{fff u0 "+self.second["component"]+"}"
        self.c.process(overlay(),300)
        self.assertFalse(self.actions)
    def test_no_shortcut(self):
        self.second.pop('native_navigation_observation')
        self.c.process(overlay(),300)
        self.assertFalse(self.actions)
if __name__=='__main__':unittest.main()
