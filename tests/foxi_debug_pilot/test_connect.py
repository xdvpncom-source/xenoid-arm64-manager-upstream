from .test_close import overlay
from .test_debug import Dev, e
import unittest

class Connect(unittest.TestCase):
    def setUp(self):
        self.c=e['Cycle'](Dev())
        self.w=overlay()
        self.w['component']=self.w['focus_observation']['component']=e['MAIN']
        label=self.w['controls'][0]
        self.w['windows'][0]['window_bounds']=[0,0,1440,3120]
        label.update(class_name='android.widget.Button',content_desc='Connect',bounds=[56,641,1384,1404])
        self.inner=dict(label,clickable=True,content_desc='',bounds=[339,641,1102,1404])
        self.w['controls'] += [self.inner,dict(label,content_desc='Disconnected',bounds=[10,200,1200,300])]
    def test_pair(self):
        self.assertIs(self.c.visible_action(self.w)[1],self.inner)
        self.c.sent=True
        self.assertIsNone(self.c.visible_action(self.w))
    def test_compound_status(self):
        self.w["controls"][-1].update(content_desc=chr(10).join(["Foxi VPN","Disconnected","—"]), enabled=False)
        self.assertIs(self.c.visible_action(self.w)[1],self.inner)
    def test_pair_ambiguous(self):
        self.w['controls'].append(dict(self.inner))
        self.assertIsNone(self.c.visible_action(self.w))
    def test_wrong_state(self):
        self.w['controls'][-1]['content_desc']='Connected'
        self.assertIsNone(self.c.visible_action(self.w))
    def test_wrong_window_or_geometry(self):
        for change in (dict(window_id=77),dict(content_desc='Install'),dict(bounds=[55,56,333,334]),dict(package='other')):
            self.w['controls'][1]=dict(self.inner,**change)
            self.assertIsNone(self.c.visible_action(self.w))
