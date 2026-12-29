"""Pure dynamic Stage1 pairing; no native calls or UI read in these tests."""
import ast,hashlib,importlib.util,unittest
from pathlib import Path
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('generic_pair_contract',HERE/'system_contract.py')
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
PACKAGE='org.example.alternatevpn'

def display():
    return '''WINDOW MANAGER DISPLAY CONTENTS (dumpsys window displays)
  Display: mDisplayId=0 (organized)
    DisplayFrames w=1440 h=3120 r=0
  mCurrentFocus=Window{abcdef1 u0 Application Not Responding: system}
    mFocusedWindow=Window{abcdef1 u0 Application Not Responding: system}
'''

def block(index,token,title,kind,pid=912):
    return f'''  Window #{index} Window{{{token} u0 {title}}}:
    mDisplayId=0 mSession=Session{{abc {pid}:1000}} mClient=android.view.ViewRootImpl$W@abc
    mOwnerUid=1000 showForAllUsers=true package=android appop=SYSTEM_ALERT_WINDOW
    mAttrs={{ty={kind} fmt=TRANSLUCENT}}
    mViewVisibility=0x0 mHaveFrame=true
    mHasSurface=true isReadyForDisplay()=true mWindowRemovalAllowed=false
    Frames: parent=[0,0][1440,3120] frame=[37,1221][1403,1898]
      Surface: shown=true mDrawState=HAS_DRAWN mLastHidden=false
    isOnScreen=true
    isVisible=true
'''

def windows(package=PACKAGE):
    return block(0,'abcdef1',c.SYSTEM_TITLE,'SYSTEM_ERROR')+block(1,'abcdef2','Application Not Responding: '+package,'SYSTEM_ALERT')

class PairedAssigned(unittest.TestCase):
    def test_dynamic_other_package_and_system_pid_are_bound(self):
        pair=c.paired_assigned(display(),windows(),912,PACKAGE)
        self.assertEqual(pair,{'schema':'dev.xenoid.system-anr-pair/v1','system_token':'abcdef1','app_token':'abcdef2','system_pid':912,'system_uid':1000,'display_id':0,'user':0,'geometry':[1440,3120,0],'system_frame':[37,1221,1403,1898],'app_frame':[37,1221,1403,1898]})
        self.assertIsNotNone(c.paired_assigned(display(),windows('org.example.second'),912,'org.example.second'))
        self.assertIsNotNone(c.paired_assigned(display(),windows('_org._example._vpn'),912,'_org._example._vpn'))
        self.assertIsNone(c.paired_assigned(display(),windows(),406,PACKAGE))
        self.assertIsNone(c.paired_assigned(display(),windows(),912,'org.example.second'))
    def test_invalid_or_unrelated_package_never_selects_window(self):
        for package in(None,True,'system','android','org.example.bad;input','org.example.*','org.example\nother','org..example','a.'+'x'*256):
            with self.subTest(package=repr(package)):self.assertIsNone(c.paired_assigned(display(),windows(),912,package))
    def test_exact_two_current_dialogs_and_system_focus_required(self):
        extras=[block(2,'abcdef3','Application Not Responding: unrelated.app','SYSTEM_ALERT'),block(2,'abcdef3',c.SYSTEM_TITLE,'SYSTEM_ERROR')]
        for extra in extras:
            with self.subTest(extra=extra[:50]):self.assertIsNone(c.paired_assigned(display(),windows()+extra,912,PACKAGE))
        self.assertIsNone(c.paired_assigned(display(),block(0,'abcdef1',c.SYSTEM_TITLE,'SYSTEM_ERROR'),912,PACKAGE))
        self.assertIsNone(c.paired_assigned(display().replace('mCurrentFocus=Window{abcdef1','mCurrentFocus=Window{abcdef2'),windows(),912,PACKAGE))
        self.assertIsNone(c.paired_assigned(display(),'WINDOW MANAGER LAST ANR\n'+windows(),912,PACKAGE))
        self.assertIsNone(c.paired_assigned(display().replace('  Display: mDisplayId=0 (organized)\n',''),windows(),912,PACKAGE))
    def test_both_window_owner_user_geometry_type_and_drawn_state_remain_strict(self):
        changes=[('mOwnerUid=1000','mOwnerUid=10097'),('912:1000','913:1000'),('package=android','package=org.example'),('u0 Application','u1 Application'),('mDisplayId=0','mDisplayId=1'),('ty=SYSTEM_ERROR','ty=SYSTEM_ALERT'),('ty=SYSTEM_ALERT','ty=SYSTEM_ERROR'),('mHaveFrame=true','mHaveFrame=false'),('isVisible=true','isVisible=false'),('mDrawState=HAS_DRAWN','mDrawState=DRAW_PENDING'),('shown=true','shown=false'),('frame=[37,1221][1403,1898]','frame=[37,1221][1441,1898]')]
        for old,new in changes:
            with self.subTest(old=old):self.assertIsNone(c.paired_assigned(display(),windows().replace(old,new),912,PACKAGE))
    def test_stage1_pair_is_not_a_system_only_close_authority(self):
        pair=c.paired_assigned(display(),windows(),912,PACKAGE)
        self.assertIsNone(c.system_only(display(),windows(),912))
        self.assertIsNone(c.close_binding('<displays/>',pair))
        self.assertFalse(c.route('Input Dispatcher State:',pair,{}))
    def test_runtime_contract_is_exact_reviewed_source(self):
        self.assertEqual(hashlib.sha256((HERE/'system_contract.py').read_bytes()).hexdigest(),
            '586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4')
        fn=next(n for n in ast.parse((HERE/'system_contract.py').read_text()).body if isinstance(n,ast.FunctionDef)and n.name=='paired_assigned')
        names={n.func.id for n in ast.walk(fn)if isinstance(n,ast.Call)and isinstance(n.func,ast.Name)}
        self.assertFalse(names&{'open','exec','eval','compile','__import__','tap','consume','dispatch'})

if __name__=='__main__':unittest.main()
