"""Pure command tests with synthetic identities; no executor.
"""
import ast,copy,hashlib,importlib.util,math,shlex,unittest
from pathlib import Path
HERE=Path(__file__).parent
s=importlib.util.spec_from_file_location('orphan_remove_command',HERE/'task_remove_command.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
def proof():
    return {'schema':m.SCHEMA,'target':{'device_id':3,'run_id':'a'*32,'container_id':'b'*64},
            'apk':{'package':'org._other.assigned','user':0,'uid':10123,'sha256':'c'*64,'size':123,'version':0,'path':'/data/app/~~abc/org._other.assigned-XYZ==/base.apk'},
            'task':{'task_id':74,'root_task_id':74,'leaf':True,'user':0,'effective_uid':10123,'base_component':'org._other.assigned/.MainActivity','only_activity_record':'ab12'},
            'request':{'schema':'dev.xenoid.owned-orphan-permission-request/v1','user':0,'display_id':0,'task_id':74,'activity_record':'ab12','requester':{'package':'org._other.assigned','uid':10123,'main_component':'org._other.assigned/.MainActivity'}}}
class Command(unittest.TestCase):
    def test_exact_single_numeric_remove_with_guest_and_server_bounds(self):
        value=m.command(proof(),25.9,clock=lambda:10);self.assertEqual(shlex.split(value['command']),['exec','/system/bin/timeout','-s','KILL','8','/system/bin/cmd','activity','stack','remove','74']);self.assertEqual(value['timeout'],10);self.assertEqual(value['guest_timeout'],8);self.assertEqual(value['script_sha256'],hashlib.sha256(value['command'].encode()).hexdigest());self.assertNotIn('foxivpn',value['command'])
    def test_fractional_remaining_has_integer_timeouts_and_reserve(self):
        value=m.command(proof(),17.4,clock=lambda:10);self.assertEqual(value['timeout'],6);self.assertEqual(value['guest_timeout'],4);self.assertLess(value['timeout'],7.4)
    def test_bad_deadline_or_clock_rejected(self):
        for deadline in(13.9,10,float('nan'),float('inf'),True):
            with self.subTest(deadline=deadline),self.assertRaises(ValueError):m.command(proof(),deadline,clock=lambda:10)
        for now in(-1,float('nan'),True):
            with self.assertRaises(ValueError):m.command(proof(),100,clock=lambda:now)
    def test_invalid_or_nonleaf_foreign_and_boolean_task_rejected(self):
        for field,value in(('task_id',True),('task_id',0),('task_id','74; id'),('task_id',2**31),('root_task_id',5),('leaf',False),('user',1),('effective_uid',1000),('base_component','org.foreign/.MainActivity'),('only_activity_record','not/token')):
            p=proof();p['task'][field]=value
            with self.subTest(field=field,value=value),self.assertRaises(ValueError):m.command(p,30,clock=lambda:10)
    def test_invalid_apk_target_or_request_rejected(self):
        for field,value in(('package','org.bad;id'),('user',True),('uid',1000),('sha256','no'),('path','/data/app/a..b/base.apk'),('size',True),('version',-1)):
            p=proof();p['apk'][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):m.command(p,30,clock=lambda:10)
        p=proof();p['request']={}
        with self.assertRaises(ValueError):m.command(p,30,clock=lambda:10)
        p=proof();p['target']['run_id']='arbitrary'
        with self.assertRaises(ValueError):m.command(p,30,clock=lambda:10)
    def test_module_has_no_io_executor_claim_or_mutating_call(self):
        tree=ast.parse((HERE/'task_remove_command.py').read_text());forbidden={'open','write','consume','root_exec','native_display_exec','official_tap','run','Popen','system'}
        self.assertFalse(any(isinstance(n,ast.Call)and(isinstance(n.func,ast.Name)and n.func.id in forbidden or isinstance(n.func,ast.Attribute)and n.func.attr in forbidden)for n in ast.walk(tree)))
    def test_request_task_requester_and_user_crossbinding(self):
        for field,value in(('schema','other'),('task_id',True),('task_id',75),('activity_record','abcd'),('user',1),('display_id',True)):
            p=proof();p['request'][field]=value
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'request_binding'):m.command(p,30,clock=lambda:10)
    def test_explicit_stopped_schema_only_changes_boundary_label(self):
        p=proof();original=m.command(p,30,clock=lambda:10);p['schema']=m.STOPPED_SCHEMA;self.assertEqual(m.command(p,30,clock=lambda:10),original);p['schema']='dev.xenoid.any-state/v1'
        with self.assertRaisesRegex(ValueError,'proof_invalid'):m.command(p,30,clock=lambda:10)
        for field,value in(('package','org.other'),('uid',1000),('uid',True),('main_component','org._other.assigned/.OtherActivity')):
            p=proof();p['request']['requester'][field]=value
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'request_binding'):m.command(p,30,clock=lambda:10)
if __name__=='__main__':unittest.main()
