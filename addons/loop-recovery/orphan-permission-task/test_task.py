"""Pure task admission against authored synthetic dumps, never field receipts."""
import copy,importlib.util,json,unittest
from pathlib import Path
HERE=Path(__file__).parent
s=importlib.util.spec_from_file_location('portable_task_contract',HERE/'task_contract.py');c=importlib.util.module_from_spec(s);s.loader.exec_module(c)
def fixture():
 v=json.loads((HERE/'synthetic-orphan-task.json').read_text());v.pop('synthetic');return v
class Task(unittest.TestCase):
 def test_dynamic_underscore_version_zero_owned_leaf(self):
  p=c.owned_leaf_task(**fixture());self.assertIsNotNone(p);self.assertEqual(p['task']['task_id'],74);self.assertIs(p['task']['leaf'],True);self.assertEqual(p['resolved_main']['version'],0);self.assertEqual(p['request']['permission_names'],'unknown');self.assertFalse(p['request']['permission_grant_authorized'])
 def test_wrong_requester_or_live_result_target_reject(self):
  for old,new in(('launchedFromUid=10111','launchedFromUid=10112'),('t-1 f}}','t73}}'),('resultWho=@android:requestPermissions:','resultWho=ordinary')):
   v=fixture();v['activities']=v['activities'].replace(old,new);self.assertIsNone(c.owned_leaf_task(**v))
 def test_nonleaf_foreign_user_uid_or_task_reject(self):
  for old,new in(('rootTaskId=74','rootTaskId=72'),('effectiveUid=u0a111','effectiveUid=u0a112'),('userId=0 effective','userId=10 effective'),('t74}]','t75}]')):
   v=fixture();v['recents']=v['recents'].replace(old,new);self.assertIsNone(c.owned_leaf_task(**v))
 def test_additional_task_child_overlay_cannot_be_hidden(self):
  for extra in(', ActivityRecord{bc23 u0 org.foreign/.Main t74}',', Task{de45 #75 type=standard}'):
   v=fixture();v['recents']=v['recents'].replace('t74}]','t74}'+extra+']');self.assertIsNone(c.owned_leaf_task(**v))
 def test_resolved_main_wrong_package_alias_uid_path_version_reject(self):
  for old,new in(('uid=10111','uid=10112'),('targetActivity=null','targetActivity=org.foreign.Alias'),('versionCode=0','versionCode=1'),('sourceDir=','sourceDir=/other')):
   v=fixture();v['resolved_main']=v['resolved_main'].replace(old,new);self.assertIsNone(c.owned_leaf_task(**v))
 def test_unknown_truncated_or_duplicate_format_reject(self):
  for change in('header','duplicate','nochildren'):
   v=fixture()
   if change=='header':v['recents']=v['recents'].replace('ACTIVITY MANAGER RECENT TASKS','unknown')
   elif change=='duplicate':v['recents']+='\n id=74 userId=0 hasTask=true\n'
   else:v['recents']=v['recents'].replace('Activities=[','Unknown=[')
   self.assertIsNone(c.owned_leaf_task(**v))
 def test_typed_identity_bool_is_not_number(self):
  for field,value in(('uid',True),('version',True),('user',False),('path','/data/app/a../base.apk')):
   v=fixture();v['identity'][field]=value;self.assertIsNone(c.owned_leaf_task(**v))
 def test_historical_assigned_task_requires_empty_and_no_live_task(self):
  v=fixture();main=v['identity']['package']+'/org.example.ui.MainActivity'
  extra='  * Recent #1: Task{bb22 #73 type=standard I='+main+'}\n    userId=0 effectiveUid=u0a111\n    taskId=73 rootTaskId=73\n    intent={cmp='+main+'}\n    Activities=[]\n'
  v['recents']=v['recents'].replace('Visible recent tasks',extra+'Visible recent tasks')
  v['recents']+='  * RecentTaskInfo #1:\n    id=73 userId=0 hasTask=false\n    baseIntent=Intent { cmp='+main+' }\n    realActivity={'+main+'}\n'
  self.assertEqual(c.owned_leaf_task(**v)['historical_empty_assigned_tasks'],[73])
  v['recents']=v['recents'].replace('id=73 userId=0 hasTask=false','id=73 userId=0 hasTask=true');self.assertIsNone(c.owned_leaf_task(**v))
if __name__=='__main__':unittest.main()
