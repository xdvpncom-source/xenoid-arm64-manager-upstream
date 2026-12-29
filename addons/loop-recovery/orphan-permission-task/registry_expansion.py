"""Render a separately bound registry-only successor; never execute or publish."""
import argparse,ast,hashlib,json,os,re
from pathlib import Path
PUBLISHER_SHA=None
CANARY_GATE_SHA=None
PACKAGE='c40dedbaeac03c3d272c38f06d2ca061b9f64c23ecd761108db7b147ca84c262'
F88_PACKAGE='f88b6feb3907d984b4f2abfe06779d07964fb6b856e3b67be6310272d38d4fea'
def sha(raw):return hashlib.sha256(raw if type(raw)is bytes else raw.encode()).hexdigest()
def need(ok,why):
 if not ok:raise ValueError(why)
def hosts_valid(hosts):return(type(hosts)is list and 0<len(hosts)<=4096 and all(type(v)is int and v>0 for v in hosts)and len(hosts)==len(set(hosts))and hosts==sorted(hosts))
def enrolled_hosts(raw):
 need(type(raw)is bytes and 0<len(raw)<=131072,'orphan_registry_enrollment_invalid');value=json.loads(raw)
 need(type(value)is dict and set(value)=={'schema','package_sha256','hosts'}and value['schema']=='dev.xenoid.stale-system-close-distribution/v1'and value['package_sha256']==F88_PACKAGE,'orphan_registry_enrollment_changed')
 hosts=value['hosts'];need(type(hosts)is list and 0<len(hosts)<=4096 and all(type(v)is int and v>0 for v in hosts)and len(hosts)==len(set(hosts)),'orphan_registry_enrollment_invalid')
 return sorted(hosts)
def validate_gate(raw,evidence):
 proof=json.loads(raw);need(type(proof)is dict and proof.get('schema')=='dev.xenoid.next-c40d-canary-source-and-functional-root-admission/v1'
  and proof.get('package_sha256')==PACKAGE and type(proof.get('host_id'))is int and proof['host_id']==19
  and type(proof.get('devices'))is int and proof['devices']==3,'orphan_registry_gate_format_invalid')
 need(all(proof.get(k)is True for k in('all3_installed_next_new_generation_and_preserved_sdk_runtime','all3_strict_full_and_later_positive','all78_current_bindings_preserved','data_not_cleared_sdk_or_android_not_replaced','supports_preparing_separate_broad_plan'))
  and type(proof.get('automatic_orphan_branch_live_trigger_proven'))is bool,'orphan_registry_canary_not_admitted')
 need(type(evidence)is dict and set(evidence)=={'physical_source_proof','functional_proof'},'orphan_registry_evidence_unbound');pins={};parsed={}
 for name,value in evidence.items():
  descriptor=proof.get(name);need(type(descriptor)is dict and type(descriptor.get('raw_sha256'))is str and re.fullmatch('[a-f0-9]{64}',descriptor['raw_sha256'])
   and type(value)is bytes and 0<len(value)<=4*1024*1024 and sha(value)==descriptor['raw_sha256'],'orphan_registry_evidence_changed')
  pins[name]=sha(value);parsed[name]=json.loads(value);need(type(parsed[name])is dict,'orphan_registry_evidence_invalid')
 physical=parsed['physical_source_proof'];profile=physical.get('host',{}).get('profile',{})
 need(physical.get('read_only')is True and physical.get('runtime_actions')is False
  and physical.get('host',{}).get('status')=='observed'and profile.get('ok')is True
  and type(proof.get('cycles'))is dict and set(proof['cycles'])=={'1','2','3'}and set(profile.get('run_pins',{}))=={'1','2','3'},'orphan_registry_source_unconfirmed')
 for n,row in proof['cycles'].items():
  full=row.get('last_full_and_later',{})
  need(type(row.get('run_id'))is str and re.fullmatch('[a-f0-9]{32}',row['run_id'])and row['run_id']==profile['run_pins'][n]
   and type(row.get('full'))is int and row['full']>=1 and type(row.get('continued'))is int and row['continued']>=1
   and full.get('complete')is True and all(type(full.get(k))is int for k in('finished_event_id','later_open_event_id','iteration','later_open_iteration'))
   and full['finished_event_id']>0 and full['later_open_event_id']>full['finished_event_id']and full['later_open_iteration']>full['iteration'],
   'orphan_registry_cycle_unproved')
 json.dumps(proof,allow_nan=False);return proof,pins
def render(source,hosts,gate,*,expected_sha=None,expected_gate_sha=None,evidence=None):
 expected=PUBLISHER_SHA if expected_sha is None else expected_sha;gate_pin=CANARY_GATE_SHA if expected_gate_sha is None else expected_gate_sha
 need(type(expected)is str and re.fullmatch('[a-f0-9]{64}',expected)and type(source)is str and len(source.encode())<=4*1024*1024 and sha(source)==expected,'orphan_registry_publisher_unbound')
 need(type(gate_pin)is str and re.fullmatch('[a-f0-9]{64}',gate_pin)and type(gate)is bytes and 0<len(gate)<=2*1024*1024 and sha(gate)==gate_pin,'orphan_registry_canary_gate_unbound')
 proof,proof_pins=validate_gate(gate,evidence)
 packages=[ast.literal_eval(n.value)for n in ast.parse(source).body if isinstance(n,ast.Assign)and any(isinstance(v,ast.Name)and v.id=='PACKAGE_ID'for v in n.targets)]
 need(packages and packages[-1]==PACKAGE,'orphan_registry_publisher_package_changed')
 need(hosts_valid(hosts)and 19 in hosts,'orphan_registry_scope_invalid')
 marker='# Separate Next selector and aliases; F88 remains the complete predecessor.\n';need(source.count(marker)==1,'orphan_registry_publisher_shape_changed')
 at=source.index(marker);before,tail=source[:at],source[at:]
 strict="         and value['hosts']==[19],";need(tail.count(strict)==1,'orphan_registry_canary_scope_changed')
 tail=tail.replace(strict,"         and value['hosts']in([19],"+repr(hosts)+"),",1)
 signature='def plan(panel,companion,hosts,*,owner=0):\n';need(tail.count(signature)==1,'orphan_registry_plan_changed')
 tail=tail.replace(signature,signature+"    need(hosts is None or hosts=="+repr(hosts)+",'source_install_broad_scope_changed')\n    hosts="+repr(hosts)+'\n',1)
 current="    current,_=read(root/'device_scripts.py',owner=owner);current_sha=sha(current)\n";need(tail.count(current)==1,'orphan_registry_current_gate_changed')
 tail=tail.replace(current,current+"    need(current_sha==CONTROLLER_AFTER,'source_install_broad_requires_complete_next')\n",1)
 returned="    return {'root':root,'companion':companion,'desired':desired,'before':before,'guard':unchanged,'owner':owner}\n";need(tail.count(returned)==1,'orphan_registry_return_changed')
 tail=tail.replace(returned,"    need(all(path==root/REGISTRY or (read(path,owner=owner)[0]==wanted and stat.S_IMODE(before[str(path)]['metadata'][2])==0o644) for path,wanted in desired.items()),\n         'source_install_broad_nonregistry_changed')\n"+returned,1)
 tail=tail.replace('dev.xenoid.orphan-permission-controller-source-plan/v1','dev.xenoid.orphan-permission-registry-expansion-plan/v1')
 result=before+tail
 marker="if __name__=='__main__':main()";need(result.count(marker)==1,'orphan_registry_entry_shape_changed')
 attribution='\n# Actual completed normal-workflow canary; error branch mechanism evidence remains separate.\n_BROAD_PUBLIC_PLAN=public_plan\ndef public_plan(value):\n    doc=_BROAD_PUBLIC_PLAN(value)\n'
 for name,value in {'canary_admission_raw_sha256':gate_pin,'native_source_admission_raw_sha256':proof_pins['physical_source_proof'],'functional_snapshot_raw_sha256':proof_pins['functional_proof']}.items():attribution+='    doc['+repr(name)+']='+repr(value)+'\n'
 attribution+='    return doc\n\n';result=result.replace(marker,attribution+marker,1);compile(result,'<orphan-registry-only-publisher>','exec')
 functions=lambda text:{n.name:ast.dump(n,include_attributes=False)for n in ast.parse(text).body if isinstance(n,ast.FunctionDef)}
 old,new=functions(source),functions(result)
 for name in('quiet_services','read','protected','directory','atomic','apply'):need(old.get(name)==new.get(name),'orphan_registry_engine_changed')
 binding={'schema':'dev.xenoid.orphan-portable-registry-source-binding/v1','package_sha256':PACKAGE,'publisher_sha256':expected,'canary_gate_raw_sha256':gate_pin,'gate_hash_supplied_by_operator':True,'renderer_does_not_independently_recompute_field_success':True,'canary_error_branch_live_trigger_proven':proof['automatic_orphan_branch_live_trigger_proven'],'actual_canary_evidence':proof_pins,'hosts':hosts,'source_sha256':sha(result),'runtime_actions':False,'publication_performed':False,'fresh_all29_mixed_source_and_current_pid_preflight_still_required':True}
 return result,binding

def write(output,source,binding):
 output=Path(output);output.mkdir(mode=0o700)
 files={'registry_expand.py':source.encode(),'binding.json':(json.dumps(binding,sort_keys=True,indent=2)+'\n').encode()}
 for name,raw in files.items():
  fd=os.open(output/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
  with os.fdopen(fd,'wb')as f:os.fchmod(f.fileno(),0o600);f.write(raw);f.flush();os.fsync(f.fileno())
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--publisher-source',type=Path,required=True);p.add_argument('--expected-publisher-sha256',required=True);p.add_argument('--canary-gate',type=Path,required=True);p.add_argument('--expected-canary-gate-sha256',required=True);p.add_argument('--physical-source-proof',type=Path,required=True);p.add_argument('--functional-proof',type=Path,required=True);p.add_argument('--enrollment',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 enrolled=a.enrollment.read_bytes();hosts=enrolled_hosts(enrolled)
 source,binding=render(a.publisher_source.read_text(),hosts,a.canary_gate.read_bytes(),expected_sha=a.expected_publisher_sha256,expected_gate_sha=a.expected_canary_gate_sha256,evidence={'physical_source_proof':a.physical_source_proof.read_bytes(),'functional_proof':a.functional_proof.read_bytes()})
 binding['enrollment_raw_sha256']=sha(enrolled);write(a.output,source,binding);print(json.dumps(binding,sort_keys=True))
if __name__=='__main__':main()
