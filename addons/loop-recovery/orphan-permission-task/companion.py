"""Pure complete companion overlays for a separately reviewed Next package."""
import ast,hashlib,json,re
from pathlib import Path
HERE=Path(__file__).parent
RELEASE=HERE/'bases'
BEFORE={'compatibility.py':'e50b5276adac4f15cb82294f8791542ab1065dd84b35afc7963db8274b37d93e','host.py':'cfb023ab434eb26e039e727f2149dc5e15af54f3752344288e7650f776b3646a'}
F88_PACKAGE='f88b6feb3907d984b4f2abfe06779d07964fb6b856e3b67be6310272d38d4fea'
F88_PINS={'script_host.py':'78a727ee99ed6f4545709d0b51f341cbf1fe6e283be272556cd2c8552838c550','worker_input.py':'4b88ca605e5d4e996ba08af343d915043873e2b1a9bdba8909e59dc63e65545f','system_anr_close.py':'0b95a3c7d4efa36a84853a5263c274edd25d6489818600191173388ce488dbc9','system_contract.py':'586b1b3d4935934144bcde376b941ea88c033056e301165ce78be237af492eb4','waiting_input.py':'be285dfccb0f265c0a49c862033b129dac9c7b4e009deaed5f70867f95fb0733'}
ALIASES={'system_anr_close.py':'orphan_system_anr_close.py','system_contract.py':'orphan_system_contract.py','worker_input.py':'orphan_worker_input.py'}
def sha(v):return hashlib.sha256(v if type(v)is bytes else v.encode()).hexdigest()
def need(ok,why):
 if not ok:raise ValueError(why)
def validate(pins,manifest):
 need(type(pins)is dict and set(pins)==set(F88_PINS)and all(type(v)is str and re.fullmatch('[a-f0-9]{64}',v)for v in pins.values())and pins['waiting_input.py']==F88_PINS['waiting_input.py'],'orphan_companion_unbound')
 need(type(manifest)is dict and all(type(manifest.get(k))is str and re.fullmatch('[a-f0-9]{64}',manifest[k])for k in('controller_after','distribution_sha256','package_sha256')),'orphan_companion_manifest_invalid')
 package=sha(json.dumps({'before_package':F88_PACKAGE,'before':F88_PINS,'after':pins},sort_keys=True,separators=(',',':'),allow_nan=False))
 need(manifest['package_sha256']==package,'orphan_companion_package_changed')
def compatibility(source,pins,manifest):
 validate(pins,manifest);need(sha(source)==BEFORE['compatibility.py'],'orphan_companion_base_changed')
 tree=ast.parse(source);constants={n.targets[0].id:n.value.value for n in tree.body if isinstance(n,ast.Assign)and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)and isinstance(n.value,ast.Constant)and type(n.value.value)is str}
 keys=set()
 for n in tree.body:
  if isinstance(n,ast.Assign)and len(n.targets)==1:
   target=n.targets[0]
   if isinstance(target,ast.Name)and target.id=='TRUSTED_PANEL_APIS':
    need(isinstance(n.value,ast.Dict),'orphan_companion_map_changed')
    keys.update(k.value if isinstance(k,ast.Constant)else constants[k.id]for k in n.value.keys)
   elif isinstance(target,ast.Subscript)and isinstance(target.value,ast.Name)and target.value.id=='TRUSTED_PANEL_APIS':
    index=target.slice.value if isinstance(target.slice,ast.Index)else target.slice
    keys.add(ast.literal_eval(index))
 need(manifest['controller_after']not in keys,'orphan_companion_prior_api_collision')
 marker='\n\ndef need(condition, reason):\n';need(source.count(marker)==1,'orphan_companion_shape_changed')
 deps={'worker_distribution.py':manifest['distribution_sha256'],**{alias:pins[n]for n,alias in ALIASES.items()}}
 addition='\n# Next dependency aliases preserve every F88/global bootstrap profile.\nORPHAN_PERMISSION_BRIDGE_DEPENDENCIES = {**STALE_SYSTEM_CLOSE_COMPOSED_BRIDGE_DEPENDENCIES, **'+repr(deps)+'}\nTRUSTED_PANEL_APIS['+repr(manifest['controller_after'])+'] = ORPHAN_PERMISSION_BRIDGE_DEPENDENCIES\n'
 out=source.replace(marker,addition+marker,1);compile(out,'<orphan-companion-compatibility>','exec');return out
def host(source,pins,manifest):
 validate(pins,manifest);need(sha(source)==BEFORE['host.py'],'orphan_companion_base_changed')
 nodes=[n for n in ast.parse(source).body if isinstance(n,ast.Assign)and any(isinstance(v,ast.Name)and v.id=='STALE_SYSTEM_CLOSE_COMPOSED_BUNDLE'for v in n.targets)]
 need(len(nodes)==1,'orphan_companion_bundle_changed');old=ast.literal_eval(nodes[0].value)
 need(all(old.get(n)==v for n,v in F88_PINS.items()),'orphan_companion_bundle_changed')
 bundle={**old,**{n:pins[n]for n in F88_PINS if n!='waiting_input.py'}}
 marker='\ndef _worker_input_source(path):\n';need(source.count(marker)==1,'orphan_companion_shape_changed')
 addition="\n# Next complete bundle; every earlier host bundle is retained.\nORPHAN_PERMISSION_BUNDLE = "+repr(bundle)+"\nWORKER_INPUT_BUNDLES.append((ORPHAN_PERMISSION_BUNDLE, 'official'))\n"
 out=source.replace(marker,addition+marker,1);compile(out,'<orphan-companion-host>','exec');return out
def build(pins,manifest):
 validate(pins,manifest)
 outputs={'compatibility.py':compatibility((RELEASE/'f88-compatibility.py.txt').read_text(),pins,manifest).encode(),'host.py':host((RELEASE/'f88-host.py.txt').read_text(),pins,manifest).encode()}
 receipt={'schema':'dev.xenoid.orphan-permission-companion-overlay/v1','package_sha256':manifest['package_sha256'],'controller_sha256':manifest['controller_after'],'before':BEFORE,'after':{n:sha(v)for n,v in outputs.items()},'installed':False,'preserves_all_prior_profiles':True,'preserves_global_bootstrap_and_f88_aliases':True}
 return outputs,receipt
