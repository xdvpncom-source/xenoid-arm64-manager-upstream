"""Read-only disposition of an authenticated historical finalize request.

Only a private, reviewed owned-cold-boot ledger transition can authorize this
case. No acknowledgement, receipt completion, identity allocation or database
write occurs here. All new reserve/finalize requests use the original owner.
"""
import hashlib
import json
import math
import re

SCHEMA = 'dev.xenoid.owned-cold-boot-readback/v1'
SHA = re.compile(r'[a-f0-9]{64}')


def need(value, code):
    if not value:
        raise ValueError('historical_finalize_' + code)


def raw(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(raw(value)).hexdigest()


def binding_for_row(row):
    return {'host_id': row['host_id'], 'device_id': row['device_id'],
            'instance_id': row['instance_id'], 'resource_tag': row['resource_tag'],
            'container_id': row['startup_container_id'] or row['identity_container_id']}


def maintenance_edge(ledger, before, after, validate_values):
    """Validate one recorded maintenance edge, not its operation prefix alone."""
    proof = json.loads(after[7])
    fields = {'kind', 'schema', 'approvalSha256', 'freshOwnerProofSha256', 'lineage', 'sha256'}
    need(isinstance(proof, dict) and set(proof) == fields and proof['kind'] == 'owned_cold_boot_readback'
         and proof['schema'] == SCHEMA and all(isinstance(proof[k], str) and SHA.fullmatch(proof[k])
             for k in ('approvalSha256', 'freshOwnerProofSha256', 'sha256')), 'maintenance_proof_invalid')
    material = {k: proof[k] for k in ('approvalSha256', 'freshOwnerProofSha256', 'lineage')}
    need(proof['sha256'] == digest(material) and after[9] == after[7]
         and after[1] == 'owned-cold-boot:' + proof['approvalSha256'] and after[6] == before[1]
         and before[0] == after[0] and before[5] == 'retired', 'maintenance_edge_changed')
    old_binding, new_binding = json.loads(before[2]), json.loads(after[2])
    need(set(old_binding) == set(new_binding) == {'host_id', 'device_id', 'instance_id', 'resource_tag', 'container_id'}
         and old_binding['container_id'] != new_binding['container_id']
         and all(old_binding[k] == new_binding[k] for k in old_binding if k != 'container_id'), 'maintenance_owner_changed')
    lineage = proof['lineage']
    need(isinstance(lineage, dict) and set(lineage) == {'path', 'archiveManifestSha256'}, 'maintenance_lineage_invalid')
    path, archives = lineage['path'], lineage['archiveManifestSha256']
    need(isinstance(path, list) and 2 <= len(path) <= 32 and len(set(path)) == len(path)
         and all(isinstance(cid, str) and SHA.fullmatch(cid) for cid in path)
         and old_binding['container_id'] in path and path[-1] == new_binding['container_id']
         and path.index(old_binding['container_id']) < len(path) - 1
         and isinstance(archives, list) and 1 <= len(archives) <= 12
         and all(isinstance(pin, str) and SHA.fullmatch(pin) for pin in archives), 'maintenance_lineage_invalid')
    old = validate_values(json.loads(ledger.storage.vault.decrypt(before[3])))
    new = validate_values(json.loads(ledger.storage.vault.decrypt(after[3])))
    need(before[4] == digest(old) and after[4] == digest(new)
         and {key for key in old if old[key] != new[key]} == {'boot_id'}, 'maintenance_values_changed')
    return old_binding, new_binding, old, new


def historical_finalize(storage, row, item):
    """Return True only for a proven old finalized tail below a current head.

    Returning False preserves the original owner path byte-for-byte. In
    particular, a reserved newer generation or any new request is unaffected.
    An apparent historical edge with invalid evidence raises, failing closed.
    """
    request = item.get('identity_request')
    if not isinstance(request, dict) or request.get('phase') != 'finalize' or item.get('identity_recovery') is not None:
        return False
    from device_profiles import NativeIdentityLedger, native_identity_values, values_from_native_target, UNIQUE_NATIVE_FIELDS
    ledger = NativeIdentityLedger(storage)
    binding = ledger._binding(binding_for_row(row))
    with storage.connection() as db:
        db.execute('BEGIN')
        head = ledger._head_by_owner(db, binding['instance_id'])
        if head is None:
            return False
        try:
            head_proof = json.loads(head[7])
        except (TypeError, ValueError):
            return False
        if not isinstance(head_proof, dict) or head_proof.get('kind') != 'owned_cold_boot_readback':
            return False
        transaction = request.get('native_transaction')
        old = db.execute('SELECT * FROM native_identity_generations WHERE owner=? AND operation=?',
                         (binding['instance_id'], transaction)).fetchone()
        if old is None or old[5] != 'retired':
            return False
        need(head[5] == 'current' and head[2] == ledger._raw(binding).decode(), 'current_head_binding_changed')
        ledger._current(db, binding)
        current = db.execute('SELECT * FROM device_script_runs WHERE run_id=?', (row['run_id'],)).fetchone()
        keys = ('host_id', 'device_id', 'instance_id', 'resource_tag', 'script_id', 'version',
                'startup_container_id', 'identity_container_id', 'is_current', 'phase')
        need(current is not None and current['is_current'] == 1 and current['phase'] in {'tracking', 'draining'}
             and all(current[k] == row[k] for k in keys), 'controller_owner_changed')
        need(item.get('run_id') == row['run_id'] and item.get('device_id') == row['device_id']
             and request.get('run_id') == row['run_id'], 'run_changed')
        # No mutation is in flight for this owner. Another owner's valid
        # reservation does not weaken or block this historical proof.
        need(not db.execute("SELECT 1 FROM native_identity_generations WHERE owner=? AND phase='reserved'",
                            (binding['instance_id'],)).fetchone(), 'reserved_generation_present')
        chain = []
        later = head
        for _ in range(12):
            previous = db.execute('SELECT * FROM native_identity_generations WHERE owner=? AND operation=?',
                                  (binding['instance_id'], later[6])).fetchone()
            need(previous is not None, 'maintenance_predecessor_missing')
            maintenance_edge(ledger, previous, later, native_identity_values)
            chain.append((previous, later))
            if previous[1] == old[1]:
                break
            later = previous
        else:
            need(False, 'maintenance_chain_limit')
        need(chain[-1][0][1] == old[1], 'not_historical_ancestor')
        old_binding = json.loads(old[2])
        short = {k: v for k, v in old_binding.items() if k != 'host_id'}
        expected = {'schema', 'binding', 'run_id', 'operation_key', 'attempt', 'native_transaction',
                    'phase', 'native_before', 'before_values', 'target', 'target_sha256', 'context',
                    'location_sidecar', 'values', 'native_state', 'request_sha256'}
        need(set(request) == expected and request.get('schema') == 'dev.xenoid.native-identity-request/v1'
             and request['binding'] == short and type(request['attempt']) is int and request['attempt'] >= 0
             and isinstance(transaction, str) and re.fullmatch(r'[a-f0-9]{32}', transaction)
             and isinstance(request['operation_key'], str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,200}', request['operation_key'])
             and request['request_sha256'] == digest({k: v for k, v in request.items() if k != 'request_sha256'})
             and json.loads(old[7]) == {'kind': 'committed_native_readback', 'sha256': request['request_sha256']},
             'old_finalized_request_changed')
        values = native_identity_values(json.loads(storage.vault.decrypt(old[3])))
        target, before, context, location = (request[k] for k in ('target', 'native_before', 'context', 'location_sidecar'))
        need(values == native_identity_values(request['values']) == values_from_native_target(target, location)
             and old[4] == digest(values) and request['target_sha256'] == digest(target), 'old_target_changed')
        stable_before = native_identity_values(request['before_values'])
        stable = {'androidId': stable_before['android_id'], **{k: stable_before[k] for k in ('serial', 'imei', 'imeisv')}}
        need(before.get('containerId') == old_binding['container_id'] and before.get('stableDigest') == digest(stable), 'old_before_changed')
        reservation = {'target_sha256': digest(target), 'before_sha256': digest(before),
                       'context_sha256': digest(context), 'location_sha256': digest(location)}
        need(json.loads(old[8]) == reservation and isinstance(context, dict)
             and set(context) == {'scenario_sha256', 'profile_plan_sha256'}, 'old_context_changed')
        revision = db.execute('SELECT source FROM device_script_versions WHERE script_id=? AND version=?',
                              (row['script_id'], row['version'])).fetchone()
        need(revision is not None and context['scenario_sha256'] == hashlib.sha256(storage.vault.decrypt(revision[0])).hexdigest(), 'old_source_changed')
        native = request['native_state']
        need(isinstance(native, dict) and native.get('schema') == 'dev.xenoid.device-regenerate/v3'
             and native.get('phase') == 'committed' and native.get('transactionId') == old[1]
             and native.get('instanceId') == binding['instance_id'] and native.get('target') == target
             and native.get('before') == before, 'old_native_commit_changed')
        new_values = native_identity_values(json.loads(storage.vault.decrypt(head[3])))
        for field in UNIQUE_NATIVE_FIELDS:
            claim = db.execute('SELECT owner,operation FROM native_identity_claims WHERE field=? AND digest=?',
                               (field, ledger._hash(field, new_values[field]))).fetchone()
            need(claim is not None and tuple(claim) == (binding['instance_id'], head[1]), 'current_claim_changed')
        for previous, _ in chain:
            old_values = native_identity_values(json.loads(storage.vault.decrypt(previous[3])))
            claim = db.execute('SELECT owner,operation FROM native_identity_claims WHERE field=? AND digest=?',
                               ('boot_id', ledger._hash('boot_id', old_values['boot_id']))).fetchone()
            need(claim is not None and tuple(claim) == (binding['instance_id'], previous[1]), 'historical_boot_claim_changed')
        observed = db.execute('SELECT binding,values_blob,proof FROM native_identity_observations WHERE owner=?',
                              (binding['instance_id'],)).fetchone()
        need(observed is not None and observed[0] == ledger._raw(binding).decode()
             and native_identity_values(json.loads(storage.vault.decrypt(observed[1]))) == new_values
             and ledger._proof(json.loads(observed[2]), 'native_readback'), 'current_owner_observation_missing')
        observation = item.get('identity_observation')
        if observation is not None:
            from qa_fresh6a import defaults
            need(isinstance(observation, dict) and set(observation) == {'schema', 'binding', 'run_id', 'values', 'build', 'captured_at', 'proof_sha256'}
                 and observation['schema'] == 'dev.xenoid.native-identity-observation/v1'
                 and observation['binding'] == short and observation['run_id'] == row['run_id']
                 and type(observation['captured_at']) in (int, float)
                 and math.isfinite(observation['captured_at']) and observation['captured_at'] > 0
                 and observation['proof_sha256'] == digest({k: v for k, v in observation.items() if k != 'proof_sha256'})
                 and native_identity_values(observation['values']) == values
                 and observation['build'] == {k: defaults()['build'][k] for k in ('model', 'device', 'fingerprint')}, 'stale_observation_not_authentic')
    return True


# Explicit additive public-v2 format; original v1 bytes above are retained.
import types as _public_v2_types
_PUBLIC_V2_SCHEMA='dev.xenoid.owned-public-cold-boot-readback/v2'
_PUBLIC_V2_CODEC_SHA256='b816af2b2213ea19dcf61c60b73a3e2473770414d6ee6973dd30546f7db4c3eb'
_PUBLIC_V2_CODEC=_public_v2_types.ModuleType('public_cold_lineage_v2')
exec(compile('"""Typed public cold-CID lineage for the protected ledger writer.\n\nThis codec performs no I/O, f330 admission, approval, or ledger write. The\nprotected owner authenticates the complete source-bound f330 history before\ninserting this distinct v2 proof. Historical archive/v1 evidence is separate.\n"""\nimport copy\nimport hashlib\nimport json\nimport re\n\nSCHEMA = \'dev.xenoid.public-f330-cold-lineage/v2\'\nEDGE_SCHEMA = \'dev.xenoid.public-f330-owned-cold-cid-edge/v1\'\nDEFAULT_EDGE_PRODUCER_SHA256 = \'5fa7e203bb57ccdcc6845f4870df3f02c2874a5facea95d2eff9e9a0b3ce8fed\'\nNATIVE_VALUES_OWNER_SHA256 = \'664002854402c8eb3d3ba086f882e412d15d2412cee923e7d4272388a64fc9ed\'\nSHA = re.compile(r\'[0-9a-f]{64}\\Z\')\nUNIQUE_NATIVE_FIELDS = frozenset({\'android_id\',\'serial\',\'imei\',\'boot_id\',\n    \'bluetooth_address\',\'hostname\',\'device_name\',\'statfs_fsid\',\n    \'drm_device_unique_id\',\'imsi\',\'iccid\',\'msisdn\'})\nNATIVE_FIELDS = UNIQUE_NATIVE_FIELDS | {\'imeisv\'}\n_UUID = re.compile(r\'[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\Z\')\n\n\ndef need(condition, reason):\n    if not condition:\n        raise ValueError(\'public_cold_lineage_v2_\'+reason)\n\n\ndef canonical(value):\n    return json.dumps(value,sort_keys=True,separators=(\',\',\':\'),ensure_ascii=True,allow_nan=False).encode()\n\n\ndef sha(value):\n    """Digest canonical JSON without a trailing newline, as original664/937."""\n    return hashlib.sha256(canonical(value)).hexdigest()\n\n\ndef native_identity_values(values):\n    """Validate the native readback/target without manufacturing replacements."""\n    if not isinstance(values, dict) or set(values) != NATIVE_FIELDS:\n        raise ValueError("complete_native_identity_required")\n    v = dict(values)\n    if any(not isinstance(x, str) or not x or x != x.strip() for x in v.values()):\n        raise ValueError("native_identity_value_invalid")\n    if not re.fullmatch(r"[0-9a-f]{16}", v["android_id"]) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{5,31}", v["serial"]):\n        raise ValueError("native_identity_value_invalid")\n    imei = v["imei"]\n    if not re.fullmatch(r"[0-9]{15}", imei) or not re.fullmatch(r"[0-9]{2}", v["imeisv"]):\n        raise ValueError("native_identity_value_invalid")\n    digits = [int(c) for c in imei]\n    total = sum((2*n // 10 + 2*n % 10) if i % 2 else n for i, n in enumerate(digits[:14]))\n    if digits[14] != (10 - total % 10) % 10 or not _UUID.fullmatch(v["boot_id"]):\n        raise ValueError("native_identity_value_invalid")\n    if not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", v["bluetooth_address"]) or int(v["bluetooth_address"][:2], 16) & 1:\n        raise ValueError("native_identity_value_invalid")\n    v["bluetooth_address"] = v["bluetooth_address"].upper()\n    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", v["hostname"]) or not re.fullmatch(r"[\\x20-\\x7e]{1,64}", v["device_name"]):\n        raise ValueError("native_identity_value_invalid")\n    if not re.fullmatch(r"[0-9a-f]{16}", v["statfs_fsid"]) or int(v["statfs_fsid"], 16) == 0 or not re.fullmatch(r"[0-9a-f]{32}", v["drm_device_unique_id"]):\n        raise ValueError("native_identity_value_invalid")\n    if not re.fullmatch(r"[0-9]{15}", v["imsi"]) or not re.fullmatch(r"[0-9]{20}", v["iccid"]) or not re.fullmatch(r"\\+[1-9][0-9]{7,14}", v["msisdn"]):\n        raise ValueError("native_sim_value_invalid")\n    body = v["iccid"][:-1]\n    total = sum((2*int(n)//10 + 2*int(n)%10) if i % 2 == 0 else int(n) for i, n in enumerate(reversed(body)))\n    if int(v["iccid"][-1]) != (-total) % 10:\n        raise ValueError("native_sim_value_invalid")\n    return v\n\n\ndef _binding(value):\n    need(type(value) is dict and set(value)=={\'host_id\',\'device_id\',\'instance_id\',\'resource_tag\',\'container_id\'},\'binding_shape\')\n    need(type(value[\'host_id\']) is int and value[\'host_id\']>0\n         and type(value[\'device_id\']) is int and value[\'device_id\']>0,\'binding_host_slot\')\n    need(all(type(value[k]) is str and 0<len(value[k])<=256\n             and value[k]==value[k].strip() and \'\\x00\' not in value[k]\n             for k in (\'instance_id\',\'resource_tag\'))\n         and type(value[\'container_id\']) is str and SHA.fullmatch(value[\'container_id\']), \'binding_values\')\n    return copy.deepcopy(value)\n\n\ndef _reference(value):\n    need(type(value) is dict and set(value) in ({\'path\',\'sha256\'},{\'path\',\'sha256\',\'bytes\'}), \'evidence_reference_shape\')\n    need(type(value[\'path\']) is str and value[\'path\'].startswith(\'/\')\n         and 0<len(value[\'path\'])<=4096 and \'\\x00\' not in value[\'path\']\n         and type(value[\'sha256\']) is str and SHA.fullmatch(value[\'sha256\']), \'evidence_reference_values\')\n    if \'bytes\' in value:\n        need(type(value[\'bytes\']) is int and 0<value[\'bytes\']<=128*1024**2,\'evidence_reference_bytes\')\n\n\ndef _edge(edge,before_binding,after_binding):\n    core={\'schema\',\'host\',\'slot\',\'path\',\'beforeBinding\',\'afterBinding\',\n          \'beforeBindingSha256\',\'afterBindingSha256\',\'nativeBeforeSha256\',\'nativeAfterSha256\',\n          \'identityChangedFields\',\'stableIdentityFieldsPreserved\',\'sameOwnBaseDataSixAndInput\',\n          \'actualBuildPreserved\',\'normalUpBeforeAndAfterAreAlreadySameNewCid\',\n          \'originalForwardWorkerState\',\'originalForwardFinalSha256\',\'postupResolutionFinalSha256\',\n          \'failedForwardRelabelled\',\'bootReplayed\',\'causalCheckpoints\',\'actualEvidenceReferences\',\n          \'legacyArchiveOrUpEdgeSchemaClaimed\',\'outerExpectedEchoUsedAsAuthority\'}\n    optional={\'liveHeadAnchor\',\'freshOriginalPollAndSnapshot\',\'nativeAndManagerLockSpanningAdmission\',\n              \'normalRegisteredCacheRefresh\',\'originalClaimTailAndPendingWorkAdmission\',\n              \'sourceTupleWriterOrLiveAdapterPrepared\',\'ledgerApprovalOrCurrentTargetMatchClaimed\',\n              \'knownFullQualification\',\'runtimeQualificationClaimed\'}\n    need(type(edge) is dict and core<=set(edge)<=core|optional and edge[\'schema\']==EDGE_SCHEMA,\'typed_edge_shape\')\n    old,new=_binding(before_binding),_binding(after_binding)\n    need(type(edge[\'host\'])is int and type(edge[\'slot\'])is int\n         and edge[\'beforeBinding\']==old and edge[\'afterBinding\']==new\n         and edge[\'host\']==old[\'host_id\']==new[\'host_id\']\n         and edge[\'slot\']==old[\'device_id\']==new[\'device_id\']\n         and old[\'container_id\']!=new[\'container_id\']\n         and all(old[k]==new[k]for k in old if k!=\'container_id\'),\'same_owner_edge_bindings\')\n    path=edge[\'path\']\n    need(type(path) is list and 2<=len(path)<=32 and len(set(path))==len(path)\n         and all(type(cid)is str and SHA.fullmatch(cid)for cid in path)\n         and path[0]==old[\'container_id\'] and path[-1]==new[\'container_id\'],\'causal_cid_path\')\n    need(edge[\'beforeBindingSha256\']==sha(old) and edge[\'afterBindingSha256\']==sha(new)\n         and all(type(edge[k])is str and SHA.fullmatch(edge[k])for k in\n                 (\'nativeBeforeSha256\',\'nativeAfterSha256\',\'originalForwardFinalSha256\')),\'source_bound_hash_shapes\')\n    need(edge[\'identityChangedFields\']==[\'boot_id\'] and edge[\'stableIdentityFieldsPreserved\']==12\n         and all(edge[k]is True for k in (\'sameOwnBaseDataSixAndInput\',\'actualBuildPreserved\',\'normalUpBeforeAndAfterAreAlreadySameNewCid\'))\n         and all(edge[k]is False for k in (\'failedForwardRelabelled\',\'bootReplayed\',\'legacyArchiveOrUpEdgeSchemaClaimed\',\'outerExpectedEchoUsedAsAuthority\')),\'public_edge_predicates\')\n    state=edge[\'originalForwardWorkerState\'];resolution=edge[\'postupResolutionFinalSha256\']\n    need(state in (\'failed\',\'succeeded\') and (resolution is None or type(resolution)is str and SHA.fullmatch(resolution)),\'forward_terminal_state\')\n    refs=edge[\'actualEvidenceReferences\']\n    need(type(refs)is dict and {\'forward\',\'postup\'}<=set(refs)<={\'forward\',\'postup\',\'knownTerminalFull\'},\'actual_source_evidence_fields\')\n    _reference(refs[\'forward\'])\n    if refs[\'postup\']is not None:_reference(refs[\'postup\'])\n    if \'knownTerminalFull\'in refs:_reference(refs[\'knownTerminalFull\'])\n    need((state==\'failed\' and resolution is not None and refs[\'postup\']is not None)\n         or (state==\'succeeded\' and resolution is None and refs[\'postup\']is None),\'failed_forward_requires_separate_resolution\')\n    checkpoints=edge[\'causalCheckpoints\']\n    labels={\'after-stop-owned-runtime\',\'after-detach-owned-runtime\',\'after-create-stopped-same-base\',\'after-normal-public-up\'}\n    need(type(checkpoints)is dict and set(checkpoints)==labels,\'four_original_causal_checkpoints\')\n    for label,row in checkpoints.items():\n        need(type(row)is dict and set(row)=={\'label\',\'sha256\'} and row[\'label\']==label\n             and type(row[\'sha256\'])is str and SHA.fullmatch(row[\'sha256\']),\'causal_checkpoint_shape\')\n    # Optional historical source-only descriptors are retained as metadata. They\n    # are not fresh approval, current poll, target acceptance or Full authority.\n    for key in set(edge)&optional:\n        need(type(edge[key])in (str,bool) and (type(edge[key])is bool or len(edge[key])<=128),\'optional_metadata_shape\')\n    return old,new\n\n\ndef validate_lineage(lineage,*,before_binding,after_binding,before_values,after_values):\n    fields={\'schema\',\'path\',\'publicEdge\',\'publicEdgeSha256\',\'producerSha256\',\n            \'beforeValuesSha256\',\'afterValuesSha256\'}\n    need(type(lineage)is dict and set(lineage)==fields and lineage[\'schema\']==SCHEMA,\'lineage_shape\')\n    old=native_identity_values(before_values);new=native_identity_values(after_values)\n    need({k for k in old if old[k]!=new[k]}=={\'boot_id\'},\'stable_twelve_and_changed_boot\')\n    need(all(type(lineage[k])is str and SHA.fullmatch(lineage[k])for k in\n             (\'publicEdgeSha256\',\'producerSha256\',\'beforeValuesSha256\',\'afterValuesSha256\')),\'lineage_digest_shapes\')\n    need(lineage[\'publicEdgeSha256\']==sha(lineage[\'publicEdge\'])\n         and lineage[\'beforeValuesSha256\']==sha(old)\n         and lineage[\'afterValuesSha256\']==sha(new),\'edge_and_actual_database_values_hashes\')\n    _edge(lineage[\'publicEdge\'],before_binding,after_binding)\n    need(lineage[\'path\']==lineage[\'publicEdge\'][\'path\'],\'lineage_path_exact\')\n    return copy.deepcopy(lineage)\n\n\ndef make_lineage(edge,before_values,after_values,*,producer_sha256=DEFAULT_EDGE_PRODUCER_SHA256):\n    old=native_identity_values(before_values);new=native_identity_values(after_values)\n    value={\'schema\':SCHEMA,\'path\':copy.deepcopy(edge[\'path\']),\'publicEdge\':copy.deepcopy(edge),\n           \'publicEdgeSha256\':sha(edge),\'producerSha256\':producer_sha256,\n           \'beforeValuesSha256\':sha(old),\'afterValuesSha256\':sha(new)}\n    return validate_lineage(value,before_binding=edge[\'beforeBinding\'],after_binding=edge[\'afterBinding\'],\n                            before_values=old,after_values=new)\n','<pinned-public-cold-lineage-v2>','exec'),_PUBLIC_V2_CODEC.__dict__)
_original_v1_maintenance_edge=maintenance_edge
_original_v1_historical_finalize=historical_finalize

def _public_v2_maintenance_edge(ledger, before, after, validate_values):
    """Validate one recorded maintenance edge, not its operation prefix alone."""
    proof = json.loads(after[7])
    fields = {'kind', 'schema', 'approvalSha256', 'freshOwnerProofSha256', 'lineage', 'sha256'}
    need(isinstance(proof, dict) and set(proof) == fields and proof['kind'] == 'owned_public_cold_boot_readback'
         and proof['schema'] == _PUBLIC_V2_SCHEMA and all(isinstance(proof[k], str) and SHA.fullmatch(proof[k])
             for k in ('approvalSha256', 'freshOwnerProofSha256', 'sha256')), 'maintenance_proof_invalid')
    material = {k: proof[k] for k in ('approvalSha256', 'freshOwnerProofSha256', 'lineage')}
    need(proof['sha256'] == digest(material) and after[9] == after[7]
         and after[1] == 'owned-cold-boot:' + proof['approvalSha256'] and after[6] == before[1]
         and before[0] == after[0] and before[5] == 'retired', 'maintenance_edge_changed')
    old_binding, new_binding = json.loads(before[2]), json.loads(after[2])
    need(set(old_binding) == set(new_binding) == {'host_id', 'device_id', 'instance_id', 'resource_tag', 'container_id'}
         and old_binding['container_id'] != new_binding['container_id']
         and all(old_binding[k] == new_binding[k] for k in old_binding if k != 'container_id'), 'maintenance_owner_changed')
    lineage = proof['lineage']
    old = validate_values(json.loads(ledger.storage.vault.decrypt(before[3])))
    new = validate_values(json.loads(ledger.storage.vault.decrypt(after[3])))
    _PUBLIC_V2_CODEC.validate_lineage(lineage, before_binding=old_binding,
        after_binding=new_binding, before_values=old, after_values=new)
    need(before[4] == digest(old) and after[4] == digest(new)
         and {key for key in old if old[key] != new[key]} == {'boot_id'}, 'maintenance_values_changed')
    return old_binding, new_binding, old, new

def _public_v2_historical_finalize(storage, row, item):
    """Return True only for a proven old finalized tail below a current head.

    Returning False preserves the original owner path byte-for-byte. In
    particular, a reserved newer generation or any new request is unaffected.
    An apparent historical edge with invalid evidence raises, failing closed.
    """
    request = item.get('identity_request')
    if not isinstance(request, dict) or request.get('phase') != 'finalize' or item.get('identity_recovery') is not None:
        return False
    from device_profiles import NativeIdentityLedger, native_identity_values, values_from_native_target, UNIQUE_NATIVE_FIELDS
    ledger = NativeIdentityLedger(storage)
    binding = ledger._binding(binding_for_row(row))
    with storage.connection() as db:
        db.execute('BEGIN')
        head = ledger._head_by_owner(db, binding['instance_id'])
        if head is None:
            return False
        try:
            head_proof = json.loads(head[7])
        except (TypeError, ValueError):
            return False
        if not isinstance(head_proof, dict) or head_proof.get('kind') != 'owned_public_cold_boot_readback':
            return False
        transaction = request.get('native_transaction')
        old = db.execute('SELECT * FROM native_identity_generations WHERE owner=? AND operation=?',
                         (binding['instance_id'], transaction)).fetchone()
        if old is None or old[5] != 'retired':
            return False
        need(head[5] == 'current' and head[2] == ledger._raw(binding).decode(), 'current_head_binding_changed')
        ledger._current(db, binding)
        current = db.execute('SELECT * FROM device_script_runs WHERE run_id=?', (row['run_id'],)).fetchone()
        keys = ('host_id', 'device_id', 'instance_id', 'resource_tag', 'script_id', 'version',
                'startup_container_id', 'identity_container_id', 'is_current', 'phase')
        need(current is not None and current['is_current'] == 1 and current['phase'] in {'tracking', 'draining'}
             and all(current[k] == row[k] for k in keys), 'controller_owner_changed')
        need(item.get('run_id') == row['run_id'] and item.get('device_id') == row['device_id']
             and request.get('run_id') == row['run_id'], 'run_changed')
        # No mutation is in flight for this owner. Another owner's valid
        # reservation does not weaken or block this historical proof.
        need(not db.execute("SELECT 1 FROM native_identity_generations WHERE owner=? AND phase='reserved'",
                            (binding['instance_id'],)).fetchone(), 'reserved_generation_present')
        chain = []
        later = head
        for _ in range(12):
            previous = db.execute('SELECT * FROM native_identity_generations WHERE owner=? AND operation=?',
                                  (binding['instance_id'], later[6])).fetchone()
            need(previous is not None, 'maintenance_predecessor_missing')
            maintenance_edge(ledger, previous, later, native_identity_values)
            chain.append((previous, later))
            if previous[1] == old[1]:
                break
            later = previous
        else:
            need(False, 'maintenance_chain_limit')
        need(chain[-1][0][1] == old[1], 'not_historical_ancestor')
        old_binding = json.loads(old[2])
        short = {k: v for k, v in old_binding.items() if k != 'host_id'}
        expected = {'schema', 'binding', 'run_id', 'operation_key', 'attempt', 'native_transaction',
                    'phase', 'native_before', 'before_values', 'target', 'target_sha256', 'context',
                    'location_sidecar', 'values', 'native_state', 'request_sha256'}
        need(set(request) == expected and request.get('schema') == 'dev.xenoid.native-identity-request/v1'
             and request['binding'] == short and type(request['attempt']) is int and request['attempt'] >= 0
             and isinstance(transaction, str) and re.fullmatch(r'[a-f0-9]{32}', transaction)
             and isinstance(request['operation_key'], str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,200}', request['operation_key'])
             and request['request_sha256'] == digest({k: v for k, v in request.items() if k != 'request_sha256'})
             and json.loads(old[7]) == {'kind': 'committed_native_readback', 'sha256': request['request_sha256']},
             'old_finalized_request_changed')
        values = native_identity_values(json.loads(storage.vault.decrypt(old[3])))
        target, before, context, location = (request[k] for k in ('target', 'native_before', 'context', 'location_sidecar'))
        need(values == native_identity_values(request['values']) == values_from_native_target(target, location)
             and old[4] == digest(values) and request['target_sha256'] == digest(target), 'old_target_changed')
        stable_before = native_identity_values(request['before_values'])
        stable = {'androidId': stable_before['android_id'], **{k: stable_before[k] for k in ('serial', 'imei', 'imeisv')}}
        need(before.get('containerId') == old_binding['container_id'] and before.get('stableDigest') == digest(stable), 'old_before_changed')
        reservation = {'target_sha256': digest(target), 'before_sha256': digest(before),
                       'context_sha256': digest(context), 'location_sha256': digest(location)}
        need(json.loads(old[8]) == reservation and isinstance(context, dict)
             and set(context) == {'scenario_sha256', 'profile_plan_sha256'}, 'old_context_changed')
        revision = db.execute('SELECT source FROM device_script_versions WHERE script_id=? AND version=?',
                              (row['script_id'], row['version'])).fetchone()
        need(revision is not None and context['scenario_sha256'] == hashlib.sha256(storage.vault.decrypt(revision[0])).hexdigest(), 'old_source_changed')
        native = request['native_state']
        need(isinstance(native, dict) and native.get('schema') == 'dev.xenoid.device-regenerate/v3'
             and native.get('phase') == 'committed' and native.get('transactionId') == old[1]
             and native.get('instanceId') == binding['instance_id'] and native.get('target') == target
             and native.get('before') == before, 'old_native_commit_changed')
        new_values = native_identity_values(json.loads(storage.vault.decrypt(head[3])))
        for field in UNIQUE_NATIVE_FIELDS:
            claim = db.execute('SELECT owner,operation FROM native_identity_claims WHERE field=? AND digest=?',
                               (field, ledger._hash(field, new_values[field]))).fetchone()
            need(claim is not None and tuple(claim) == (binding['instance_id'], head[1]), 'current_claim_changed')
        for previous, _ in chain:
            old_values = native_identity_values(json.loads(storage.vault.decrypt(previous[3])))
            claim = db.execute('SELECT owner,operation FROM native_identity_claims WHERE field=? AND digest=?',
                               ('boot_id', ledger._hash('boot_id', old_values['boot_id']))).fetchone()
            need(claim is not None and tuple(claim) == (binding['instance_id'], previous[1]), 'historical_boot_claim_changed')
        observed = db.execute('SELECT binding,values_blob,proof FROM native_identity_observations WHERE owner=?',
                              (binding['instance_id'],)).fetchone()
        need(observed is not None and observed[0] == ledger._raw(binding).decode()
             and native_identity_values(json.loads(storage.vault.decrypt(observed[1]))) == new_values
             and ledger._proof(json.loads(observed[2]), 'native_readback'), 'current_owner_observation_missing')
        observation = item.get('identity_observation')
        if observation is not None:
            from qa_fresh6a import defaults
            need(isinstance(observation, dict) and set(observation) == {'schema', 'binding', 'run_id', 'values', 'build', 'captured_at', 'proof_sha256'}
                 and observation['schema'] == 'dev.xenoid.native-identity-observation/v1'
                 and observation['binding'] == short and observation['run_id'] == row['run_id']
                 and type(observation['captured_at']) in (int, float)
                 and math.isfinite(observation['captured_at']) and observation['captured_at'] > 0
                 and observation['proof_sha256'] == digest({k: v for k, v in observation.items() if k != 'proof_sha256'})
                 and native_identity_values(observation['values']) == values
                 and observation['build'] == {k: defaults()['build'][k] for k in ('model', 'device', 'fingerprint')}, 'stale_observation_not_authentic')
    return True

def maintenance_edge(ledger,before,after,validate_values):
    proof=json.loads(after[7])
    if isinstance(proof,dict) and proof.get('kind')=='owned_public_cold_boot_readback':
        return _public_v2_maintenance_edge(ledger,before,after,validate_values)
    return _original_v1_maintenance_edge(ledger,before,after,validate_values)

def historical_finalize(storage,row,item):
    if _original_v1_historical_finalize(storage,row,item):
        return True
    return _public_v2_historical_finalize(storage,row,item)
