"""Panel catalogue and versioned policy for native Xenoid device profiles."""

import copy
import json
import secrets
import hashlib
import hmac
import re
import sqlite3
import math
from contextlib import contextmanager
import qa_device_profile as profile_engine

from jobs import InputError, integer
from qa_device_profile import default_policy, field_catalog, generate_profile, validate_policy


# These are actual native-owned identity values, never a generated panel UUID.
# IMEISV is a two-digit software revision: require a per-GEN change, not global
# uniqueness. Battery/thermal readings and Build fingerprints are not identities.
UNIQUE_NATIVE_FIELDS = frozenset({"android_id", "serial", "imei", "boot_id",
    "bluetooth_address", "hostname", "device_name", "statfs_fsid", "drm_device_unique_id",
    "imsi", "iccid", "msisdn"})
NATIVE_FIELDS = UNIQUE_NATIVE_FIELDS | {"imeisv"}
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")


def model_consistent_profile(profile, installed):
    """Preserve the installed 6a hardware/build; only supported telemetry varies.

    This checks JSON consistency, not Google certification, attestation or DRM
    playback. The caller still needs the existing native per-surface readback.
    """
    from qa_fresh6a import validate_profile_contract
    baseline = profile_engine.validate_profile(installed)
    candidate = profile_engine.validate_profile(profile)
    validate_profile_contract(baseline)
    validate_profile_contract(candidate)
    # The installed image, not a syntactically plausible fingerprint, is the
    # authority. Preserve fields not explicitly reported by the defaults too.
    for section in ("build", "cpu", "memory", "storage", "display", "input"):
        if candidate[section] != baseline[section]:
            raise ValueError("installed_model_contract_changed:" + section)
    for section in ("camera", "cameras", "sensors", "usb"):
        before, after = baseline.get(section), candidate.get(section)
        if section == "usb" and isinstance(before, dict) and isinstance(after, dict):
            before = {k: v for k, v in before.items() if k != "serial"}
            after = {k: v for k, v in after.items() if k != "serial"}
        if before != after:
            raise ValueError("installed_model_contract_changed:" + section)
    return candidate


def native_identity_values(values):
    """Validate the native readback/target without manufacturing replacements."""
    if not isinstance(values, dict) or set(values) != NATIVE_FIELDS:
        raise ValueError("complete_native_identity_required")
    v = dict(values)
    if any(not isinstance(x, str) or not x or x != x.strip() for x in v.values()):
        raise ValueError("native_identity_value_invalid")
    if not re.fullmatch(r"[0-9a-f]{16}", v["android_id"]) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{5,31}", v["serial"]):
        raise ValueError("native_identity_value_invalid")
    imei = v["imei"]
    if not re.fullmatch(r"[0-9]{15}", imei) or not re.fullmatch(r"[0-9]{2}", v["imeisv"]):
        raise ValueError("native_identity_value_invalid")
    digits = [int(c) for c in imei]
    total = sum((2*n // 10 + 2*n % 10) if i % 2 else n for i, n in enumerate(digits[:14]))
    if digits[14] != (10 - total % 10) % 10 or not _UUID.fullmatch(v["boot_id"]):
        raise ValueError("native_identity_value_invalid")
    if not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", v["bluetooth_address"]) or int(v["bluetooth_address"][:2], 16) & 1:
        raise ValueError("native_identity_value_invalid")
    v["bluetooth_address"] = v["bluetooth_address"].upper()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", v["hostname"]) or not re.fullmatch(r"[\x20-\x7e]{1,64}", v["device_name"]):
        raise ValueError("native_identity_value_invalid")
    if not re.fullmatch(r"[0-9a-f]{16}", v["statfs_fsid"]) or int(v["statfs_fsid"], 16) == 0 or not re.fullmatch(r"[0-9a-f]{32}", v["drm_device_unique_id"]):
        raise ValueError("native_identity_value_invalid")
    if not re.fullmatch(r"[0-9]{15}", v["imsi"]) or not re.fullmatch(r"[0-9]{20}", v["iccid"]) or not re.fullmatch(r"\+[1-9][0-9]{7,14}", v["msisdn"]):
        raise ValueError("native_sim_value_invalid")
    body = v["iccid"][:-1]
    total = sum((2*int(n)//10 + 2*int(n)%10) if i % 2 == 0 else int(n) for i, n in enumerate(reversed(body)))
    if int(v["iccid"][-1]) != (-total) % 10:
        raise ValueError("native_sim_value_invalid")
    return v


def values_from_native_target(target, location_sidecar):
    """Map existing native target names; do not allocate or replace any ID."""
    if not isinstance(target, dict) or not isinstance(target.get("stable"), dict):
        raise ValueError("native_target_required")
    stable = target["stable"]
    try:
        values = {"android_id": stable["androidId"], "serial": stable["serial"],
            "imei": stable["imei"], "imeisv": stable["imeisv"], "boot_id": target["bootId"],
            "bluetooth_address": target["bluetoothAddress"], "device_name": target["deviceName"],
            "hostname": target["hostname"], "statfs_fsid": target["statfsFsid"],
            "drm_device_unique_id": target["drmDeviceUniqueId"]}
    except KeyError:
        raise ValueError("complete_native_target_required") from None
    expected = hashlib.sha256(json.dumps(stable, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if target.get("stableDigest") != expected:
        raise ValueError("native_stable_digest_changed")
    values.update(sim_values(location_sidecar, target))
    return native_identity_values(values)


def sim_values(sidecar, target=None):
    if (not isinstance(sidecar, dict) or set(sidecar) != {"simEpoch", "country", "profile", "profileDigest"}
            or not isinstance(sidecar["profile"], dict)):
        raise ValueError("native_location_sidecar_required")
    profile = sidecar["profile"]
    raw = {k: v for k, v in profile.items() if k != "identityDigest"}
    if (profile.get("schema") != "dev.xenoid.cellular-profile/v2"
            or sidecar["profileDigest"] != profile.get("identityDigest")
            or sidecar["profileDigest"] != hashlib.sha256(profile_engine.canonical_bytes(raw)).hexdigest()
            or not re.fullmatch(r"[0-9a-f]{32}", str(sidecar["simEpoch"]))):
        raise ValueError("native_location_sidecar_changed")
    if target is not None and (sidecar["simEpoch"] != target.get("simEpoch") or sidecar["profileDigest"] != target.get("locationProfileDigest")):
        raise ValueError("native_location_target_changed")
    if target is not None and "locationTarget" in target and sidecar != target["locationTarget"]:
        raise ValueError("native_location_target_changed")
    sim = profile.get("sim") or {}
    return {key: sim.get(key) for key in ("imsi", "iccid", "msisdn")}


def require_verified_6a_tac(values, verified_tacs=()):
    """No verified 6a TAC is bundled. Do not relabel the old 6 Pro TAC.

    A reviewed native integration must supply its separately verified allowlist;
    the HTTP caller must never be allowed to choose this argument.
    """
    tac = native_identity_values(values)["imei"][:8]
    if tac == "35180461" or tac not in verified_tacs:
        raise ValueError("pixel6a_imei_tac_unverified")


class NativeIdentityLedger:
    """Reservations for the private managed native pre-prepare handshake.

    Enroll fresh full-fleet readbacks first. Reserve a host-generated candidate
    BEFORE native journal.prepare; retry collisions only at that boundary.
    Finalize only exact committed native readback. Unknown acknowledgments keep
    claims reserved. Uniqueness covers enrolled current and pending generations,
    not retired history or writers outside this handshake. There is deliberately
    no timeout release or automatic GEN.
    """
    def __init__(self, storage):
        self.storage = storage

    @staticmethod
    def _raw(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

    @staticmethod
    def _binding(value):
        keys = {"host_id", "device_id", "instance_id", "resource_tag", "container_id"}
        if not isinstance(value, dict) or set(value) != keys:
            raise ValueError("exact_identity_binding_required")
        b = dict(value)
        if (any(type(b[k]) is not int or b[k] < 1 for k in ("host_id", "device_id"))
                or any(not isinstance(b[k], str) for k in ("instance_id", "resource_tag", "container_id"))
                or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", b["instance_id"])
                or b["resource_tag"] != hashlib.sha256(b"xenoid-instance/v1\0" + b["instance_id"].encode("ascii")).hexdigest()[:12]
                or not _HEX.fullmatch(b["container_id"])):
            raise ValueError("exact_identity_binding_required")
        return b

    @staticmethod
    def _proof(value, kind):
        if not isinstance(value, dict) or set(value) != {"kind", "sha256"} or value["kind"] != kind or not isinstance(value["sha256"], str) or not _HEX.fullmatch(value["sha256"]):
            raise ValueError("native_proof_required:" + kind)
        return value

    def _hash(self, field, value):
        return hmac.new(self.storage.key, b"native-identity/v1\0" + field.encode() + b"\0" + value.encode(), hashlib.sha256).hexdigest()

    @contextmanager
    def _transaction(self):
        with self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            for sql in (
                "CREATE TABLE IF NOT EXISTS native_identity_inventory (id INTEGER PRIMARY KEY CHECK(id=1), cohort TEXT NOT NULL)",
                "CREATE TABLE IF NOT EXISTS native_identity_generations (owner TEXT NOT NULL, operation TEXT NOT NULL, binding TEXT NOT NULL, values_blob BLOB NOT NULL, value_hash TEXT NOT NULL, phase TEXT NOT NULL, predecessor TEXT, proof TEXT NOT NULL, reservation_identity TEXT NOT NULL, initial_proof TEXT NOT NULL, PRIMARY KEY(owner,operation))",
                "CREATE TABLE IF NOT EXISTS native_identity_heads (owner TEXT PRIMARY KEY, operation TEXT NOT NULL)",
                "CREATE TABLE IF NOT EXISTS native_identity_claims (field TEXT NOT NULL, digest TEXT NOT NULL, owner TEXT NOT NULL, operation TEXT NOT NULL, PRIMARY KEY(field,digest))",
                "CREATE TABLE IF NOT EXISTS native_identity_observations (owner TEXT PRIMARY KEY, binding TEXT NOT NULL, values_blob BLOB NOT NULL, proof TEXT NOT NULL, captured_at REAL NOT NULL DEFAULT 0, membership_key TEXT NOT NULL DEFAULT '')"):
                db.execute(sql)
            columns = {row[1] for row in db.execute("PRAGMA table_info(native_identity_observations)")}
            if "captured_at" not in columns:
                db.execute("ALTER TABLE native_identity_observations ADD COLUMN captured_at REAL NOT NULL DEFAULT 0")
            if "membership_key" not in columns:
                db.execute("ALTER TABLE native_identity_observations ADD COLUMN membership_key TEXT NOT NULL DEFAULT ''")
            yield db

    def _current(self, db, binding):
        row = db.execute("SELECT devices FROM hosts WHERE id=?", (binding["host_id"],)).fetchone()
        devices = json.loads(row[0]) if row else []
        matches = [d for d in devices if d.get("id") == binding["device_id"]]
        if len(matches) != 1 or matches[0].get("status") != "running" or any(matches[0].get(k) != binding[k] for k in ("instance_id", "resource_tag", "container_id")):
            raise ValueError("current_native_binding_changed")

    def _active_cohort(self, db):
        bindings = []
        for host, text in db.execute("SELECT id,devices FROM hosts ORDER BY id"):
            devices = json.loads(text)
            if not isinstance(devices, list):
                raise ValueError("active_native_inventory_unknown")
            for device in devices:
                if not isinstance(device, dict):
                    raise ValueError("active_native_inventory_unknown")
                if device.get("status") == "stopped":
                    continue
                if device.get("status") != "running":
                    raise ValueError("active_native_inventory_unknown")
                bindings.append(self._binding({"host_id": host, "device_id": device.get("id"),
                    **{k: device.get(k) for k in ("instance_id", "resource_tag", "container_id")}}))
        if len({b['instance_id'] for b in bindings}) != len(bindings) or len({(b['host_id'], b['device_id']) for b in bindings}) != len(bindings):
            raise ValueError("active_native_inventory_unknown")
        return self._raw(sorted(bindings, key=lambda b: (b["host_id"], b["device_id"]))).decode()

    def _cohort_current(self, db):
        enrolled = db.execute("SELECT cohort FROM native_identity_inventory WHERE id=1").fetchone()
        if enrolled is None or not self._ready(db):
            raise ValueError("active_identity_inventory_changed")

    def _head_by_owner(self, db, owner):
        return db.execute("SELECT g.* FROM native_identity_heads h JOIN native_identity_generations g ON g.owner=h.owner AND g.operation=h.operation WHERE h.owner=?", (owner,)).fetchone()

    def _observed_matches_claimed(self, db, binding, values):
        head = self._head_by_owner(db, binding['instance_id'])
        if head is None or head[2] != self._raw(binding).decode():
            return False
        if json.loads(self.storage.vault.decrypt(head[3])) == values:
            return True
        # A committed native target can be observed while its exact finalize
        # ACK is still pending. Both predecessor and target remain claimed.
        return any(row[0] == self._raw(binding).decode() and json.loads(self.storage.vault.decrypt(row[1])) == values
                   for row in db.execute("SELECT binding,values_blob FROM native_identity_generations WHERE owner=? AND phase='reserved'", (binding['instance_id'],)))

    def _ready(self, db):
        enrolled = db.execute("SELECT cohort FROM native_identity_inventory WHERE id=1").fetchone()
        active = self._active_cohort(db)
        if enrolled is None or enrolled[0] != active:
            return False
        for binding in json.loads(active):
            observed = db.execute("SELECT binding,values_blob FROM native_identity_observations WHERE owner=?", (binding['instance_id'],)).fetchone()
            if observed is None or observed[0] != self._raw(binding).decode() or not self._observed_matches_claimed(db, binding, json.loads(self.storage.vault.decrypt(observed[1]))):
                return False
        return True

    def _reconcile_membership(self, db):
        active = self._active_cohort(db)
        enrolled = db.execute("SELECT cohort FROM native_identity_inventory WHERE id=1").fetchone()
        if enrolled is not None and enrolled[0] == active:
            return self._ready(db)
        key = hashlib.sha256(active.encode()).hexdigest()
        rows = []
        for binding in json.loads(active):
            observed = db.execute("SELECT binding,values_blob,proof,captured_at,membership_key FROM native_identity_observations WHERE owner=?", (binding['instance_id'],)).fetchone()
            if observed is None or observed[0] != self._raw(binding).decode() or observed[4] != key:
                return False
            values = json.loads(self.storage.vault.decrypt(observed[1]))
            head = self._head_by_owner(db, binding['instance_id'])
            if head is not None:
                if head[2] == self._raw(binding).decode():
                    if not self._observed_matches_claimed(db, binding, values):
                        return False
                else:
                    # Recreated CID: never move a pending/unknown reservation.
                    previous_binding = json.loads(head[2])
                    if any(previous_binding[k] != binding[k] for k in ('host_id', 'device_id', 'instance_id', 'resource_tag')):
                        return False
                    if db.execute("SELECT 1 FROM native_identity_generations WHERE owner=? AND phase='reserved'", (binding['instance_id'],)).fetchone():
                        return False
                    if values != json.loads(self.storage.vault.decrypt(head[3])):
                        return False
            rows.append((binding, values, json.loads(observed[2]), head))
        for binding, values, proof, head in rows:
            if head is not None and head[2] == self._raw(binding).decode():
                continue
            operation = 'observed:' + hashlib.sha256(self._raw({'binding': binding, 'proof': proof})).hexdigest()
            self._insert(db, binding, operation, values, 'current', head[1] if head else None, proof)
            if head is None:
                self._claims(db, binding['instance_id'], operation, values)
                db.execute("INSERT INTO native_identity_heads VALUES(?,?)", (binding['instance_id'], operation))
            else:
                db.execute("UPDATE native_identity_claims SET operation=? WHERE owner=? AND operation=?", (operation, binding['instance_id'], head[1]))
                db.execute("UPDATE native_identity_generations SET phase='retired' WHERE owner=? AND operation=?", (binding['instance_id'], head[1]))
                db.execute("UPDATE native_identity_heads SET operation=? WHERE owner=?", (operation, binding['instance_id']))
        # Absent/stopped owners deliberately keep all their existing claims.
        db.execute("INSERT INTO native_identity_inventory VALUES(1,?) ON CONFLICT(id) DO UPDATE SET cohort=excluded.cohort", (active,))
        return self._ready(db)

    def _claims(self, db, owner, operation, values):
        try:
            for field in sorted(UNIQUE_NATIVE_FIELDS):
                db.execute("INSERT INTO native_identity_claims VALUES(?,?,?,?)", (field, self._hash(field, values[field]), owner, operation))
        except sqlite3.IntegrityError:
            raise ValueError("native_identity_collision") from None

    def enroll(self, observations, expected_bindings):
        """One atomic current inventory; never adopt unobserved profile JSON."""
        if not isinstance(observations, list) or not isinstance(expected_bindings, list):
            raise ValueError("complete_unique_inventory_required")
        bindings = [self._binding(b) for b in expected_bindings]
        if not bindings or len({b["instance_id"] for b in bindings}) != len(bindings) or len({(b["host_id"], b["device_id"]) for b in bindings}) != len(bindings):
            raise ValueError("complete_unique_inventory_required")
        rows = []
        for o in observations:
            if not isinstance(o, dict) or set(o) != {"binding", "values", "proof"}:
                raise ValueError("native_observation_required")
            b = self._binding(o["binding"]); v = native_identity_values(o["values"])
            proof = self._proof(o["proof"], "native_readback")
            rows.append((b, v, proof))
        if sorted(self._raw(b) for b, _, _ in rows) != sorted(self._raw(b) for b in bindings):
            raise ValueError("complete_unique_inventory_required")
        cohort = self._raw(sorted(bindings, key=lambda b: (b["host_id"], b["device_id"]))).decode()
        with self._transaction() as db:
            if cohort != self._active_cohort(db):
                raise ValueError("complete_active_inventory_required")
            old = db.execute("SELECT cohort FROM native_identity_inventory WHERE id=1").fetchone()
            if old:
                if old[0] != cohort:
                    raise ValueError("inventory_replacement_requires_review")
                for b, v, _ in rows:
                    self._current(db, b)
                    current = self._head(db, b)
                    if json.loads(self.storage.vault.decrypt(current[3])) != v:
                        raise ValueError("current_identity_observation_changed")
                return {"enrolled": len(rows), "idempotent": True}
            for b, v, proof in rows:
                self._current(db, b)
                op = "observed:" + proof["sha256"]
                self._insert(db, b, op, v, "current", None, proof)
                self._claims(db, b["instance_id"], op, v)
                db.execute("INSERT INTO native_identity_heads VALUES(?,?)", (b["instance_id"], op))
                db.execute("INSERT OR REPLACE INTO native_identity_observations VALUES(?,?,?,?,0,?)",
                    (b['instance_id'], self._raw(b).decode(), self.storage.vault.encrypt(self._raw(v)),
                     self._raw(proof).decode(), hashlib.sha256(cohort.encode()).hexdigest()))
            db.execute("INSERT INTO native_identity_inventory VALUES(1,?)", (cohort,))
        return {"enrolled": len(rows), "idempotent": False}

    def _insert(self, db, b, op, values, phase, predecessor, proof, reservation_identity=None):
        body = self._raw(values)
        db.execute("INSERT INTO native_identity_generations VALUES(?,?,?,?,?,?,?,?,?,?)",
            (b["instance_id"], op, self._raw(b).decode(), self.storage.vault.encrypt(body), hashlib.sha256(body).hexdigest(), phase, predecessor, self._raw(proof).decode(), self._raw(reservation_identity or {}).decode(), self._raw(proof).decode()))

    def _head(self, db, b):
        row = db.execute("SELECT g.* FROM native_identity_heads h JOIN native_identity_generations g ON g.owner=h.owner AND g.operation=h.operation WHERE h.owner=?", (b["instance_id"],)).fetchone()
        if row is None or row[2] != self._raw(b).decode():
            raise ValueError("current_identity_inventory_required")
        return row

    def prepare_bluejay_target(self, binding, operation, target, installed_profile,
                               proof, *, verified_tacs=(), location_sidecar=None):
        """Future native pre-prepare hook; not wired to any deployed endpoint.

        `verified_tacs` is operator-reviewed server configuration, never an API
        request field. With no reviewed 6a allocation, admission stays blocked.
        """
        model_consistent_profile(installed_profile, installed_profile)
        values = values_from_native_target(target, location_sidecar)
        require_verified_6a_tac(values, verified_tacs)
        return self.reserve(binding, operation, values, proof)

    def reserve(self, binding, operation, values, proof, *, expected_before=None, reservation_identity=None):
        b = self._binding(binding); v = native_identity_values(values)
        self._proof(proof, "before_native_journal_prepare")
        if not isinstance(operation, str) or not re.fullmatch(r"[0-9a-f]{32}", operation):
            raise ValueError("native_operation_required")
        digest = hashlib.sha256(self._raw(v)).hexdigest()
        with self._transaction() as db:
            self._current(db, b)
            head = self._head(db, b)
            old = db.execute("SELECT * FROM native_identity_generations WHERE owner=? AND operation=?", (b["instance_id"], operation)).fetchone()
            if old:
                if (old[2] != self._raw(b).decode() or old[4] != digest
                        or old[8] != self._raw(reservation_identity or {}).decode()
                        or old[9] != self._raw(proof).decode()):
                    raise ValueError("reserved_native_target_changed")
                if old[5] not in ("reserved", "current"):
                    raise ValueError("native_operation_retired")
                return {"operation": operation, "phase": old[5], "idempotent": True}
            self._cohort_current(db)
            if db.execute("SELECT 1 FROM native_identity_generations WHERE owner=? AND phase='reserved'", (b["instance_id"],)).fetchone():
                raise ValueError("another_native_reservation_pending")
            previous = json.loads(self.storage.vault.decrypt(head[3]))
            if expected_before is not None and native_identity_values(expected_before) != previous:
                raise ValueError("native_before_identity_changed")
            if any(v[k] == previous[k] for k in NATIVE_FIELDS):
                raise ValueError("native_generation_field_not_rotated")
            self._insert(db, b, operation, v, "reserved", head[1], proof, reservation_identity)
            self._claims(db, b["instance_id"], operation, v)
        return {"operation": operation, "phase": "reserved", "idempotent": False}

    def finalize(self, binding, operation, values, proof, *, reservation_identity=None):
        b = self._binding(binding); v = native_identity_values(values)
        self._proof(proof, "committed_native_readback")
        digest = hashlib.sha256(self._raw(v)).hexdigest()
        with self._transaction() as db:
            # Membership additions/unknown neighbors cannot strand an already
            # reserved exact target. Its own current binding remains mandatory.
            self._current(db, b)
            row = db.execute("SELECT * FROM native_identity_generations WHERE owner=? AND operation=?", (b["instance_id"], operation)).fetchone()
            if (row is None or row[2] != self._raw(b).decode() or row[4] != digest
                    or row[8] != self._raw(reservation_identity or {}).decode()):
                raise ValueError("committed_native_target_not_reserved")
            head = self._head(db, b)
            if row[5] == "current" and head[1] == operation:
                return {"operation": operation, "phase": "current", "idempotent": True}
            if row[5] != "reserved" or head[1] != row[6]:
                raise ValueError("native_generation_order_changed")
            db.execute("DELETE FROM native_identity_claims WHERE owner=? AND operation=?", (b["instance_id"], head[1]))
            db.execute("UPDATE native_identity_generations SET phase='retired' WHERE owner=? AND operation=?", (b["instance_id"], head[1]))
            db.execute("UPDATE native_identity_generations SET phase='current',proof=? WHERE owner=? AND operation=?", (self._raw(proof).decode(), b["instance_id"], operation))
            db.execute("UPDATE native_identity_heads SET operation=? WHERE owner=?", (operation, b["instance_id"]))
            # The exact committed readback is already authenticated by the
            # controller. Record that evidence without inventing a new capture
            # time or qualifying it for a different membership epoch.
            db.execute("UPDATE native_identity_observations SET binding=?,values_blob=?,proof=? WHERE owner=?",
                (self._raw(b).decode(), self.storage.vault.encrypt(self._raw(v)), self._raw(proof).decode(), b['instance_id']))
        return {"operation": operation, "phase": "current", "idempotent": False}

    def ready(self):
        with self.storage.connection() as db:
            db.execute('BEGIN')
            present = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_identity_inventory'").fetchone()
            if not present:
                return False
            try:
                return self._ready(db)
            except (ValueError, TypeError, KeyError):
                return False

    def record_observation(self, binding, values, proof, *, captured_at):
        """Reconcile membership from actual new SSH observations, never cache age.

        A cohort change needs a new, monotonically later observation from each
        active owner. Re-polling the same old private proof cannot enroll it.
        """
        b = self._binding(binding); v = native_identity_values(values)
        self._proof(proof, "native_readback")
        if type(captured_at) not in (int, float) or not math.isfinite(captured_at) or captured_at <= 0:
            raise ValueError('fresh_native_observation_required')
        with self._transaction() as db:
            self._current(db, b)
            previous = db.execute("SELECT binding,proof,captured_at,membership_key,values_blob FROM native_identity_observations WHERE owner=?", (b['instance_id'],)).fetchone()
            if previous is not None and (captured_at < previous[2] or captured_at == previous[2] and
                    (previous[0] != self._raw(b).decode() or previous[1] != self._raw(proof).decode()
                     or json.loads(self.storage.vault.decrypt(previous[4])) != v)):
                try:
                    ready = self._ready(db)
                except (ValueError, TypeError, KeyError):
                    ready = False
                return {'ready': ready, 'ignored_stale': True}
            try:
                membership = hashlib.sha256(self._active_cohort(db).encode()).hexdigest()
            except (ValueError, TypeError, KeyError):
                membership = ''
            mark = membership if previous is None or captured_at > previous[2] else previous[3]
            db.execute("INSERT INTO native_identity_observations VALUES(?,?,?,?,?,?) ON CONFLICT(owner) DO UPDATE SET binding=excluded.binding,values_blob=excluded.values_blob,proof=excluded.proof,captured_at=excluded.captured_at,membership_key=excluded.membership_key",
                (b['instance_id'], self._raw(b).decode(), self.storage.vault.encrypt(self._raw(v)), self._raw(proof).decode(), captured_at, mark))
            db.execute('SAVEPOINT membership_update')
            try:
                ready = self._reconcile_membership(db)
            except (ValueError, TypeError, KeyError):
                # Preserve the fresh evidence; never partially move claims or
                # let an unrelated enrollment failure block exact finalization.
                db.execute('ROLLBACK TO membership_update')
                ready = False
            finally:
                db.execute('RELEASE membership_update')
            return {'ready': ready}

    def status(self, binding, operation, *, include_reserved_values=False):
        """Read-only reconciliation; never creates tables or releases claims.

        Returning the reserved native values is for an authenticated owning
        host's crash recovery only, not a public panel response. Its caller
        must separately prove that no different native journal was prepared.
        """
        b = self._binding(binding)
        with self.storage.connection() as db:
            db.execute("BEGIN")
            exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_identity_generations'").fetchone()
            if not exists:
                return {"operation": operation, "phase": "absent"}
            row = db.execute("SELECT * FROM native_identity_generations WHERE owner=? AND operation=?", (b["instance_id"], operation)).fetchone()
            if row is None:
                return {"operation": operation, "phase": "absent"}
            if row[2] != self._raw(b).decode():
                raise ValueError("reserved_native_binding_changed")
            result = {"operation": operation, "phase": row[5], "value_sha256": row[4]}
            if include_reserved_values:
                if row[5] != "reserved":
                    raise ValueError("only_reserved_target_can_be_recovered")
                self._current(db, b)
                if self._head(db, b)[1] != row[6]:
                    raise ValueError("native_generation_order_changed")
                result["reserved_values"] = json.loads(self.storage.vault.decrypt(row[3]))
            return result


class DeviceProfiles:
    def __init__(self, storage, on_policy_saved=None):
        self.storage = storage
        self.on_policy_saved = on_policy_saved

    @staticmethod
    def _identity(data):
        if not isinstance(data, dict):
            raise InputError("Provide a device profile request")
        return (integer(data.get("host_id"), "host id", 1, 2 ** 31 - 1),
                integer(data.get("device_id"), "device id", 1, 2 ** 31 - 1))

    def _binding_current(self, row):
        host = self.storage.get_host(row["host_id"])
        if host is None:
            return False
        return any(device.get("id") == row["device_id"]
                   and device.get("instance_id") == row["instance_id"]
                   and device.get("resource_tag") == row["resource_tag"]
                   for device in host.get("devices", []))

    def _bases(self):
        return [row for row in self.storage.device_profiles(include_profiles=True)
                if self._binding_current(row)]

    def _resources(self, row=None):
        value = dict(self.storage.provisioning_settings()["qa_resources"])
        display = (row or {}).get("runtime_display") or {}
        if display.get("physical_size"):
            value["physical_size"] = display["physical_size"]
        return value

    def _policy(self, bases):
        saved = self.storage.get_device_profile_policy()
        if saved is not None:
            return saved
        profiles = [row["base_profile"] for row in bases]
        value = default_policy(profiles or None, resource_config=self._resources(bases[0] if bases else None))
        if not profiles:
            return {"policy": {**value, "revision": 0}, "updated_at": None}
        value["revision"] = 1
        try:
            return self.storage.save_device_profile_policy(value, 0)
        except ValueError as error:
            if str(error) != "profile_policy_revision_conflict":
                raise
            return self.storage.get_device_profile_policy()

    def list(self, data=None):
        rows = self.storage.device_profiles()
        result = []
        for row in rows:
            result.append({**row, "binding_current": self._binding_current(row)})
        policy = self._policy(self._bases())["policy"]
        return {"devices": result, "policy_revision": policy["revision"]}

    def get(self, data):
        host_id, device_id = self._identity(data)
        row = self.storage.device_profile(host_id, device_id)
        if row is None:
            raise InputError("The original native JSON has not been captured for this device", 404)
        row["binding_current"] = self._binding_current(row)
        return {"device": row}

    def policy_get(self, data=None):
        bases = self._bases()
        saved = self._policy(bases)
        sample = bases[0] if bases else None
        migration = None
        migrate = getattr(profile_engine, "migrate_policy", None)
        if bases and migrate is not None:
            resources = self._resources(sample)
            if resources.get("enabled") and resources.get("scale") is not None and not resources.get("physical_size"):
                # Migration fills newly added identity/CPU/RAM choices only;
                # existing display choices are preserved without guessing size.
                resources = None
            candidate = migrate(saved["policy"], [row["base_profile"] for row in bases],
                                resource_config=resources)
            if candidate.get("fields") != saved["policy"].get("fields"):
                migration = candidate
        return {**saved, "catalog": field_catalog(sample["base_profile"] if sample else None),
                "base_device": ({key: sample[key] for key in ("host_id", "device_id", "base_sha256")}
                                if sample else None),
                "bases_count": len(bases), "versions": self.storage.device_profile_policy_versions(),
                "migration": migration}

    def policy_set(self, data):
        if not isinstance(data, dict) or set(data) - {"policy", "expected_revision"}:
            raise InputError("Provide the profile policy and its expected revision")
        if not isinstance(data.get("policy"), dict):
            raise InputError("Provide a profile policy object")
        expected = integer(data.get("expected_revision"), "expected revision", 0, 2 ** 31 - 1)
        bases = self._bases()
        if not bases:
            raise InputError("Capture an original native device JSON before configuring its profile")
        saved = self._policy(bases)
        if expected != saved["policy"]["revision"]:
            raise InputError("The profile policy changed in another session. Reload before saving.", 409)
        candidate = copy.deepcopy(data["policy"])
        candidate["revision"] = expected + 1
        try:
            value = validate_policy(candidate, [row["base_profile"] for row in bases],
                                    previous=saved["policy"])
            from qa_fresh6a import is_bluejay, validate_policy_contract
            for row in bases:
                if is_bluejay(row["base_profile"]):
                    validate_policy_contract(value, row["base_profile"])
            self.storage.save_device_profile_policy(value, expected)
        except ValueError as error:
            if str(error) == "profile_policy_revision_conflict":
                raise InputError("The profile policy changed in another session. Reload before saving.", 409) from error
            raise InputError(str(error)) from error
        result = self.policy_get()
        if self.on_policy_saved is not None:
            try:
                result["distribution"] = self.on_policy_saved(value)
            except Exception:
                # The durable policy save succeeded. Do not make a retry with
                # the old revision appear to be the right way to save again.
                result["distribution"] = {"status": "failed",
                                          "error": "The policy was saved, but its distribution job could not be queued"}
        return result

    def preview(self, data):
        if not isinstance(data, dict) or set(data) - {"host_id", "device_id", "policy"}:
            raise InputError("Provide the device whose profile should be previewed")
        row = self.get(data)["device"]
        if not row["binding_current"]:
            raise InputError("The recorded profile belongs to an older device binding; capture the current device", 409)
        bases = self._bases()
        saved = self._policy(bases)["policy"]
        try:
            resources = self._resources(row)
            display = row.get("runtime_display") or {}
            size, density = display.get("size"), display.get("density")
            previous = None
            if (isinstance(size, list) and len(size) == 2
                    and all(type(value) is int and value > 0 for value in size)
                    and type(density) is int and density > 0):
                previous = copy.deepcopy(row["current_profile"])
                previous["display"].update(width=size[0], height=size[1], densityDpi=density)
                observed_fps = display.get("fps")
                if not (type(observed_fps) is int and observed_fps > 0):
                    observed_fps = (previous["display"].get("defaultRefreshRateHz")
                                    if row.get("apply_status") in {"applied", "partial"} else resources.get("fps"))
                if type(observed_fps) is int and observed_fps > 0:
                    peak_fps = previous["display"].get("peakRefreshRateHz")
                    if not (type(peak_fps) in (int, float) and peak_fps > 0):
                        peak_fps = observed_fps
                    previous["display"].update(defaultRefreshRateHz=observed_fps,
                                               peakRefreshRateHz=max(observed_fps, peak_fps))
                for axis, value in zip(("x", "y"), size):
                    previous["input"][axis] = {"minimum": 0, "maximum": value - 1}
            policy = validate_policy(data.get("policy", saved),
                                     [item["base_profile"] for item in bases], previous=saved)
            result = generate_profile(row["base_profile"], policy,
                                      "panel-preview-" + secrets.token_hex(16),
                                      previous=previous, resource_config=resources)
            from qa_fresh6a import is_bluejay
            if is_bluejay(row["base_profile"]):
                model_consistent_profile(result["profile"], row["base_profile"])
        except ValueError as error:
            raise InputError(str(error)) from error
        return {"preview": result, "host_id": row["host_id"], "device_id": row["device_id"],
                "applied": False, "live_identity_uniqueness_verified": False,
                "message": "Preview only; native GEN owns actual IDs and the device was not changed"}
