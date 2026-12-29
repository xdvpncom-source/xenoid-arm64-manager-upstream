"""Private local inventory and job history."""

import json
import hashlib
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet

from qa_resources import DEFAULT_QA_RESOURCES, validate_qa_resources
from proxy_routing import DEFAULT_PROXY_ROUTING, validate_proxy_routing
from qa_graphics import DEFAULT_QA_GRAPHICS, validate_qa_graphics
from proxy_defaults import validate_default, public_default


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Storage:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        permissions = self.directory.stat()
        if self.directory.is_symlink() or permissions.st_uid != os.getuid() or permissions.st_mode & 0o077:
            raise RuntimeError("FLEET_CONTROL_DATA must be a private directory owned by the service user")
        self.key = self._key()
        self.vault = Fernet(self.key)
        self.path = self.directory / "fleet.sqlite3"
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS hosts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    username TEXT NOT NULL,
                    password BLOB NOT NULL,
                    identity BLOB,
                    host_key_fingerprint TEXT,
                    state TEXT NOT NULL DEFAULT 'pending',
                    installed INTEGER,
                    install_retry INTEGER NOT NULL DEFAULT 0,
                    devices TEXT NOT NULL DEFAULT '[]',
                    last_error TEXT,
                    last_checked TEXT,
                    details TEXT NOT NULL DEFAULT '{}',
                    UNIQUE(hostname, port)
                );
                CREATE TABLE IF NOT EXISTS jobs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    host_ids TEXT NOT NULL,
                    host_results TEXT NOT NULL DEFAULT '{}',
                    output TEXT NOT NULL DEFAULT '',
                    error TEXT,
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT
                );
                CREATE TABLE IF NOT EXISTS loops (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    commands BLOB NOT NULL,
                    repeat_count INTEGER NOT NULL,
                    interval_seconds INTEGER NOT NULL,
                    stop_on_error INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS apks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    blob TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    percent INTEGER NOT NULL DEFAULT 0,
                    job_id INTEGER,
                    selected_count INTEGER NOT NULL DEFAULT 0,
                    total_count INTEGER NOT NULL DEFAULT 0,
                    targets TEXT NOT NULL DEFAULT '[]'
                );
                CREATE TABLE IF NOT EXISTS device_apk_bindings (
                    host_id INTEGER NOT NULL, device_id INTEGER NOT NULL,
                    instance_id TEXT NOT NULL, resource_tag TEXT NOT NULL,
                    apk_id INTEGER NOT NULL, install_job_id INTEGER NOT NULL,
                    PRIMARY KEY(host_id,device_id)
                );
                CREATE TABLE IF NOT EXISTS provisioning_settings (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    auto_install_chrome INTEGER NOT NULL CHECK(auto_install_chrome IN (0,1))
                );
                INSERT OR IGNORE INTO provisioning_settings(id,auto_install_chrome) VALUES(1,0);
                CREATE TABLE IF NOT EXISTS proxy_default_settings (
                    id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL,
                    document BLOB
                );
                INSERT OR IGNORE INTO proxy_default_settings(id,revision,document) VALUES(1,0,NULL);
                CREATE TABLE IF NOT EXISTS device_profile_baselines (
                    host_id INTEGER NOT NULL,
                    device_id INTEGER NOT NULL,
                    instance_id TEXT NOT NULL,
                    resource_tag TEXT NOT NULL,
                    base_profile BLOB NOT NULL,
                    base_sha256 TEXT NOT NULL,
                    base_captured_at TEXT NOT NULL,
                    current_profile BLOB NOT NULL,
                    current_sha256 TEXT NOT NULL,
                    current_observed_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    runtime_display TEXT NOT NULL DEFAULT '{}',
                    apply_status TEXT,
                    apply_revision INTEGER,
                    apply_transaction TEXT,
                    apply_error TEXT,
                    PRIMARY KEY(host_id,device_id)
                );
                CREATE TABLE IF NOT EXISTS device_profile_policy (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    revision INTEGER NOT NULL,
                    document TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS device_profile_policy_versions (
                    revision INTEGER PRIMARY KEY,
                    document TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
            """)
            for table, column, definition in (
                ("apks", "selection_mode", "TEXT NOT NULL DEFAULT 'percent'"),
                ("hosts", "identity", "BLOB"),
                ("hosts", "install_retry", "INTEGER NOT NULL DEFAULT 0"),
                ("jobs", "cancel_requested", "INTEGER NOT NULL DEFAULT 0"),
                ("jobs", "host_results", "TEXT NOT NULL DEFAULT '{}'"),
                ("provisioning_settings", "qa_resources", "TEXT NOT NULL DEFAULT '" +
                 json.dumps(DEFAULT_QA_RESOURCES, separators=(",", ":")) + "'"),
                ("provisioning_settings", "proxy_routing", "TEXT NOT NULL DEFAULT '" +
                 json.dumps(DEFAULT_PROXY_ROUTING, separators=(",", ":")) + "'"),
                ("provisioning_settings", "qa_graphics", "TEXT NOT NULL DEFAULT '" +
                 json.dumps(DEFAULT_QA_GRAPHICS, separators=(",", ":")) + "'"),
                ("device_profile_baselines", "runtime_display", "TEXT NOT NULL DEFAULT '{}'"),
                ("device_profile_baselines", "apply_audit", "BLOB"),
                ("device_profile_baselines", "apply_audit_sha256", "TEXT"),
                ("device_profile_baselines", "apply_audit_summary", "TEXT NOT NULL DEFAULT '{}'"),
            ):
                if column not in {entry["name"] for entry in db.execute(f"PRAGMA table_info({table})")}:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
                    if column == "install_retry":
                        db.execute("UPDATE hosts SET install_retry=1 WHERE last_error LIKE ?",
                                   ("The published v0.1.4 installer exited with status %",))
            db.execute(
                "UPDATE jobs SET status='failed', error=?, finished_at=? WHERE status IN ('queued','running')",
                ("The panel restarted. Check the host before retrying an interrupted operation.", utc_now()),
            )

    def _key(self):
        key_path = self.directory / "secret.key"
        try:
            descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            descriptor = os.open(key_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as stream:
                if os.fstat(stream.fileno()).st_mode & 0o077:
                    raise RuntimeError("Panel secret.key must be private")
                return stream.read()
        with os.fdopen(descriptor, "wb") as stream:
            key = Fernet.generate_key()
            stream.write(key)
            stream.flush()
            os.fsync(stream.fileno())
        return key

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def provisioning_settings(self):
        with self.connection() as db:
            row = db.execute("SELECT auto_install_chrome,qa_resources,proxy_routing,qa_graphics FROM provisioning_settings WHERE id=1").fetchone()
        return {"auto_install_chrome": bool(row["auto_install_chrome"]),
                "qa_resources": validate_qa_resources(json.loads(row["qa_resources"])),
                "proxy_routing": validate_proxy_routing(json.loads(row["proxy_routing"])),
                "qa_graphics": validate_qa_graphics(json.loads(row["qa_graphics"])),
                "proxy_default": self.proxy_default()}

    def proxy_default(self, *, private=False):
        with self.connection() as db:
            row = db.execute("SELECT revision,document FROM proxy_default_settings WHERE id=1").fetchone()
        value = validate_default(json.loads(self.vault.decrypt(row["document"]))) if row["document"] is not None else None
        if private:
            return value
        return public_default(value, row["revision"])

    def save_proxy_default(self, document, expected_revision=None):
        if expected_revision is not None and (type(expected_revision) is not int or expected_revision < 0):
            raise ValueError("Invalid global proxy default revision")
        value = validate_default(document)
        protected = self.vault.encrypt(json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False).encode())
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT revision FROM proxy_default_settings WHERE id=1").fetchone()
            if expected_revision is not None and row["revision"] != expected_revision:
                raise ValueError("The global proxy default changed; refresh the panel and try again")
            db.execute("UPDATE proxy_default_settings SET revision=?,document=? WHERE id=1", (row["revision"] + 1, protected))
        return self.proxy_default()

    def update_provisioning_settings(self, auto_install_chrome=None, qa_resources=None, proxy_routing=None, qa_graphics=None):
        with self.connection() as db:
            if auto_install_chrome is not None:
                db.execute("UPDATE provisioning_settings SET auto_install_chrome=? WHERE id=1",
                           (int(auto_install_chrome),))
            if qa_resources is not None:
                row = db.execute("SELECT qa_resources FROM provisioning_settings WHERE id=1").fetchone()
                profile = validate_qa_resources(qa_resources, json.loads(row["qa_resources"]))
                db.execute("UPDATE provisioning_settings SET qa_resources=? WHERE id=1",
                           (json.dumps(profile, separators=(",", ":"), allow_nan=False),))
            if proxy_routing is not None:
                policy = validate_proxy_routing(proxy_routing)
                db.execute("UPDATE provisioning_settings SET proxy_routing=? WHERE id=1",
                           (json.dumps(policy, separators=(",", ":"), allow_nan=False),))
            if qa_graphics is not None:
                graphics = validate_qa_graphics(qa_graphics)
                db.execute("UPDATE provisioning_settings SET qa_graphics=? WHERE id=1",
                           (json.dumps(graphics, separators=(",", ":"), allow_nan=False),))
        return self.provisioning_settings()

    @staticmethod
    def _profile_document(profile):
        if not isinstance(profile, dict) or profile.get("schema") != "dev.xenoid.fingerprint/v1":
            raise ValueError("Expected the original Xenoid fingerprint profile JSON")
        encoded = json.dumps(profile, ensure_ascii=True, sort_keys=True,
                             separators=(",", ":"), allow_nan=False).encode("ascii")
        if not 0 < len(encoded) <= 256 * 1024:
            raise ValueError("The native profile exceeds its supported size")
        return encoded, hashlib.sha256(encoded).hexdigest()

    @staticmethod
    def _profile_audit_document(audit):
        if audit is None:
            return None, None, {}
        if (not isinstance(audit, dict) or audit.get("schema") != "dev.xenoid.profile-observation/v1"
                or not isinstance(audit.get("fields"), dict)):
            raise ValueError("Expected a native profile observation audit")
        statuses = {"applied", "partial", "unchanged", "mismatch", "unobservable", "verified_without_before"}
        counts = {}
        for path, row in audit["fields"].items():
            if (not isinstance(path, str) or not path or len(path) > 256 or not isinstance(row, dict)
                    or type(row.get("selected")) is not bool or not isinstance(row.get("status"), str)
                    or row["status"] not in statuses
                    or not isinstance(row.get("before"), dict) or not isinstance(row.get("observed"), dict)):
                raise ValueError("Invalid profile field observation")
            counts[row["status"]] = counts.get(row["status"], 0) + 1
        encoded = json.dumps(audit, ensure_ascii=True, sort_keys=True,
                             separators=(",", ":"), allow_nan=False).encode("ascii")
        if len(encoded) > 256 * 1024:
            raise ValueError("The profile observation audit exceeds its supported size")
        summary = {"schema": audit["schema"], "observed_at": audit.get("observed_at"),
                   "counts": counts, "scope": audit.get("scope", "")}
        if isinstance(audit.get("official_failure_counts"), dict):
            summary["official_failure_counts"] = {key: value for key, value in audit["official_failure_counts"].items()
                                                   if key in {"properties", "commands"} and type(value) is int and value >= 0}
        return encoded, hashlib.sha256(encoded).hexdigest(), summary

    def capture_device_profile(self, host_id, device_id, instance_id, resource_tag,
                               profile, captured_at=None, source="native", runtime_display=None):
        """Preserve the first native JSON for this exact logical-device binding."""
        if (type(host_id) is not int or host_id < 1 or type(device_id) is not int or device_id < 1
                or not isinstance(instance_id, str) or not instance_id
                or not isinstance(resource_tag, str) or not resource_tag):
            raise ValueError("A device profile requires its registered identity")
        encoded, digest = self._profile_document(profile)
        captured_at = captured_at or utc_now()
        protected = self.vault.encrypt(encoded)
        runtime_display = runtime_display or {}
        if not isinstance(runtime_display, dict):
            raise ValueError("Expected runtime display metadata")
        display_json = json.dumps(runtime_display, sort_keys=True, allow_nan=False)
        if len(display_json) > 8192:
            raise ValueError("Runtime display metadata is too large")
        with self.connection() as db:
            old = db.execute("SELECT instance_id,resource_tag,current_sha256 FROM device_profile_baselines "
                             "WHERE host_id=? AND device_id=?", (host_id, device_id)).fetchone()
            if old is None or old["instance_id"] != instance_id or old["resource_tag"] != resource_tag:
                db.execute("""INSERT OR REPLACE INTO device_profile_baselines
                    (host_id,device_id,instance_id,resource_tag,base_profile,base_sha256,base_captured_at,
                     current_profile,current_sha256,current_observed_at,source,runtime_display)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (host_id, device_id, instance_id, resource_tag, protected, digest, captured_at,
                     protected, digest, captured_at, str(source), display_json))
            else:
                changed = old["current_sha256"] != digest
                db.execute("""UPDATE device_profile_baselines SET current_profile=?,current_sha256=?,
                    current_observed_at=?,source=?,runtime_display=?,
                    apply_status=CASE WHEN ? THEN NULL ELSE apply_status END,
                    apply_revision=CASE WHEN ? THEN NULL ELSE apply_revision END,
                    apply_transaction=CASE WHEN ? THEN NULL ELSE apply_transaction END,
                    apply_error=CASE WHEN ? THEN NULL ELSE apply_error END,
                    apply_audit=CASE WHEN ? THEN NULL ELSE apply_audit END,
                    apply_audit_sha256=CASE WHEN ? THEN NULL ELSE apply_audit_sha256 END,
                    apply_audit_summary=CASE WHEN ? THEN '{}' ELSE apply_audit_summary END
                    WHERE host_id=? AND device_id=?""",
                    (protected, digest, captured_at, str(source), display_json,
                     changed, changed, changed, changed, changed, changed, changed, host_id, device_id))
        return self.device_profile(host_id, device_id)

    def _public_device_profile(self, row, include_profiles=False, include_audit=False):
        item = dict(row)
        for name in ("base_profile", "current_profile"):
            protected = item.pop(name)
            if include_profiles:
                item[name] = json.loads(self.vault.decrypt(protected))
        item["runtime_display"] = json.loads(item["runtime_display"])
        audit = item.pop("apply_audit", None)
        item["audit_sha256"] = item.pop("apply_audit_sha256", None)
        item["audit_summary"] = json.loads(item.pop("apply_audit_summary", "{}"))
        if include_audit:
            item["field_audit"] = json.loads(self.vault.decrypt(audit)) if audit is not None else None
        return item

    def device_profiles(self, include_profiles=False):
        with self.connection() as db:
            # Ignore a stale baseline after the server has been removed.
            rows = db.execute("SELECT p.* FROM device_profile_baselines p JOIN hosts h ON h.id=p.host_id "
                              "ORDER BY p.host_id,p.device_id").fetchall()
        return [self._public_device_profile(row, include_profiles) for row in rows]

    def device_profile(self, host_id, device_id, include_profiles=True):
        with self.connection() as db:
            row = db.execute("SELECT p.* FROM device_profile_baselines p JOIN hosts h ON h.id=p.host_id "
                             "WHERE p.host_id=? AND p.device_id=?", (host_id, device_id)).fetchone()
        return self._public_device_profile(row, include_profiles, include_audit=include_profiles) if row is not None else None

    def record_device_profile_application(self, host_id, device_id, instance_id, resource_tag,
                                          revision, transaction, status, profile=None, error=None,
                                          observed_at=None, runtime_display=None, field_audit=None,
                                          application_status=None, audit_sha256=None):
        """Accept a worker result only for the binding whose baseline was captured."""
        if application_status is not None:
            if status not in {"applied", "partial"} or application_status not in {"applied", "partial"}:
                raise ValueError("Invalid profile application outcome")
            status = application_status
        if status not in {"pending", "applied", "partial", "failed"}:
            raise ValueError("Unknown profile application status")
        encoded = digest = None
        if profile is not None:
            encoded, digest = self._profile_document(profile)
        if status in {"applied", "partial"} and encoded is None:
            raise ValueError("An applied profile requires its verified JSON")
        audit, audit_digest, audit_summary = self._profile_audit_document(field_audit)
        if audit_sha256 is not None and audit_sha256 != audit_digest:
            raise ValueError("The profile observation hash does not match")
        with self.connection() as db:
            old = db.execute("SELECT instance_id,resource_tag FROM device_profile_baselines "
                             "WHERE host_id=? AND device_id=?", (host_id, device_id)).fetchone()
            if old is None or old["instance_id"] != instance_id or old["resource_tag"] != resource_tag:
                raise ValueError("The profile result belongs to a different device binding")
            values = [status, revision, transaction, None if error is None else str(error)[:2000],
                      self.vault.encrypt(audit) if audit is not None else None, audit_digest,
                      json.dumps(audit_summary, ensure_ascii=True, separators=(",", ":"))]
            suffix = ""
            if status in {"applied", "partial"}:
                suffix = ",current_profile=?,current_sha256=?,current_observed_at=?"
                values.extend((self.vault.encrypt(encoded), digest, observed_at or utc_now()))
                if runtime_display is not None:
                    if not isinstance(runtime_display, dict):
                        raise ValueError("Expected runtime display metadata")
                    display_json = json.dumps(runtime_display, sort_keys=True, allow_nan=False)
                    if len(display_json) > 8192:
                        raise ValueError("Runtime display metadata is too large")
                    suffix += ",runtime_display=?"
                    values.append(display_json)
            values.extend((host_id, device_id))
            db.execute("UPDATE device_profile_baselines SET apply_status=?,apply_revision=?,"
                       "apply_transaction=?,apply_error=?,apply_audit=?,apply_audit_sha256=?,apply_audit_summary=?"
                       + suffix + " WHERE host_id=? AND device_id=?", values)

    def get_device_profile_policy(self):
        with self.connection() as db:
            row = db.execute("SELECT document,updated_at FROM device_profile_policy WHERE id=1").fetchone()
        if row is None:
            return None
        return {"policy": json.loads(row["document"]), "updated_at": row["updated_at"]}

    def save_device_profile_policy(self, policy, expected_revision):
        """Compare-and-swap prevents one browser replacing another administrator's edit."""
        if not isinstance(policy, dict):
            raise ValueError("Expected a profile policy object")
        encoded = json.dumps(policy, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        if len(encoded.encode("ascii")) > 192 * 1024:
            raise ValueError("The profile policy is too large")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT revision FROM device_profile_policy WHERE id=1").fetchone()
            current = row["revision"] if row is not None else 0
            if type(expected_revision) is not int or expected_revision != current:
                raise ValueError("profile_policy_revision_conflict")
            revision = current + 1
            if policy.get("revision") != revision:
                raise ValueError("The profile revision must increase by one")
            now = utc_now()
            db.execute("INSERT OR REPLACE INTO device_profile_policy(id,revision,document,updated_at) "
                       "VALUES(1,?,?,?)", (revision, encoded, now))
            db.execute("INSERT INTO device_profile_policy_versions(revision,document,created_at) "
                       "VALUES(?,?,?)", (revision, encoded, now))
        return self.get_device_profile_policy()

    def device_profile_policy_versions(self):
        with self.connection() as db:
            rows = db.execute("SELECT revision,created_at FROM device_profile_policy_versions "
                              "ORDER BY revision DESC").fetchall()
        return [dict(row) for row in rows]

    def hosts(self):
        with self.connection() as db:
            rows = db.execute("SELECT * FROM hosts ORDER BY id").fetchall()
            bindings = self._device_bindings(db)
        return [self.public_host(row, bindings) for row in rows]

    @staticmethod
    def _device_bindings(db, host_id=None):
        sql = """SELECT b.host_id,b.device_id,b.instance_id,b.resource_tag,a.id,a.sha256,a.name
                 FROM device_apk_bindings b JOIN apks a ON a.id=b.apk_id"""
        rows = db.execute(sql if host_id is None else sql + " WHERE b.host_id=?", () if host_id is None else (host_id,))
        return {(row["host_id"], row["device_id"], row["instance_id"], row["resource_tag"]):
                {"id": row["id"], "sha256": row["sha256"], "name": row["name"]} for row in rows}

    @staticmethod
    def public_host(row, bindings=None):
        host = dict(row)
        host.pop("password")
        host["auth_method"] = "private_key" if host.pop("identity") is not None else "password"
        host["devices"] = json.loads(host["devices"])
        for device in host["devices"]:
            identity = (host["id"], device["id"], device.get("instance_id"), device.get("resource_tag"))
            device["assigned_apk"] = (bindings or {}).get(identity)
        host["details"] = json.loads(host["details"])
        if host["installed"] is not None:
            host["installed"] = bool(host["installed"])
        host["install_retry"] = bool(host["install_retry"])
        return host

    def get_host(self, host_id, private=False):
        with self.connection() as db:
            row = db.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
            bindings = self._device_bindings(db, host_id)
        if row is None:
            return None
        host = self.public_host(row, bindings)
        if private:
            if row["identity"] is not None:
                identity = json.loads(self.vault.decrypt(row["identity"]))
                host.update(password=None, identity=identity["key"], identity_passphrase=identity.get("passphrase"))
            else:
                host.update(password=self.vault.decrypt(row["password"]).decode(), identity=None, identity_passphrase=None)
        return host

    def credential_columns(self, host):
        password = self.vault.encrypt((host.get("password") or "").encode())
        key = host.get("identity")
        if key is None:
            return password, None
        identity = {"key": key, "passphrase": host.get("identity_passphrase")}
        return password, self.vault.encrypt(json.dumps(identity).encode())

    def put_host(self, host):
        protected, identity = self.credential_columns(host)
        with self.connection() as db:
            cursor = db.execute(
                "INSERT INTO hosts(name,hostname,port,username,password,identity,host_key_fingerprint) VALUES(?,?,?,?,?,?,?)",
                (host["name"], host["hostname"], host["port"], host["username"], protected,
                 identity, host["host_key_fingerprint"]),
            )
            return cursor.lastrowid

    def pin_host(self, host_id, fingerprint):
        with self.connection() as db:
            cursor = db.execute(
                "UPDATE hosts SET host_key_fingerprint=? WHERE id=? AND (host_key_fingerprint IS NULL OR host_key_fingerprint=?)",
                (fingerprint, host_id, fingerprint),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("SSH host key changed or host registration was removed")

    def update_host(self, host_id, **values):
        for name in ("devices", "details"):
            if name in values:
                values[name] = json.dumps(values[name], ensure_ascii=False)
        columns = ", ".join(f"{name}=?" for name in values)
        with self.connection() as db:
            db.execute(f"UPDATE hosts SET {columns} WHERE id=?", (*values.values(), host_id))

    def edit_host(self, host_id, host):
        fields = dict(host)
        fields["password"], fields["identity"] = self.credential_columns(fields)
        fields.pop("identity_passphrase", None)
        self.update_host(host_id, **fields)

    def delete_host(self, host_id):
        with self.connection() as db:
            db.execute("DELETE FROM device_apk_bindings WHERE host_id=?", (host_id,))
            cursor = db.execute("DELETE FROM hosts WHERE id=?", (host_id,))
            return cursor.rowcount == 1

    def put_job(self, action, host_ids, apk_deployment=None):
        with self.connection() as db:
            cursor = db.execute(
                "INSERT INTO jobs(action,status,host_ids,created_at) VALUES(?, 'queued', ?, ?)",
                (action, json.dumps(host_ids), utc_now()),
            )
            job_id = cursor.lastrowid
            if apk_deployment is not None:
                self._store_apk_deployment(db, apk_deployment, job_id)
            return job_id

    @staticmethod
    def _public_job(row):
        job = dict(row)
        job["host_ids"] = json.loads(job["host_ids"])
        job["host_results"] = json.loads(job["host_results"])
        job["cancel_requested"] = bool(job["cancel_requested"])
        return job

    def get_job(self, job_id):
        with self.connection() as db:
            row = db.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        return self._public_job(row) if row is not None else None

    def jobs(self, active=False):
        with self.connection() as db:
            if active:
                query = "SELECT * FROM jobs WHERE status IN ('queued','running') ORDER BY id DESC"
            else:
                query = """
                    SELECT id,action,status,host_ids,host_results,error,cancel_requested,created_at,started_at,finished_at,
                    substr(output,-2048) AS output FROM jobs ORDER BY id DESC LIMIT 40
                """
            rows = db.execute(query).fetchall()
        return [self._public_job(row) for row in rows]

    def update_job(self, job_id, **values):
        if "host_results" in values:
            values["host_results"] = json.dumps(values["host_results"], ensure_ascii=False)
        columns = ", ".join(f"{name}=?" for name in values)
        with self.connection() as db:
            db.execute(f"UPDATE jobs SET {columns} WHERE id=?", (*values.values(), job_id))

    def put_loop(self, loop):
        protected = self.vault.encrypt(json.dumps(loop["commands"], ensure_ascii=False).encode())
        with self.connection() as db:
            cursor = db.execute(
                "INSERT INTO loops(name,commands,repeat_count,interval_seconds,stop_on_error,created_at) VALUES(?,?,?,?,?,?)",
                (loop["name"], protected, loop["repeat_count"], loop["interval_seconds"], loop["stop_on_error"], utc_now()),
            )
            return cursor.lastrowid

    def _public_loop(self, row):
        loop = dict(row)
        loop["commands"] = json.loads(self.vault.decrypt(loop["commands"]))
        loop["stop_on_error"] = bool(loop["stop_on_error"])
        return loop

    def get_loop(self, loop_id):
        with self.connection() as db:
            row = db.execute("SELECT * FROM loops WHERE id=?", (loop_id,)).fetchone()
        return self._public_loop(row) if row is not None else None

    def loops(self):
        with self.connection() as db:
            rows = db.execute("SELECT * FROM loops ORDER BY id DESC").fetchall()
        return [self._public_loop(row) for row in rows]

    def delete_loop(self, loop_id):
        with self.connection() as db:
            cursor = db.execute("DELETE FROM loops WHERE id=?", (loop_id,))
            return cursor.rowcount == 1

    def put_apk(self, name, size, sha256, blob):
        with self.connection() as db:
            cursor = db.execute("INSERT INTO apks(name,size,sha256,blob,created_at) VALUES(?,?,?,?,?)",
                                (name, size, sha256, blob, utc_now()))
            return cursor.lastrowid

    @staticmethod
    def _public_apk(row, private=False):
        apk = dict(row)
        if not private:
            apk.pop("blob")
        apk["targets"] = json.loads(apk["targets"])
        return apk

    def get_apk(self, apk_id, private=False):
        with self.connection() as db:
            row = db.execute("SELECT * FROM apks WHERE id=?", (apk_id,)).fetchone()
        return self._public_apk(row, private) if row is not None else None

    def apks(self):
        with self.connection() as db:
            rows = db.execute("SELECT * FROM apks ORDER BY id DESC").fetchall()
        return [self._public_apk(row) for row in rows]

    @staticmethod
    def _store_apk_deployment(db, deployment, job_id):
        db.execute("""UPDATE apks SET percent=?, selection_mode=?, job_id=?, selected_count=?, total_count=?,
                                     targets=? WHERE id=?""",
                   (deployment["percent"], deployment.get("selection_mode", "percent"), job_id,
                    deployment["selected_count"], deployment["total_count"],
                    json.dumps(deployment["targets"]), deployment["id"]))

    def installed_apk_binding(self, host_id, device_id):
        with self.connection() as db:
            row = db.execute("""SELECT b.*,a.sha256,a.size FROM device_apk_bindings b
                                JOIN apks a ON a.id=b.apk_id WHERE b.host_id=? AND b.device_id=?""",
                             (host_id, device_id)).fetchone()
        return dict(row) if row is not None else None

    def bind_installed_apk(self, host_id, device_id, identity, apk_id, job_id, *, previous_binding=...):
        """Keep the latest confirmed install. Device UUID and resource tag guard reuse of a numeric ID."""
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if previous_binding is not ...:
                current = db.execute("SELECT * FROM device_apk_bindings WHERE host_id=? AND device_id=?",
                                     (host_id, device_id)).fetchone()
                keys = ("host_id", "device_id", "instance_id", "resource_tag", "apk_id", "install_job_id")
                expected = None if previous_binding is None else {key: previous_binding[key] for key in keys}
                if (dict(current) if current is not None else None) != expected:
                    raise ValueError("APK binding changed during replacement")
            cursor = db.execute("""INSERT INTO device_apk_bindings(host_id,device_id,instance_id,resource_tag,apk_id,install_job_id)
                          VALUES(?,?,?,?,?,?) ON CONFLICT(host_id,device_id) DO UPDATE SET
                              instance_id=excluded.instance_id,resource_tag=excluded.resource_tag,
                              apk_id=excluded.apk_id,install_job_id=excluded.install_job_id
                          WHERE excluded.install_job_id > device_apk_bindings.install_job_id""",
                       (host_id, device_id, identity["instance_id"], identity["resource_tag"], apk_id, job_id))
            return cursor.rowcount == 1

    def set_apk_deployment(self, deployment):
        with self.connection() as db:
            self._store_apk_deployment(db, deployment, None)
