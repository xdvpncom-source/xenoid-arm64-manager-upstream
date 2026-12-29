"""Versioned device scripts, durable per-device assignments and merged event history."""

import ast
import hashlib
import json
import logging
import re
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from jobs import (INSTANCE_ID, MAX_DEVICE, RESOURCE_TAG, InputError, endpoint_supported,
                  identifiers, integer, text_field)
from remote import RemoteError
from shared_policy import SHARED_TIMING, shared_policy
from storage import utc_now
import official_start_readiness as readiness
from device_profile_transport import fetch_profiles

LOGGER = logging.getLogger(__name__)
TERMINAL = {"completed", "failed", "stopped"}
HOST_STATES = TERMINAL | {"queued", "running", "waiting"}
HELPER_PATH = "/opt/xenoid-fleet/panel-scripts/script_host.py"
SCRIPT_DIR = Path(__file__).resolve().parent
VPN_QA_MARKER = b"# xenoid-qa: v2-vpn-46"
APP_PACKAGE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
SHARED_SCRIPT_NAME = "Shared Device Script"
RUN_COLUMNS = """r.host_id,r.device_id,r.script_id,r.version,r.run_id,r.state,r.detail,r.iteration,
    r.repeat_count,r.initial_delay,r.interval,r.timeout,r.created_at,r.updated_at,r.assigned_apk,
    r.startup_container_id IS NOT NULL AND r.app_test IS NULL AND NOT r.shared_app AS read_only_window,
    r.app_test,r.shared_app,r.execution_options,
    h.name AS host_name,s.name AS script_name"""
SCHEMA = """
CREATE TABLE IF NOT EXISTS device_scripts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, version INTEGER NOT NULL,
    language TEXT NOT NULL, updated_at TEXT NOT NULL, archived INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS device_script_names ON device_scripts(name) WHERE archived=0;
CREATE TABLE IF NOT EXISTS device_script_versions (
    script_id INTEGER NOT NULL, version INTEGER NOT NULL, name TEXT NOT NULL, language TEXT NOT NULL,
    source BLOB NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(script_id,version));
CREATE TABLE IF NOT EXISTS device_script_startup (
    id INTEGER PRIMARY KEY CHECK(id=1), script_id INTEGER NOT NULL, version INTEGER NOT NULL,
    apk_id INTEGER, app_test TEXT, settings TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS device_script_shared (
    id INTEGER PRIMARY KEY CHECK(id=1), script_id INTEGER NOT NULL, version INTEGER NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), settings TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS device_script_startup_dispatch (
    dispatch_key TEXT PRIMARY KEY, dispatched_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS device_script_runs (
    run_id TEXT PRIMARY KEY, host_id INTEGER NOT NULL, device_id INTEGER NOT NULL, script_id INTEGER NOT NULL,
    version INTEGER NOT NULL, instance_id TEXT NOT NULL, resource_tag TEXT NOT NULL, is_current INTEGER NOT NULL,
    repeat_count INTEGER NOT NULL, initial_delay INTEGER NOT NULL, interval INTEGER NOT NULL, timeout INTEGER NOT NULL,
    desired TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', phase TEXT NOT NULL,
    cursor INTEGER NOT NULL DEFAULT 0, iteration INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    assigned_apk TEXT, qa_canary INTEGER NOT NULL DEFAULT 0, window_actions INTEGER NOT NULL DEFAULT 0,
    startup_container_id TEXT, identity_container_id TEXT, app_test TEXT, shared_app INTEGER NOT NULL DEFAULT 0,
    assigned_apk_size INTEGER, execution_options TEXT NOT NULL DEFAULT '{}');
CREATE UNIQUE INDEX IF NOT EXISTS device_script_current ON device_script_runs(host_id,device_id) WHERE is_current=1;
CREATE INDEX IF NOT EXISTS device_script_live ON device_script_runs(host_id,phase);
CREATE TABLE IF NOT EXISTS panel_start_readiness (
    run_id TEXT PRIMARY KEY REFERENCES device_script_runs(run_id) ON DELETE CASCADE,
    step TEXT NOT NULL, created INTEGER NOT NULL, next_check INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS device_script_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL, host_id INTEGER NOT NULL,
    device_id INTEGER NOT NULL, run_id TEXT NOT NULL, script_id INTEGER NOT NULL, version INTEGER NOT NULL,
    iteration INTEGER NOT NULL, level TEXT NOT NULL, message TEXT NOT NULL, seq INTEGER, UNIQUE(run_id,seq));
CREATE INDEX IF NOT EXISTS device_script_event_device ON device_script_events(host_id,device_id,id);
CREATE INDEX IF NOT EXISTS device_script_event_script ON device_script_events(script_id,id);
CREATE INDEX IF NOT EXISTS device_script_event_run ON device_script_events(run_id,id);
"""


class Rejected(RemoteError):
    """A remote helper explicitly rejected a request."""


def numeric(data, key):
    return integer(data.get(key), key, 1, MAX_DEVICE)


def targets(data):
    selection = data.get("targets")
    if not isinstance(selection, list) or not 1 <= len(selection) <= 100:
        raise InputError("Select at least one host and its device IDs")
    pairs = []
    hosts = set()
    for item in selection:
        if not isinstance(item, dict):
            raise InputError("Invalid script target")
        host = numeric(item, "host_id")
        devices = identifiers(item.get("device_ids"), "device_ids")
        if host in hosts or not devices:
            raise InputError("Select explicit device IDs once per host")
        hosts.add(host)
        pairs.extend((host, device) for device in devices)
    if len(pairs) > 1000:
        raise InputError("Select up to 1000 devices per operation")
    return pairs


def all_devices_requested(data):
    if "all" not in data:
        return False
    if data["all"] is not True or "targets" in data:
        raise InputError("Use all=true alone or provide explicit device targets")
    return True


def validated_source(data):
    language, source = data.get("language"), data.get("source")
    if language not in ("bash", "python"):
        raise InputError("Choose Python or Bash")
    try:
        raw = shared_policy("source", source=source, editing=True)
    except UnicodeError as error:
        raise InputError("Script must be valid UTF-8") from error
    except OverflowError as error:
        raise InputError(str(error), 413) from error
    except ValueError as error:
        raise InputError("Provide a nonempty script") from error
    command = ([sys.executable, "-I", "-S", "-c",
                "import sys; compile(sys.stdin.buffer.read(), '<script>', 'exec')"]
               if language == "python" else ["/bin/bash", "--noprofile", "--norc", "-n"])
    try:
        checked = subprocess.run(command, input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                 timeout=3, env={"PATH": "/usr/bin:/bin"})
    except subprocess.TimeoutExpired as error:
        raise InputError("Script syntax check timed out") from error
    if checked.returncode:
        raise InputError("Invalid script syntax: " + checked.stderr.decode(errors="replace").strip()[-650:])
    return language, raw


def nonnegative_integer(value, name):
    # SQLite stores these values as signed 64-bit integers; no application policy ceiling.
    if type(value) is not int or value < 0:
        raise InputError(f"{name} must be a nonnegative integer (0 means unlimited for count/timeout)")
    return value


def schedule(data, defaults=None):
    defaults = defaults or {"repeat_count": 1, "initial_delay": 0, "interval": 10, "timeout": 0}
    return {key: nonnegative_integer(data.get(key, defaults[key]), key)
            for key in ("repeat_count", "initial_delay", "interval", "timeout")}


SHARED_SETTINGS = {**SHARED_TIMING, "verify_apk": False, "android_user": None,
                   "package": None, "command_timeout": 0}


def execution_settings(data, defaults=None):
    defaults = {**SHARED_SETTINGS, **(defaults or {})}
    settings = schedule(data, defaults)
    settings["verify_apk"] = data.get("verify_apk", defaults["verify_apk"])
    if type(settings["verify_apk"]) is not bool:
        raise InputError("verify_apk must be true or false")
    user = data.get("android_user", defaults["android_user"])
    if user not in (None, "", "current") and (isinstance(user, bool) or not str(user).isdigit()):
        raise InputError("android_user must be an Android user ID or null for the current user")
    settings["android_user"] = None if user in (None, "", "current") else str(user)
    package = data.get("package", defaults["package"])
    if package not in (None, "") and (not isinstance(package, str) or not APP_PACKAGE.fullmatch(package)):
        raise InputError("package must be an Android package name or null")
    settings["package"] = package or None
    settings["command_timeout"] = nonnegative_integer(data.get("command_timeout", defaults["command_timeout"]),
                                                       "command_timeout")
    return settings


def source_settings(source):
    """Read an optional literal RUN_SETTINGS without executing script code."""
    if isinstance(source, bytes):
        source = source.decode()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if any(isinstance(target, ast.Name) and target.id == "RUN_SETTINGS" for target in targets):
            try:
                value = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                continue  # Dynamic settings can still be applied through device.configure_run().
            if not isinstance(value, dict):
                raise InputError("RUN_SETTINGS must be a dictionary")
            return value
    return {}


def startup_dispatch_key(host_id, device, revision, assigned, settings):
    facts = [host_id, device["id"], device["instance_id"], device["resource_tag"], device["container_id"],
             revision["script_id"], revision["version"], assigned, settings]
    return hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()


def event(db, row, level, message, iteration=0, timestamp=None, seq=None):
    db.execute("""INSERT OR IGNORE INTO device_script_events
        (time,host_id,device_id,run_id,script_id,version,iteration,level,message,seq) VALUES(?,?,?,?,?,?,?,?,?,?)""",
               (timestamp or utc_now(), row["host_id"], row["device_id"], row["run_id"],
                row["script_id"], row["version"], iteration, level, message[:4096], seq))


def conditions(data, prefix=""):
    fragments, values = [], []
    for key in ("host_id", "device_id", "script_id", "run_id"):
        if data.get(key) is not None:
            value = text_field(data[key], key, 80) if key == "run_id" else numeric(data, key)
            fragments.append(f"{prefix}{key}=?")
            values.append(value)
    return fragments, values


class DeviceScripts:
    def __init__(self, storage, pool, *, background=True):
        self.storage = storage
        self.pool = pool
        self.guard = threading.RLock()
        self.wake = threading.Event()
        self.staged = {}
        self.profile_retry = {}
        self.identity_due = {}
        self.identity_cursor = {}
        self.executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="device-scripts")
        self.dispatch = ThreadPoolExecutor(max_workers=12, thread_name_prefix="device-script-dispatch")
        with storage.connection() as db:
            db.executescript(SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            columns = {row[1] for row in db.execute("PRAGMA table_info(device_script_runs)")}
            if "iteration" not in columns:
                db.execute("ALTER TABLE device_script_runs ADD COLUMN iteration INTEGER NOT NULL DEFAULT 0")
            if "assigned_apk" not in columns:
                db.execute("ALTER TABLE device_script_runs ADD COLUMN assigned_apk TEXT")
            if "qa_canary" not in columns:
                db.execute("ALTER TABLE device_script_runs ADD COLUMN qa_canary INTEGER NOT NULL DEFAULT 0")
            if "window_actions" not in columns:
                db.execute("ALTER TABLE device_script_runs ADD COLUMN window_actions INTEGER NOT NULL DEFAULT 0")
            if "startup_container_id" not in columns:
                db.execute("ALTER TABLE device_script_runs ADD COLUMN startup_container_id TEXT")
            if "identity_container_id" not in columns:
                db.execute("ALTER TABLE device_script_runs ADD COLUMN identity_container_id TEXT")
            if "app_test" not in columns:
                db.execute("ALTER TABLE device_script_runs ADD COLUMN app_test TEXT")
            if "shared_app" not in columns:
                db.execute("ALTER TABLE device_script_runs ADD COLUMN shared_app INTEGER NOT NULL DEFAULT 0")
            if "assigned_apk_size" not in columns:
                db.execute("ALTER TABLE device_script_runs ADD COLUMN assigned_apk_size INTEGER")
            startup_columns = {row[1] for row in db.execute("PRAGMA table_info(device_script_startup)")}
            if "apk_id" not in startup_columns:
                db.execute("ALTER TABLE device_script_startup ADD COLUMN apk_id INTEGER")
            if "app_test" not in startup_columns:
                db.execute("ALTER TABLE device_script_startup ADD COLUMN app_test TEXT")
            if "settings" not in startup_columns:
                db.execute("ALTER TABLE device_script_startup ADD COLUMN settings TEXT NOT NULL DEFAULT '{}'")
                startup = self._startup(db)
                if startup:
                    settings = execution_settings(source_settings(self.storage.vault.decrypt(startup["source"])))
                    for old in db.execute("SELECT * FROM device_script_runs WHERE startup_container_id IS NOT NULL AND shared_app=0").fetchall():
                        device = {"id": old["device_id"], "instance_id": old["instance_id"],
                                  "resource_tag": old["resource_tag"], "container_id": old["startup_container_id"]}
                        key = startup_dispatch_key(old["host_id"], device, old, old["assigned_apk"],
                                                   {"settings": settings, "app_test": old["app_test"]})
                        db.execute("INSERT OR IGNORE INTO device_script_startup_dispatch VALUES(?,?)", (key, utc_now()))
            db.execute("DROP INDEX IF EXISTS device_script_startup_run")
            # A completed run never prevents an administrator from rerunning the same revision.
            db.execute("DROP INDEX IF EXISTS device_script_startup_scope")
            if "execution_options" not in columns:
                db.execute("ALTER TABLE device_script_runs ADD COLUMN execution_options TEXT NOT NULL DEFAULT '{}'")
            shared_columns = {row[1] for row in db.execute("PRAGMA table_info(device_script_shared)")}
            if "settings" not in shared_columns:
                db.execute("ALTER TABLE device_script_shared ADD COLUMN settings TEXT NOT NULL DEFAULT '{}'")
                db.execute("UPDATE device_script_shared SET settings=?", (json.dumps(SHARED_SETTINGS),))
                # Seed only on upgrade: changing defaults must not restart existing devices.
                shared = self._shared(db)
                if shared:
                    settings = execution_settings(source_settings(self.storage.vault.decrypt(shared["source"])),
                                                  json.loads(shared["settings"]))
                    for old in db.execute("SELECT * FROM device_script_runs WHERE shared_app=1").fetchall():
                        device = {"id": old["device_id"], "instance_id": old["instance_id"],
                                  "resource_tag": old["resource_tag"], "container_id": old["startup_container_id"]}
                        key = startup_dispatch_key(old["host_id"], device, old, old["assigned_apk"], settings)
                        db.execute("INSERT OR IGNORE INTO device_script_startup_dispatch VALUES(?,?)", (key, utc_now()))
        self.background = background
        if background:
            threading.Thread(target=self._scheduler, name="device-script-sync", daemon=True).start()

    def list(self, data):
        with self.storage.connection() as db:
            rows = db.execute("""SELECT id,name,version,language,updated_at FROM device_scripts
                WHERE archived=0 ORDER BY id DESC""")
            return {"scripts": [dict(row) for row in rows]}

    def _version(self, db, data):
        key = numeric(data, "script_id")
        script = db.execute("SELECT * FROM device_scripts WHERE id=? AND archived=0", (key,)).fetchone()
        if script is None:
            raise InputError("Script was not found", 404)
        version = numeric(data, "version") if data.get("version") is not None else script["version"]
        row = db.execute("SELECT * FROM device_script_versions WHERE script_id=? AND version=?", (key, version)).fetchone()
        if row is None:
            raise InputError("Script version was not found", 404)
        return row

    def get(self, data):
        with self.storage.connection() as db:
            db.execute("BEGIN")
            row = self._version(db, data)
            versions = db.execute("SELECT version FROM device_script_versions WHERE script_id=? ORDER BY version DESC",
                                  (row["script_id"],))
            return {"script": {"id": row["script_id"], "name": row["name"], "version": row["version"],
                               "language": row["language"], "source": self.storage.vault.decrypt(row["source"]).decode(),
                               "updated_at": row["created_at"], "versions": [v[0] for v in versions]}}

    def save(self, data):
        name = text_field(data.get("name"), "script name", 128).strip()
        if name == SHARED_SCRIPT_NAME:
            raise InputError("Edit the shared script through the shared editor", 409)
        language, raw = validated_source(data)
        key = numeric(data, "script_id") if data.get("script_id") is not None else None
        base = numeric(data, "base_version") if data.get("base_version") is not None else None
        now = utc_now()
        with self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if key is not None and db.execute("SELECT 1 FROM device_script_shared WHERE script_id=?", (key,)).fetchone():
                raise InputError("Edit the shared script through the shared editor", 409)
            if db.execute("SELECT 1 FROM device_scripts WHERE name=? AND archived=0 AND id<>?",
                          (name, key or 0)).fetchone():
                raise InputError("A script with this name already exists", 409)
            if key is None:
                version = 1
                key = db.execute("INSERT INTO device_scripts(name,version,language,updated_at) VALUES(?,?,?,?)",
                                 (name, version, language, now)).lastrowid
            else:
                prev = self._version(db, {"script_id": key})
                if base is not None and base != prev["version"]:
                    raise InputError("Another revision was saved. Reload before editing.", 409)
                if name == prev["name"] and language == prev["language"] and self.storage.vault.decrypt(prev["source"]) == raw:
                    return self.get({"script_id": key, "version": prev["version"]})
                version = prev["version"] + 1
                db.execute("UPDATE device_scripts SET name=?,version=?,language=?,updated_at=? WHERE id=?",
                           (name, version, language, now, key))
            db.execute("INSERT INTO device_script_versions VALUES(?,?,?,?,?,?)",
                       (key, version, name, language, self.storage.vault.encrypt(raw), now))
        return self.get({"script_id": key, "version": version})

    @staticmethod
    def _shared(db):
        return db.execute("""SELECT p.script_id,p.version,p.enabled,p.settings,v.source
            FROM device_script_shared p
            JOIN device_script_versions v ON v.script_id=p.script_id AND v.version=p.version
            WHERE p.id=1""").fetchone()

    def _public_shared(self, row):
        if row is None:
            return {"shared": None}
        return {"shared": {
            "script_id": row["script_id"], "version": row["version"], "enabled": bool(row["enabled"]),
            "source": self.storage.vault.decrypt(row["source"]).decode(),
            "settings": {**SHARED_SETTINGS, **json.loads(row["settings"])},
            "effective_settings": execution_settings(source_settings(self.storage.vault.decrypt(row["source"])),
                                                      json.loads(row["settings"])),
        }}

    def get_shared(self, _):
        with self.storage.connection() as db:
            return self._public_shared(self._shared(db))

    def save_shared(self, data):
        if not {"source", "base_version"} <= set(data) or set(data) - {"source", "base_version", "settings"}:
            raise InputError("Provide the shared Python source, base version, and optional settings")
        if not isinstance(data.get("settings", {}), dict):
            raise InputError("Shared script settings must be an object")
        base_version = integer(data["base_version"], "base_version", 0, MAX_DEVICE - 1)
        language, raw = validated_source({"source": data["source"], "language": "python"})
        with self.guard, self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            previous = self._shared(db)
            if base_version != (previous["version"] if previous else 0):
                raise InputError("Another revision was saved. Reload before editing.", 409)
            previous_settings = json.loads(previous["settings"]) if previous else SHARED_SETTINGS
            settings = execution_settings(data.get("settings", {}), previous_settings)
            execution_settings(source_settings(raw), settings)  # Validate script overrides before committing.
            now = utc_now()
            version = base_version + 1
            if previous:
                key = previous["script_id"]
                db.execute("UPDATE device_scripts SET version=?,updated_at=? WHERE id=?", (version, now, key))
            else:
                if db.execute("SELECT 1 FROM device_scripts WHERE name=? AND archived=0",
                              (SHARED_SCRIPT_NAME,)).fetchone():
                    raise InputError("The shared script name is already in use", 409)
                key = db.execute("INSERT INTO device_scripts(name,version,language,updated_at) VALUES(?,?,?,?)",
                                 (SHARED_SCRIPT_NAME, version, language, now)).lastrowid
            db.execute("INSERT INTO device_script_versions VALUES(?,?,?,?,?,?)",
                       (key, version, SHARED_SCRIPT_NAME, language, self.storage.vault.encrypt(raw), now))
            db.execute("""INSERT INTO device_script_shared(id,script_id,version,enabled,settings) VALUES(1,?,?,1,?)
                ON CONFLICT(id) DO UPDATE SET version=excluded.version,enabled=1,settings=excluded.settings""",
                       (key, version, json.dumps(settings, sort_keys=True)))
            db.execute("DELETE FROM device_script_startup WHERE id=1")
            for row in db.execute("SELECT * FROM device_script_runs WHERE startup_container_id IS NOT NULL AND phase<>'done'").fetchall():
                self._request_stop(db, row)
            result = self._public_shared(self._shared(db))
        self.wake.set()
        return result

    def run_shared(self, data):
        """Explicitly queue the saved revision again; completed runs are never deduplicated."""
        allowed = {"base_version", "all", "targets", "settings", "restart_android"}
        manual_restart = data.get("restart_android", False)
        if type(manual_restart) is not bool:
            raise InputError("restart_android must be true or false")
        if "base_version" not in data or set(data) - allowed:
            raise InputError("Provide base_version and optional targets and settings")
        if not isinstance(data.get("settings", {}), dict):
            raise InputError("Shared script settings must be an object")
        numeric(data, "base_version")
        if "all" in data:
            all_devices_requested(data)
        selected = set(targets(data)) if "targets" in data else None
        assignments = []
        with self.guard, self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            revision = self._shared(db)
            if revision is None or revision["version"] != data["base_version"]:
                raise InputError("The shared script changed. Reload before running it.", 409)
            automatic_settings = execution_settings(source_settings(self.storage.vault.decrypt(revision["source"])),
                                                    json.loads(revision["settings"]))
            settings = execution_settings(data.get("settings", {}), json.loads(revision["settings"]))
            if selected is None:
                # A fleet-wide run explicitly enables automatic startup for the fleet.
                db.execute("UPDATE device_script_shared SET enabled=1,settings=? WHERE id=1",
                           (json.dumps(settings, sort_keys=True),))
                revision = self._shared(db)
            else:
                # Per-device runs must not enable or reconfigure automatic startup elsewhere.
                revision = {**dict(revision), "settings": json.dumps(settings, sort_keys=True)}
            for host in db.execute("SELECT id,devices FROM hosts ORDER BY id").fetchall():
                devices = [d for d in json.loads(host["devices"])
                           if selected is None or (host["id"], d["id"]) in selected]
                self._queue_shared(db, host["id"], devices, revision, explicit=True, assignments=assignments,
                                   automatic_settings=automatic_settings if selected is not None else None,
                                   manual_restart=manual_restart)
            if manual_restart:
                readiness.remember(db, assignments)
        self.wake.set()
        return {**self.get_shared({}), "assignments": assignments, "affected_count": len(assignments)}

    def stop_shared(self, data):
        if set(data) != {"base_version"}:
            raise InputError("Provide the shared script's current version")
        version = numeric(data, "base_version")
        with self.guard, self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            previous = self._shared(db)
            if previous is None or previous["version"] != version:
                raise InputError("The shared script changed. Reload before stopping it.", 409)
            db.execute("UPDATE device_script_shared SET enabled=0 WHERE id=1")
            db.execute("UPDATE device_script_runs SET desired='stop' WHERE is_current=1 AND shared_app=1 AND version=87 AND desired='run' AND phase='done' AND state IN ('failed','completed')")
            for row in db.execute("SELECT * FROM device_script_runs WHERE shared_app=1 AND phase<>'done'").fetchall():
                self._request_stop(db, row)
            result = self._public_shared(self._shared(db))
        self.wake.set()
        return result

    @staticmethod
    def _startup(db):
        return db.execute("""SELECT v.script_id,v.version,v.name,v.source,p.apk_id,p.app_test,p.settings,a.sha256,a.name AS apk_name
            FROM device_script_startup p
            JOIN device_script_versions v ON v.script_id=p.script_id AND v.version=p.version
            JOIN device_scripts s ON s.id=v.script_id AND s.archived=0
            LEFT JOIN apks a ON a.id=p.apk_id WHERE p.id=1""").fetchone()

    @staticmethod
    def _public_startup(row):
        if row is None:
            return None
        result = {key: row[key] for key in ("script_id", "version", "name")}
        result["settings"] = {**SHARED_SETTINGS, **json.loads(row["settings"])}
        if row["app_test"] is not None:
            result.update(apk_id=row["apk_id"], apk_name=row["apk_name"], **json.loads(row["app_test"]))
        return result

    def get_startup(self, _):
        with self.storage.connection() as db:
            row = self._startup(db)
        return {"startup": self._public_startup(row)}

    def set_startup(self, data):
        base = {"script_id", "version"}
        app_fields = {"apk_id", "package"}
        optional = {"allow_reset", "allow_permissions"}
        keys = set(data) - {"settings"}
        if keys and keys != base and not (base | app_fields <= keys <= base | app_fields | optional):
            raise InputError("Select a Python revision and, for app tests, an uploaded APK and package")
        if not isinstance(data.get("settings", {}), dict):
            raise InputError("Startup settings must be an object")
        with self.guard, self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if not data:
                db.execute("DELETE FROM device_script_startup WHERE id=1")
                return {"startup": None}
            shared = self._shared(db)
            if shared and shared["enabled"]:
                raise InputError("Stop the shared script before enabling a legacy startup policy", 409)
            numeric(data, "version")
            revision = self._version(db, data)
            if shared and revision["script_id"] == shared["script_id"]:
                raise InputError("Apply the shared script through the shared editor", 409)
            raw = self.storage.vault.decrypt(revision["source"])
            settings = execution_settings(data.get("settings", {}))
            execution_settings(source_settings(raw), settings)
            if revision["language"] != "python":
                raise InputError("Startup inspection requires a Python script")
            apk_id, app_test = None, None
            if "apk_id" in data:
                apk_id = numeric(data, "apk_id")
                package = data["package"]
                if not isinstance(package, str) or len(package) > 255 or not APP_PACKAGE.fullmatch(package):
                    raise InputError("Supply the Android package name of the uploaded test app")
                options = {key: data.get(key, False) for key in sorted(optional)}
                if any(type(value) is not bool for value in options.values()):
                    raise InputError("App test options must be true or false")
                apk = db.execute("SELECT sha256 FROM apks WHERE id=?", (apk_id,)).fetchone()
                if apk is None:
                    raise InputError("Uploaded test APK was not found", 404)
                app_test = json.dumps({"package": package, **options}, sort_keys=True)
            db.execute("""INSERT INTO device_script_startup(id,script_id,version,apk_id,app_test,settings) VALUES(1,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET script_id=excluded.script_id,version=excluded.version,
                                             apk_id=excluded.apk_id,app_test=excluded.app_test,settings=excluded.settings""",
                       (revision["script_id"], revision["version"], apk_id, app_test, json.dumps(settings, sort_keys=True)))
            return {"startup": self._public_startup(self._startup(db))}

    def queue_startup(self, host_id, devices):
        # Called only with the result of a fresh, ownership-checked inventory.
        with self.storage.connection() as db:
            if self._startup(db) is None and not db.execute(
                "SELECT 1 FROM device_script_shared WHERE enabled=1"
            ).fetchone():
                return 0
        with self.guard, self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            shared = self._shared(db)
            if shared is not None and shared["enabled"]:
                started = self._queue_shared(db, host_id, devices, shared)
            else:
                started = self._queue_legacy_startup(db, host_id, devices)
        if started:
            self.wake.set()
        return started

    @staticmethod
    def _eligible_runtime(device):
        try:
            shared_policy("runtime", device=device, supported_endpoint=endpoint_supported(device.get("adb")))
        except ValueError:
            return False
        return True

    def _queue_legacy_startup(self, db, host_id, devices):
        revision = self._startup(db)
        if revision is None:
            return 0
        started = 0
        app_test = revision["app_test"]
        settings = execution_settings(source_settings(self.storage.vault.decrypt(revision["source"])),
                                      json.loads(revision["settings"]))
        timing = schedule(settings)
        options = {key: value for key, value in settings.items() if key not in timing}
        assigned = (json.dumps({"id": revision["apk_id"], "sha256": revision["sha256"]}, sort_keys=True)
                    if revision["sha256"] else None)
        if settings["verify_apk"] and assigned is None:
            return 0
        for device in devices:
            if not self._eligible_runtime(device):
                continue
            container, instance, tag = (device[key] for key in ("container_id", "instance_id", "resource_tag"))
            if settings["verify_apk"] and assigned is not None and not db.execute("""SELECT 1 FROM device_apk_bindings
                    WHERE host_id=? AND device_id=? AND instance_id=? AND resource_tag=? AND apk_id=?""",
                    (host_id, device["id"], instance, tag, revision["apk_id"])).fetchone():
                continue
            dispatch_key = startup_dispatch_key(host_id, device, revision, assigned,
                                                {"settings": settings, "app_test": app_test})
            if db.execute("SELECT 1 FROM device_script_runs WHERE host_id=? AND device_id=? AND phase<>'done' LIMIT 1",
                          (host_id, device["id"])).fetchone():
                continue
            if db.execute("SELECT 1 FROM device_script_startup_dispatch WHERE dispatch_key=?", (dispatch_key,)).fetchone():
                continue
            db.execute("UPDATE device_script_runs SET is_current=0 WHERE host_id=? AND device_id=? AND is_current=1",
                       (host_id, device["id"]))
            self._queue_run(db, revision, host_id, device, timing, startup_container_id=container,
                            assigned=assigned, app_test=app_test, execution_options=options)
            db.execute("INSERT OR IGNORE INTO device_script_startup_dispatch VALUES(?,?)", (dispatch_key, utc_now()))
            started += 1
        return started

    def _queue_shared(self, db, host_id, devices, revision, *, explicit=False, assignments=None,
                      automatic_settings=None, manual_restart=False):
        started = 0
        settings = execution_settings(source_settings(self.storage.vault.decrypt(revision["source"])),
                                      json.loads(revision["settings"]))
        timing = schedule(settings)
        options = {key: value for key, value in settings.items() if key not in timing}
        for device in devices:
            if not self._eligible_runtime(device):
                continue
            container, instance, tag = (device[key] for key in ("container_id", "instance_id", "resource_tag"))
            target = (host_id, device["id"])
            apk = db.execute("""SELECT a.id,a.sha256,a.size FROM device_apk_bindings b JOIN apks a ON a.id=b.apk_id
                WHERE b.host_id=? AND b.device_id=? AND b.instance_id=? AND b.resource_tag=?""",
                             (*target, instance, tag)).fetchone()
            if settings["verify_apk"]:
                try:
                    shared_policy("assignment", apk=dict(apk) if apk is not None else None)
                except ValueError:
                    continue
            assigned = json.dumps({"id": apk["id"], "sha256": apk["sha256"]}, sort_keys=True) if apk else None
            dispatch_key = startup_dispatch_key(host_id, device, revision, assigned, settings)
            if explicit and automatic_settings is not None:
                # A targeted override also consumes this device's pending automatic dispatch,
                # otherwise the next inventory refresh would replace it with the global defaults.
                automatic_key = startup_dispatch_key(host_id, device, revision, assigned, automatic_settings)
                db.execute("INSERT OR IGNORE INTO device_script_startup_dispatch VALUES(?,?)",
                           (automatic_key, utc_now()))
            if not explicit and db.execute("SELECT 1 FROM device_script_startup_dispatch WHERE dispatch_key=?",
                                           (dispatch_key,)).fetchone():
                continue
            # A new request may queue behind a stopping run, but never launches alongside it.
            active = db.execute("""SELECT * FROM device_script_runs WHERE host_id=? AND device_id=?
                AND phase<>'done' ORDER BY rowid DESC LIMIT 1""", target).fetchone()
            if active:
                same = (active["shared_app"] and active["script_id"] == revision["script_id"]
                        and active["version"] == revision["version"] and active["assigned_apk"] == assigned
                        and active["execution_options"] == json.dumps(options, sort_keys=True)
                        and all(active[key] == value for key, value in timing.items()))
                if same and active["desired"] == "run" and (not manual_restart or
                        (active["phase"] == "new" and db.execute(
                            "SELECT 1 FROM panel_start_readiness WHERE run_id=?",
                            (active["run_id"],)).fetchone())):
                    continue
                self._request_stop(db, active)
            db.execute("UPDATE device_script_runs SET is_current=0 WHERE host_id=? AND device_id=? AND is_current=1", target)
            assignment = self._queue_run(db, revision, host_id, device, timing, startup_container_id=container,
                            assigned=assigned, shared_app=True, assigned_apk_size=apk["size"] if apk else None,
                            execution_options=options)
            db.execute("INSERT OR IGNORE INTO device_script_startup_dispatch VALUES(?,?)", (dispatch_key, utc_now()))
            if assignments is not None:
                assignments.append(assignment)
            started += 1
        return started

    def remove(self, data):
        key = numeric(data, "script_id")
        with self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM device_script_runs WHERE script_id=? AND phase<>'done'", (key,)).fetchone():
                raise InputError("Stop active assignments before removing the script", 409)
            if db.execute("SELECT 1 FROM device_script_startup WHERE script_id=?", (key,)).fetchone():
                raise InputError("Disable startup inspection before removing its script", 409)
            if db.execute("SELECT 1 FROM device_script_shared WHERE script_id=?", (key,)).fetchone():
                raise InputError("Stop or edit the shared script through the shared editor", 409)
            if not db.execute("UPDATE device_scripts SET archived=1 WHERE id=? AND archived=0", (key,)).rowcount:
                raise InputError("Script was not found", 404)
            return {"removed": True}

    def check_host_change(self, host_id):
        with self.storage.connection() as db:
            if db.execute("SELECT 1 FROM device_script_runs WHERE host_id=? AND phase<>'done'", (host_id,)).fetchone():
                raise InputError("Stop active device scripts before changing this host connection", 409)

    @staticmethod
    def _public_assignment(row):
        result = dict(row)
        if result["assigned_apk"] is not None:
            result["assigned_apk"] = json.loads(result["assigned_apk"])
        result["read_only_window"] = bool(result["read_only_window"])
        result["shared_app"] = bool(result["shared_app"])
        result["execution_options"] = json.loads(result["execution_options"])
        if result["app_test"] is not None:
            result["app_test"] = json.loads(result["app_test"])
        return result

    def _assignment(self, db, run_id):
        return self._public_assignment(db.execute(f"""SELECT {RUN_COLUMNS} FROM device_script_runs r
            JOIN hosts h ON h.id=r.host_id JOIN device_scripts s ON s.id=r.script_id WHERE r.run_id=?""",
                               (run_id,)).fetchone())

    def assignments(self, data):
        filters, values = conditions(data, "r.")
        with self.storage.connection() as db:
            rows = db.execute(f"""SELECT {RUN_COLUMNS} FROM device_script_runs r
                JOIN hosts h ON h.id=r.host_id JOIN device_scripts s ON s.id=r.script_id
                WHERE {' AND '.join(['r.is_current=1', *filters])} ORDER BY r.host_id,r.device_id""", values)
            return {"assignments": [self._public_assignment(row) for row in rows]}

    def _queue_run(self, db, revision, host_id, device, timing, *, assigned=None, qa_canary=False,
                   window_actions=False, startup_container_id=None, app_test=None, shared_app=False,
                   assigned_apk_size=None, execution_options=None):
        run_id = uuid.uuid4().hex
        now = utc_now()
        db.execute("""INSERT INTO device_script_runs(run_id,host_id,device_id,script_id,version,instance_id,
            resource_tag,is_current,repeat_count,initial_delay,interval,timeout,desired,state,phase,created_at,updated_at,
            assigned_apk,qa_canary,window_actions,startup_container_id,app_test,shared_app,assigned_apk_size,execution_options)
            VALUES(?,?,?,?,?,?,?,1,?,?,?,?,'run','queued','new',?,?,?,?,?,?,?,?,?,?)""",
                   (run_id, host_id, device["id"], revision["script_id"], revision["version"],
                    device["instance_id"], device["resource_tag"], timing["repeat_count"], timing["initial_delay"],
                    timing["interval"], timing["timeout"], now, now, assigned, qa_canary, window_actions,
                    startup_container_id, app_test, shared_app, assigned_apk_size,
                    json.dumps(execution_options or {}, sort_keys=True)))
        assignment = self._assignment(db, run_id)
        message = "Script queued"
        if shared_app:
            message = "Shared script queued for the installed app"
        elif startup_container_id:
            message = "Startup app test queued" if app_test else "Read-only startup inspection queued"
        event(db, assignment, "info", message)
        return assignment

    def start(self, data):
        fleet_wide = all_devices_requested(data)
        pairs = [] if fleet_wide else targets(data)
        assignments = []
        with self.guard, self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            revision = self._version(db, data)
            source = self.storage.vault.decrypt(revision["source"])
            panel_settings = {**schedule(data), **{key: data[key] for key in SHARED_SETTINGS if key in data}}
            settings = execution_settings(source_settings(source), panel_settings)
            timing = schedule(settings)
            options = {key: value for key, value in settings.items() if key not in timing}
            qa_canary = source.partition(b"\n")[0] == VPN_QA_MARKER
            host_devices = {}
            if fleet_wide:
                # Snapshot the entire inventory inside the same write transaction as the new runs.
                for host in db.execute("SELECT id,devices FROM hosts ORDER BY id"):
                    devices = json.loads(host["devices"])
                    by_id = {d["id"]: d for d in devices}
                    if len(devices) != len(by_id):
                        raise InputError(f"Host {host['id']} has duplicate device IDs. Refresh inventory.", 409)
                    host_devices[host["id"]] = by_id
                    pairs.extend((host["id"], device_id) for device_id in sorted(by_id))
                if not pairs:
                    raise InputError("The inventory contains no devices", 409)
            for host_id, device_id in pairs:
                if host_id not in host_devices:
                    host = db.execute("SELECT devices FROM hosts WHERE id=?", (host_id,)).fetchone()
                    if host is None:
                        raise InputError("Registered host was not found", 404)
                    host_devices[host_id] = {d["id"]: d for d in json.loads(host[0])}
                device = host_devices[host_id].get(device_id)
                if (not device or not INSTANCE_ID.fullmatch(device.get("instance_id") or "")
                        or not RESOURCE_TAG.fullmatch(device.get("resource_tag") or "")):
                    raise InputError(f"Host {host_id}, device {device_id} lacks a verified identity. Refresh inventory.", 409)
                binding = db.execute("""SELECT a.id,a.sha256,a.size FROM device_apk_bindings b JOIN apks a ON a.id=b.apk_id
                    WHERE host_id=? AND device_id=? AND instance_id=? AND resource_tag=?""",
                                     (host_id, device_id, device["instance_id"], device["resource_tag"])).fetchone()
                assigned = (json.dumps({"id": binding["id"], "sha256": binding["sha256"]}, sort_keys=True)
                            if binding is not None else None)
                assigned_apk_size = binding["size"] if binding is not None else None
                window_actions = False
                old = db.execute("""SELECT * FROM device_script_runs WHERE is_current=1
                                 AND host_id=? AND device_id=?""", (host_id, device_id)).fetchone()
                if old is not None:
                    if (old["phase"] != "done" and old["desired"] == "run"
                            and old["startup_container_id"] is None
                            and old["resource_tag"] == device["resource_tag"] and old["instance_id"] == device["instance_id"]
                            and old["assigned_apk"] == assigned and old["assigned_apk_size"] == assigned_apk_size
                            and old["window_actions"] == window_actions
                            and old["script_id"] == revision["script_id"] and old["version"] == revision["version"]
                            and old["execution_options"] == json.dumps(options, sort_keys=True)
                            and all(old[key] == value for key, value in timing.items())):
                        assignments.append(self._assignment(db, old["run_id"]))
                        continue
                    self._request_stop(db, old)
                    db.execute("UPDATE device_script_runs SET is_current=0 WHERE run_id=?", (old["run_id"],))
                assignments.append(self._queue_run(db, revision, host_id, device, timing, assigned=assigned,
                                                   qa_canary=qa_canary, window_actions=window_actions,
                                                   assigned_apk_size=assigned_apk_size, execution_options=options))
        self.wake.set()
        return {"assignments": assignments, "affected_count": len(assignments)}

    @staticmethod
    def _request_stop(db, row):
        if row["phase"] == "done" or row["desired"] == "stop":
            return
        never_sent = row["phase"] == "new"
        db.execute("""UPDATE device_script_runs SET desired='stop',state=?,phase=?,detail='',updated_at=?
            WHERE run_id=?""", ("stopped" if never_sent else "stopping", "done" if never_sent else row["phase"],
                                 utc_now(), row["run_id"]))
        event(db, row, "info", "Stopped before dispatch" if never_sent else "Stop requested")

    def stop(self, data):
        fleet_wide = all_devices_requested(data)
        pairs = [] if fleet_wide else targets(data)
        assignments = []
        with self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if fleet_wide:
                db.execute("UPDATE device_script_runs SET desired='stop' WHERE is_current=1 AND shared_app=1 AND version=87 AND desired='run' AND phase='done' AND state IN ('failed','completed')")
                pairs = db.execute("""SELECT host_id,device_id FROM device_script_runs WHERE is_current=1
                    AND phase<>'done' AND desired<>'stop' ORDER BY host_id,device_id""").fetchall()
            for host_id, device_id in pairs:
                row = db.execute("SELECT * FROM device_script_runs WHERE host_id=? AND device_id=? AND is_current=1",
                                 (host_id, device_id)).fetchone()
                if row is None:
                    raise InputError(f"No script is assigned to host {host_id}, device {device_id}", 404)
                db.execute("UPDATE device_script_runs SET desired='stop' WHERE is_current=1 AND shared_app=1 AND version=87 AND desired='run' AND phase='done' AND state IN ('failed','completed') AND run_id=?", (row["run_id"],))
                self._request_stop(db, row)
                assignments.append(self._assignment(db, row["run_id"]))
        self.wake.set()
        return {"assignments": assignments, "affected_count": len(assignments)}

    def logs(self, data):
        filters, values = conditions(data)
        limit = integer(data.get("limit", 100), "limit", 1, 500)
        after = data.get("after")
        if after is not None:
            filters.append("id>?")
            values.append(integer(after, "after", 0, MAX_DEVICE))
        clause = " WHERE " + " AND ".join(filters) if filters else ""
        with self.storage.connection() as db:
            rows = [dict(r) for r in db.execute(
                "SELECT id,time,host_id,device_id,script_id,version,run_id,iteration,level,message, "
                + "(SELECT name FROM device_script_versions v WHERE v.script_id=e.script_id AND v.version=e.version)"
                + " AS script_name FROM device_script_events e" + clause + " ORDER BY id " + ("DESC" if after is None else "ASC") + " LIMIT ?",
                (*values, limit))]
        if after is None:
            rows.reverse()
        return {"events": rows, "cursor": rows[-1]["id"] if rows else after or 0}

    def _prepare(self, host_id, ssh):
        saved = self.storage.get_device_profile_policy()
        policy = saved['policy'] if saved else None
        revision = policy['revision'] if policy else None
        staged = self.staged.get(host_id)
        if staged and staged[0] is ssh and staged[1] == revision:
            return
        files = {name: (SCRIPT_DIR / name).read_text(encoding="utf-8")
                 for name in ("qa_vpn_probe.py", "qa_lifecycle.py", "qa_input_ready.py", "qa_ui_reader.py", "qa_google_reset.py", "script_runtime.py", "shared_policy.py",
                              "script_host.py", "qa_device_profile.py", "qa_profile_runtime.py", "qa_ui_preferences.py", "qa_resource_runtime.py",
                              "qa_fresh6a.py", "qa_host_memory.py", "qa_control_routes.py", "identity_reservations.py", "qa_graphics.py", "default-bluejay-policy.json")}
        import upstream_panel
        files = upstream_panel.automation_files(ssh, files)
        from fresh_worker import stage
        stage(ssh, files, policy=policy)
        self.staged[host_id] = (ssh, revision)

    @staticmethod
    def _remote(ssh, args, body=None, *, timeout=45):
        result = ssh.root(["python3", HELPER_PATH, *args], stdin=None if body is None else json.dumps(body).encode(),
                          timeout=timeout, capture=2_000_000)
        if result.code < 0:
            raise RemoteError("SSH closed before confirming the remote script operation")
        if result.code:
            # A helper is trusted, but errors persisted here must be safe to display.
            try:
                detail = json.loads(result.stdout).get("error")
            except (ValueError, AttributeError):
                detail = None
            detail = detail if isinstance(detail, str) else result.stderr.decode(errors="replace").strip()
            raise Rejected((detail or f"Remote helper returned exit {result.code}")[:512])
        try:
            answer = json.loads(result.stdout)
            if not isinstance(answer, dict):
                raise ValueError
            return answer
        except ValueError as error:
            raise RemoteError("Remote script helper returned invalid JSON") from error

    def _scheduler(self):
        futures, due = {}, {}
        last_trim = 0
        while True:
            try:
                now = time.monotonic()
                if now - last_trim > 60:
                    with self.storage.connection() as db:
                        db.execute("""DELETE FROM device_script_events WHERE id <=
                            (SELECT max(id)-20000 FROM device_script_events)""")
                    last_trim = now
                with self.storage.connection() as db:
                    hosts = self._scheduled_hosts(db)
                for host_id in list(futures):
                    if futures[host_id].done():
                        retry_delay = futures.pop(host_id).result()
                        due[host_id] = now + retry_delay
                for host_id in hosts:
                    if host_id not in futures and now >= due.get(host_id, 0):
                        futures[host_id] = self.executor.submit(self._cycle, host_id)
                for host_id in set(due) - set(hosts) - set(futures):
                    del due[host_id]
            except Exception:
                LOGGER.exception("Device script reconciliation failed")
            self.wake.wait(0.65)
            self.wake.clear()

    def _mark_notice(self, db, row, detail):
        current = db.execute("SELECT detail,phase FROM device_script_runs WHERE run_id=?", (row["run_id"],)).fetchone()
        if current and current["phase"] != "done" and current["detail"] != detail:
            db.execute("UPDATE device_script_runs SET detail=?,updated_at=? WHERE run_id=?",
                       (detail, utc_now(), row["run_id"]))
            event(db, row, "warning", detail)

    @staticmethod
    def _scheduled_hosts(db):
        hosts = {row[0] for row in db.execute("SELECT DISTINCT host_id FROM device_script_runs WHERE phase<>'done'")}
        for host_id, raw in db.execute("SELECT id,devices FROM hosts"):
            try:
                devices = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if isinstance(devices, list) and any(isinstance(d, dict) and d.get("status") == "running" for d in devices):
                hosts.add(host_id)
        return sorted(hosts)

    def _inventory_identity_poll(self, host_id, ssh):
        from device_profiles import NativeIdentityLedger, native_identity_values
        from qa_fresh6a import defaults
        now = time.monotonic()
        if now < self.identity_due.get(host_id, 0):
            return
        ledger = NativeIdentityLedger(self.storage)
        delay = 60 if ledger.ready() else 5
        self.identity_due[host_id] = now + delay
        host = self.storage.get_host(host_id, private=True)
        devices = host.get("devices") if isinstance(host, dict) else None
        if not isinstance(devices, list):
            return
        active = sorted((d for d in devices if isinstance(d, dict) and d.get("status") == "running"), key=lambda d: d["id"])
        if not active:
            return
        offset = self.identity_cursor.get(host_id, 0) % len(active)
        self.identity_cursor[host_id] = offset + 1
        device = active[offset]
        binding = {"device_id": device["id"], **{k: device.get(k) for k in ("instance_id", "resource_tag", "container_id")}}
        nonce = uuid.uuid4().hex
        answer = self._remote(ssh, ["poll"], {"runs": [], "identity_targets": [{"binding": binding, "request_id": nonce}]}, timeout=90)
        results = answer.get("identity_observations")
        if answer.get("items") != [] or not isinstance(results, list) or len(results) != 1:
            raise RemoteError("Invalid native inventory observation response")
        result = results[0]
        if not isinstance(result, dict) or result.get("binding") != binding or result.get("request_id") != nonce:
            raise RemoteError("Native inventory observation owner mismatch")
        if result.get("status") in {"skipped", "unavailable"}:
            if set(result) != {"binding", "request_id", "status", "reason"}:
                raise RemoteError("Invalid skipped native inventory observation")
            return
        observation = result.get("observation")
        if (result.get("status") != "observed" or set(result) != {"binding", "request_id", "status", "observation"}
                or not isinstance(observation, dict) or set(observation) != {"schema", "binding", "request_id", "runtime", "values", "build", "captured_at", "proof_sha256"}
                or observation.get("schema") != "dev.xenoid.native-identity-inventory-observation/v1"
                or observation.get("binding") != binding or observation.get("request_id") != nonce
                or observation["proof_sha256"] != self._identity_digest({k: v for k, v in observation.items() if k != "proof_sha256"})):
            raise RemoteError("Invalid native inventory observation proof")
        runtime = observation["runtime"]
        if (not isinstance(runtime, dict) or set(runtime) != {"pid", "start_ticks", "cgroup_sha256"}
                or type(runtime["pid"]) is not int or runtime["pid"] <= 0 or type(runtime["start_ticks"]) is not int or runtime["start_ticks"] <= 0
                or not isinstance(runtime["cgroup_sha256"], str) or not re.fullmatch("[0-9a-f]{64}", runtime["cgroup_sha256"])):
            raise RemoteError("Invalid native inventory process proof")
        current = self.storage.get_host(host_id, private=True)
        matches = [d for d in current.get("devices", []) if d.get("id") == binding["device_id"]] if isinstance(current, dict) else []
        if len(matches) != 1 or matches[0].get("status") != "running" or any(matches[0].get(k) != binding[k] for k in ("instance_id", "resource_tag", "container_id")):
            raise RemoteError("Native inventory changed during observation")
        model = defaults()["build"]
        if observation["build"] != {k: model[k] for k in ("model", "device", "fingerprint")}:
            raise RemoteError("Native inventory installed model mismatch")
        ledger.record_observation({"host_id": host_id, **binding}, native_identity_values(observation["values"]),
                                  {"kind": "native_readback", "sha256": observation["proof_sha256"]}, captured_at=observation["captured_at"])

    def _cycle(self, host_id):
        try:
            host = self.storage.get_host(host_id, private=True)
            if not host:
                raise RemoteError("Script host is absent from inventory")
            ssh = self.pool.get(host)
            self._prepare(host_id, ssh)
            with self.storage.connection() as db:
                # A replacement waits until the old run's final event page has been consumed.
                rows = db.execute("""SELECT * FROM device_script_runs r WHERE host_id=? AND phase<>'done'
                    AND NOT EXISTS(SELECT 1 FROM device_script_runs old WHERE old.host_id=r.host_id
                       AND old.device_id=r.device_id AND old.phase<>'done' AND old.rowid<r.rowid)
                    ORDER BY r.device_id""", (host_id,)).fetchall()
            transitions = [row for row in rows if row["phase"] in {"new", "sending"}
                           or row["desired"] == "stop" and row["phase"] == "tracking"]
            list(self.dispatch.map(lambda row: self._transition(ssh, row), transitions))
            with self.storage.connection() as db:
                tracked = db.execute("""SELECT * FROM device_script_runs WHERE host_id=? AND phase IN ('tracking','draining')
                    ORDER BY device_id""", (host_id,)).fetchall()
            for offset in range(0, len(tracked), 8):
                batch = tracked[offset:offset + 8]
                query = [{"device_id": row["device_id"], "run_id": row["run_id"], "after": row["cursor"]} for row in batch]
                answer = self._remote(ssh, ["poll"], query)
                items = answer.get("items")
                if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
                    raise RemoteError("Invalid poll response from script host")
                by_run = {item.get("run_id"): item for item in items}
                if len(items) != len(batch) or set(by_run) != {row["run_id"] for row in batch}:
                    raise RemoteError("Script host returned incomplete run identities")
                self._sync_identity(ssh, batch, by_run)
                for row in batch:
                    self._ingest(row, by_run[row["run_id"]])
                self._sync_profiles(ssh, batch, by_run)
            self._inventory_identity_poll(host_id, ssh)
            return 2
        except Exception as error:
            if not isinstance(error, RemoteError):
                LOGGER.exception("Script reconciliation failed on host %d", host_id)
            detail = str(error) if isinstance(error, RemoteError) else "Script controller could not synchronize this host"
            with self.storage.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                rows = db.execute("SELECT * FROM device_script_runs WHERE host_id=? AND phase<>'done'", (host_id,)).fetchall()
                for row in rows:
                    self._mark_notice(db, row, detail[:512])
            return 8

    @staticmethod
    def _identity_digest(body):
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"),
                                         ensure_ascii=True, allow_nan=False).encode()).hexdigest()

    def _identity_binding(self, row, body):
        binding = body.get("binding")
        if (not isinstance(binding, dict)
                or set(binding) != {"device_id", "instance_id", "resource_tag", "container_id"}
                or body.get("run_id") != row["run_id"]
                or any(binding.get(k) != row[k] for k in ("device_id", "instance_id", "resource_tag"))
                or not (row["startup_container_id"] or row["identity_container_id"])
                or binding.get("container_id") != (row["startup_container_id"] or row["identity_container_id"])):
            raise RemoteError("Native identity binding mismatch")
        with self.storage.connection() as db:
            current = db.execute("SELECT * FROM device_script_runs WHERE run_id=?", (row["run_id"],)).fetchone()
            if (current is None or not current["is_current"]
                    or current["phase"] not in {"tracking", "draining"}
                    or any(current[k] != row[k] for k in ("host_id", "device_id", "instance_id", "resource_tag", "startup_container_id", "identity_container_id", "script_id", "version"))):
                raise RemoteError("Native identity run is no longer current")
        host = self.storage.get_host(row["host_id"], private=True)
        devices = host.get("devices") if isinstance(host, dict) else None
        matches = [d for d in devices if d.get("id") == row["device_id"]] if isinstance(devices, list) else []
        if (len(matches) != 1 or matches[0].get("status") != "running"
                or any(matches[0].get(k) != binding[k] for k in ("instance_id", "resource_tag", "container_id"))):
            raise RemoteError("Native identity host inventory changed")
        return {"host_id": row["host_id"], **binding}

    def _identity_recovery(self, row, item, request, recovery):
        """Validate an explicit current-worker handoff of one original request.

        The host proves its live worker, unchanged saved configurations and
        exact original receipt/request. The controller independently checks
        both run rows and their immutable script revisions. The original run
        is never passed through current-run admission or rewritten.
        """
        fields = {"schema", "current_run", "current_iteration", "current_config_sha256",
                  "original_run", "original_iteration", "original_config_sha256", "operation_key",
                  "receipt_sha256", "binding", "worker", "request_sha256", "proof_sha256"}
        if (not isinstance(recovery, dict) or set(recovery) != fields
                or recovery.get("schema") != "dev.xenoid.native-identity-recovery/v1"
                or not isinstance(request, dict)
                or recovery.get("current_run") != row["run_id"]
                or recovery.get("original_run") != request.get("run_id")
                or recovery.get("original_run") == row["run_id"]
                or not isinstance(recovery.get("original_run"), str)
                or not re.fullmatch(r"[0-9a-f]{32}", recovery["original_run"])
                or recovery.get("operation_key") != request.get("operation_key")
                or recovery.get("request_sha256") != request.get("request_sha256")
                or recovery.get("binding") != request.get("binding")
                or item.get("state") not in {"queued", "running", "waiting"}
                or any(item.get(k) != row[k] for k in
                       ("run_id", "device_id", "instance_id", "resource_tag", "script_id", "version"))):
            raise RemoteError("Native identity recovery owner mismatch")
        if (type(recovery["current_iteration"]) is not int or recovery["current_iteration"] < 0
                or recovery["current_iteration"] != item.get("iteration")
                or type(recovery["original_iteration"]) is not int or recovery["original_iteration"] < 0
                or any(not isinstance(recovery[name], str) or not re.fullmatch(r"[0-9a-f]{64}", recovery[name])
                       for name in ("current_config_sha256", "original_config_sha256", "receipt_sha256",
                                    "request_sha256", "proof_sha256"))
                or recovery["proof_sha256"] != self._identity_digest(
                    {k: v for k, v in recovery.items() if k != "proof_sha256"})):
            raise RemoteError("Native identity recovery proof mismatch")
        worker = recovery["worker"]
        if (not isinstance(worker, dict) or set(worker) != {"pid", "start_ticks", "unit"}
                or type(worker["pid"]) is not int or worker["pid"] <= 1
                or type(worker["start_ticks"]) is not int or worker["start_ticks"] <= 0
                or worker["unit"] != f'xenoid-panel-script@{row["device_id"]}.service'):
            raise RemoteError("Native identity recovery worker mismatch")
        binding = self._identity_binding(row, {"run_id": row["run_id"], "binding": recovery["binding"]})
        with self.storage.connection() as db:
            original = db.execute("SELECT * FROM device_script_runs WHERE run_id=?",
                                  (recovery["original_run"],)).fetchone()
            if (original is None or original["is_current"]
                    or any(original[k] != row[k] for k in ("host_id", "device_id", "instance_id", "resource_tag"))
                    or (original["startup_container_id"] or original["identity_container_id"]) != binding["container_id"]):
                raise RemoteError("Native identity recovery original run mismatch")
            current_source = db.execute("SELECT source FROM device_script_versions WHERE script_id=? AND version=?",
                                        (row["script_id"], row["version"])).fetchone()
            original_source = db.execute("SELECT source FROM device_script_versions WHERE script_id=? AND version=?",
                                         (original["script_id"], original["version"])).fetchone()
            if current_source is None or original_source is None:
                raise RemoteError("Native identity recovery revision missing")
            # Reading both encrypted revisions prevents a dangling current or
            # historical row from serving as authority for the handoff.
            self.storage.vault.decrypt(current_source[0]).decode("utf-8")
            source = self.storage.vault.decrypt(original_source[0])
            context = request.get("context")
            if (not isinstance(context, dict)
                    or context.get("scenario_sha256") != hashlib.sha256(source).hexdigest()):
                raise RemoteError("Native identity recovery original scenario changed")
            original = dict(original)
        return binding, original

    def _identity_recovery_observation(self, ssh, row, item, request, recovery, expected):
        """Demand a new nonce-bound read of all 13 identities for this handoff."""
        import math
        from device_profiles import native_identity_values
        from qa_fresh6a import defaults
        binding, _ = self._identity_recovery(row, item, request, recovery)
        native_binding = {k: v for k, v in binding.items() if k != "host_id"}
        nonce = uuid.uuid4().hex
        answer = self._remote(ssh, ["poll"],
            {"runs": [], "identity_targets": [{"binding": native_binding, "request_id": nonce}]}, timeout=90)
        results = answer.get("identity_observations")
        if answer.get("items") != [] or not isinstance(results, list) or len(results) != 1:
            raise RemoteError("Native identity recovery readback missing")
        result = results[0]
        if (not isinstance(result, dict) or set(result) != {"binding", "request_id", "status", "observation"}
                or result.get("binding") != native_binding or result.get("request_id") != nonce
                or result.get("status") != "observed"):
            raise RemoteError("Native identity recovery readback owner mismatch")
        observation = result["observation"]
        if (not isinstance(observation, dict) or set(observation) !=
                {"schema", "binding", "request_id", "runtime", "values", "build", "captured_at", "proof_sha256"}
                or observation.get("schema") != "dev.xenoid.native-identity-inventory-observation/v1"
                or observation.get("binding") != native_binding or observation.get("request_id") != nonce
                or observation.get("proof_sha256") != self._identity_digest(
                    {k: v for k, v in observation.items() if k != "proof_sha256"})
                or type(observation.get("captured_at")) not in (int, float)
                or not math.isfinite(observation["captured_at"]) or observation["captured_at"] <= 0):
            raise RemoteError("Native identity recovery readback proof mismatch")
        runtime = observation["runtime"]
        if (not isinstance(runtime, dict) or set(runtime) != {"pid", "start_ticks", "cgroup_sha256"}
                or type(runtime["pid"]) is not int or runtime["pid"] <= 0
                or type(runtime["start_ticks"]) is not int or runtime["start_ticks"] <= 0
                or not isinstance(runtime["cgroup_sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", runtime["cgroup_sha256"])):
            raise RemoteError("Native identity recovery process proof mismatch")
        model = defaults()["build"]
        values = native_identity_values(observation["values"])
        if (observation["build"] != {k: model[k] for k in ("model", "device", "fingerprint")}
                or values != expected):
            raise RemoteError("Native identity recovery live values changed")
        self._identity_recovery(row, item, request, recovery)
        return values, {"kind": "native_readback", "sha256": observation["proof_sha256"]}, observation["captured_at"]

    def _terminal_successor_handoff(self, row, item):
        """Retire one stopped predecessor without accepting its pending identity.

        A queued replacement cannot reach the host until this row is ingested.
        The host proves the old worker stopped with its recovery receipt intact;
        only the successor's normal fresh-read recovery may reserve or finalize.
        """
        proof = item.get("identity_terminal_handoff")
        fields = {"schema", "original_run", "original_iteration", "original_state",
                  "original_config_sha256", "operation_key", "receipt_sha256", "request_sha256",
                  "binding", "worker", "native_journal_sha256", "proof_sha256"}
        pre_request = isinstance(proof, dict) and proof.get("schema") == "dev.xenoid.native-identity-pre-request-handoff/v1"
        pre_owner = isinstance(proof, dict) and proof.get("schema") == "dev.xenoid.native-identity-pre-owner-handoff/v1"
        if pre_request:
            fields = fields | {"pre_request"}
        elif pre_owner:
            fields = fields | {"pre_owner"}
        if (not isinstance(proof, dict) or set(proof) != fields
                or proof.get("schema") not in {"dev.xenoid.native-identity-terminal-handoff/v1", "dev.xenoid.native-identity-pre-request-handoff/v1",
                    "dev.xenoid.native-identity-pre-owner-handoff/v1"}
                or item.get("state") not in TERMINAL
                or proof.get("original_state") != item.get("state")
                or proof.get("original_run") != row["run_id"]
                or type(proof.get("original_iteration")) is not int
                or proof["original_iteration"] < 0
                or proof["original_iteration"] != item.get("iteration")
                or any(item.get(k) != row[k] for k in
                       ("run_id", "device_id", "instance_id", "resource_tag", "script_id", "version"))
                or proof.get("proof_sha256") != self._identity_digest(
                    {k: v for k, v in proof.items() if k != "proof_sha256"})):
            raise RemoteError("Terminal identity handoff proof changed")
        for key in ("original_config_sha256", "receipt_sha256", "request_sha256", "proof_sha256"):
            if not isinstance(proof[key], str) or not re.fullmatch(r"[0-9a-f]{64}", proof[key]):
                raise RemoteError("Terminal identity handoff digest invalid")
        if (proof["native_journal_sha256"] is not None and
                (not isinstance(proof["native_journal_sha256"], str)
                 or not re.fullmatch(r"[0-9a-f]{64}", proof["native_journal_sha256"]))):
            raise RemoteError("Terminal identity journal proof invalid")
        worker = proof["worker"]
        if (not isinstance(worker, dict)
                or set(worker) != {"unit", "pid", "control_pid", "active_state", "sub_state"}
                or worker["unit"] != f'xenoid-panel-script@{row["device_id"]}.service'
                or type(worker["pid"]) is not int or worker["pid"] != 0
                or type(worker["control_pid"]) is not int or worker["control_pid"] != 0
                or (worker["active_state"], worker["sub_state"]) not in
                   {("inactive", "dead"), ("failed", "failed")}):
            raise RemoteError("Terminal identity worker is not stopped")
        request = item.get("identity_request")
        previous_operation = proof["operation_key"]
        if pre_request or pre_owner:
            pending = proof["pre_request" if pre_request else "pre_owner"]
            pending_fields = {"context_sha256", "before_digest", "active_operation_key",
                              "active_iteration", "active_receipt_sha256"}
            pending_digests = {"context_sha256", "before_digest", "active_receipt_sha256"}
            if pre_request:
                pending_fields |= {"owner_sha256", "native_transaction"}
                pending_digests |= {"owner_sha256"}
            else:
                pending_fields |= {"empty_directory_sha256"}
                pending_digests |= {"empty_directory_sha256"}
            if (not isinstance(pending, dict) or set(pending) != pending_fields
                    or any(not isinstance(pending.get(key), str) or not re.fullmatch(r"[0-9a-f]{64}", pending[key])
                           for key in pending_digests)
                    or not isinstance(pending.get("active_operation_key"), str)
                    or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", pending["active_operation_key"])
                    or pending["active_operation_key"] == proof["operation_key"]
                    or type(pending.get("active_iteration")) is not int
                    or not 0 <= pending["active_iteration"] < proof["original_iteration"]
                    or proof["native_journal_sha256"] is not None
                    or not isinstance(request, dict) or request.get("phase") != "finalize"
                    or pending["before_digest"] != (request.get("target") or {}).get("stableDigest")
                    or pre_request and (not isinstance(pending.get("native_transaction"), str)
                        or not re.fullmatch(r"[0-9a-f]{32}", pending["native_transaction"])
                        or pending["native_transaction"] == request.get("native_transaction"))):
                raise RemoteError("Pre-request identity handoff proof changed" if pre_request
                                  else "Pre-owner identity handoff proof changed")
            # The preceding finalize must be the fully committed ledger head,
            # with all 13 values and no reserved transaction. The new pending
            # operation receives no reserve, finalize or ACK through this path.
            self._terminal_identity_replay(row, item)
            previous_operation = pending["active_operation_key"]
        binding = proof["binding"]
        expected_binding = {"device_id": row["device_id"], "instance_id": row["instance_id"],
                            "resource_tag": row["resource_tag"],
                            "container_id": row["startup_container_id"] or row["identity_container_id"]}
        if (binding != expected_binding or not isinstance(request, dict)
                or request.get("schema") != "dev.xenoid.native-identity-request/v1"
                or request.get("run_id") != row["run_id"] or request.get("binding") != binding
                or request.get("phase") not in {"reserve", "finalize"}
                or request.get("operation_key") != previous_operation
                or not isinstance(proof["operation_key"], str)
                or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", proof["operation_key"])
                or request.get("request_sha256") != proof["request_sha256"]
                or request["request_sha256"] != self._identity_digest(
                    {k: v for k, v in request.items() if k != "request_sha256"})):
            raise RemoteError("Terminal identity request changed")
        with self.storage.connection() as db:
            current_old = db.execute("SELECT * FROM device_script_runs WHERE run_id=?", (row["run_id"],)).fetchone()
            successor = db.execute("SELECT * FROM device_script_runs WHERE host_id=? AND device_id=? AND is_current=1",
                                   (row["host_id"], row["device_id"])).fetchall()
            if (current_old is None or current_old["is_current"] or current_old["desired"] != "stop"
                    or current_old["phase"] not in {"tracking", "draining"}
                    or any(current_old[k] != row[k] for k in
                           ("host_id", "device_id", "instance_id", "resource_tag", "script_id", "version",
                            "startup_container_id", "identity_container_id"))
                    or len(successor) != 1):
                raise RemoteError("Terminal identity predecessor changed")
            next_run = successor[0]
            if (next_run["run_id"] == row["run_id"] or next_run["desired"] != "run"
                    or next_run["phase"] != "new" or next_run["state"] != "queued"
                    or any(next_run[k] != row[k] for k in ("host_id", "device_id", "instance_id", "resource_tag"))
                    or (next_run["startup_container_id"] or next_run["identity_container_id"]) not in
                       (None, binding["container_id"])):
                raise RemoteError("Terminal identity queued successor changed")
            old_source = db.execute("SELECT source FROM device_script_versions WHERE script_id=? AND version=?",
                                    (row["script_id"], row["version"])).fetchone()
            next_source = db.execute("SELECT source FROM device_script_versions WHERE script_id=? AND version=?",
                                     (next_run["script_id"], next_run["version"])).fetchone()
            if (old_source is None or next_source is None
                    or not self.storage.vault.decrypt(next_source[0]).decode("utf-8")
                    or not isinstance(request.get("context"), dict)
                    or request["context"].get("scenario_sha256") !=
                       hashlib.sha256(self.storage.vault.decrypt(old_source[0])).hexdigest()):
                raise RemoteError("Terminal identity source changed")
        host = self.storage.get_host(row["host_id"], private=True)
        devices = host.get("devices") if isinstance(host, dict) else None
        matches = [d for d in devices if d.get("id") == row["device_id"]] if isinstance(devices, list) else []
        if (len(matches) != 1 or matches[0].get("status") != "running"
                or any(matches[0].get(k) != binding[k] for k in ("instance_id", "resource_tag", "container_id"))):
            raise RemoteError("Terminal identity handoff inventory changed")

    def _terminal_identity_replay(self, row, item):
        """Read-only retirement of identity evidence already committed here.

        A terminal host cannot consume another ACK. Its old controller run may
        also have a queued successor, so current-run admission is inappropriate.
        Never reserve, finalize, enroll, or acknowledge through this path.
        """
        import math
        from device_profiles import NativeIdentityLedger, native_identity_values, values_from_native_target
        from qa_fresh6a import defaults
        ledger = NativeIdentityLedger(self.storage)
        cid = row["startup_container_id"] or row["identity_container_id"]
        binding = ledger._binding({"host_id": row["host_id"], "device_id": row["device_id"],
            "instance_id": row["instance_id"], "resource_tag": row["resource_tag"], "container_id": cid})
        native_binding = {k: v for k, v in binding.items() if k != "host_id"}
        if (item.get("state") not in TERMINAL or any(item.get(k) != row[k]
                for k in ("run_id", "device_id", "instance_id", "resource_tag", "script_id", "version"))):
            raise RemoteError("Terminal native identity owner mismatch")
        request = item.get("identity_request")
        observation = item.get("identity_observation")
        with self.storage.connection() as db:
            db.execute("BEGIN")
            current = db.execute("SELECT * FROM device_script_runs WHERE run_id=?", (row["run_id"],)).fetchone()
            if (current is None or current["phase"] not in {"tracking", "draining"}
                    or any(current[k] != row[k] for k in ("host_id", "device_id", "instance_id", "resource_tag",
                        "startup_container_id", "identity_container_id", "script_id", "version", "is_current", "phase"))):
                raise RemoteError("Terminal native identity controller owner changed")
            ledger._current(db, binding)
            head = ledger._head(db, binding)
            if (head is None or head[5] != "current" or head[2] != ledger._raw(binding).decode()
                    or db.execute("SELECT 1 FROM native_identity_generations WHERE owner=? AND phase='reserved'",
                                  (binding["instance_id"],)).fetchone()):
                raise RemoteError("Terminal native identity is not fully committed")
            values = native_identity_values(json.loads(self.storage.vault.decrypt(head[3])))
            if hashlib.sha256(ledger._raw(values)).hexdigest() != head[4]:
                raise RemoteError("Terminal native identity ledger values changed")
            if request is not None:
                if (not isinstance(request, dict) or request.get("schema") != "dev.xenoid.native-identity-request/v1"
                        or request.get("phase") != "finalize" or request.get("run_id") != row["run_id"]
                        or request.get("binding") != native_binding
                        or request.get("native_transaction") != head[1]
                        or request.get("request_sha256") != self._identity_digest({k: v for k, v in request.items() if k != "request_sha256"})
                        or json.loads(head[7]) != {"kind": "committed_native_readback", "sha256": request["request_sha256"]}):
                    raise RemoteError("Terminal native identity finalization is unconfirmed")
                target, before, context, location = (request[k] for k in ("target", "native_before", "context", "location_sidecar"))
                identity = {"target_sha256": self._identity_digest(target), "before_sha256": self._identity_digest(before),
                    "context_sha256": self._identity_digest(context), "location_sha256": self._identity_digest(location)}
                version = db.execute("SELECT source FROM device_script_versions WHERE script_id=? AND version=?",
                                     (row["script_id"], row["version"])).fetchone()
                state = request.get("native_state")
                if (json.loads(head[8]) != identity or request["target_sha256"] != identity["target_sha256"]
                        or native_identity_values(request["values"]) != values or values_from_native_target(target, location) != values
                        or version is None or context["scenario_sha256"] != hashlib.sha256(self.storage.vault.decrypt(version[0])).hexdigest()
                        or not isinstance(state, dict) or state.get("schema") != "dev.xenoid.device-regenerate/v3"
                        or state.get("instanceId") != binding["instance_id"] or state.get("phase") != "committed"
                        or state.get("transactionId") != head[1] or state.get("target") != target or state.get("before") != before):
                    raise RemoteError("Terminal native identity committed evidence changed")
            if observation is not None:
                build = defaults()["build"]
                allowed = [values] + ([native_identity_values(request["before_values"])] if request is not None else [])
                if (not isinstance(observation, dict) or set(observation) !=
                        {"schema", "binding", "run_id", "values", "build", "captured_at", "proof_sha256"}
                        or observation.get("schema") != "dev.xenoid.native-identity-observation/v1"
                        or observation.get("binding") != native_binding or observation.get("run_id") != row["run_id"]
                        or type(observation.get("captured_at")) not in (int, float)
                        or not math.isfinite(observation["captured_at"]) or observation["captured_at"] <= 0
                        or observation.get("proof_sha256") != self._identity_digest({k: v for k, v in observation.items() if k != "proof_sha256"})
                        or observation.get("build") != {k: build[k] for k in ("model", "device", "fingerprint")}
                        or native_identity_values(observation["values"]) not in allowed):
                    raise RemoteError("Terminal native identity observation changed")

    def _sync_identity(self, ssh, rows, by_run):
        """Private native handshake. Ledger commits precede an exact ACK.

        No HTTP endpoint exposes these values. Unknown ACKs reuse the same
        durable reservation; all validation failures leave the host waiting.
        """
        from device_profiles import NativeIdentityLedger, values_from_native_target, native_identity_values
        from qa_fresh6a import defaults
        ledger = NativeIdentityLedger(self.storage)
        observed = []
        requests = []
        try:
            for row in rows:
                item = by_run[row["run_id"]]
                if item.get("run_id") != row["run_id"] or item.get("device_id") != row["device_id"]:
                    raise RemoteError("Native identity poll owner mismatch")
                from maintenance_tail import historical_finalize
                if historical_finalize(self.storage, row, item):
                    continue
                request = item.get("identity_request")
                recovery = item.get("identity_recovery")
                if recovery is not None:
                    self._identity_recovery(row, item, request, recovery)
                handoff = item.get("identity_terminal_handoff")
                if handoff is not None and item.get("state") not in TERMINAL:
                    raise RemoteError("Terminal identity handoff has a live worker")
                if item.get("state") in TERMINAL and (handoff is not None or item.get("identity_observation") is not None or request is not None):
                    if handoff is not None:
                        self._terminal_successor_handoff(row, item)
                    else:
                        self._terminal_identity_replay(row, item)
                    continue
                observation = item.get("identity_observation")
                if recovery is not None:
                    # The original run's cached observation cannot authorize
                    # recovery. Only the new nonce read below is consumed.
                    observation = None
                if observation is not None:
                    if (not isinstance(observation, dict) or set(observation) !=
                            {"schema", "binding", "run_id", "values", "build", "captured_at", "proof_sha256"}
                            or observation.get("schema") != "dev.xenoid.native-identity-observation/v1"):
                        raise RemoteError("Invalid native identity observation")
                    binding = self._identity_binding(row, observation)
                    body = {k: v for k, v in observation.items() if k != "proof_sha256"}
                    if observation["proof_sha256"] != self._identity_digest(body):
                        raise RemoteError("Native identity observation digest mismatch")
                    build = defaults()["build"]
                    if observation["build"] != {k: build[k] for k in ("model", "device", "fingerprint")}:
                        raise RemoteError("Native identity installed model mismatch")
                    observed.append((binding, native_identity_values(observation["values"]),
                                     {"kind": "native_readback", "sha256": observation["proof_sha256"]},
                                     observation['captured_at']))
                if request is not None:
                    requests.append((row, item, request, recovery))
            for binding, values, proof, captured_at in observed:
                ledger.record_observation(binding, values, proof, captured_at=captured_at)
            ready = ledger.ready()
            for row, item, request, recovery in requests:
                expected = {"schema", "binding", "run_id", "operation_key", "attempt", "native_transaction",
                            "phase", "native_before", "before_values", "target", "target_sha256", "context", "location_sidecar",
                            "values", "native_state", "request_sha256"}
                if (not isinstance(request, dict) or set(request) != expected
                        or request.get("schema") != "dev.xenoid.native-identity-request/v1"
                        or request.get("phase") not in {"reserve", "finalize"}
                        or not isinstance(request.get("operation_key"), str)
                        or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", request["operation_key"])
                        or type(request.get("attempt")) is not int or request["attempt"] < 0
                        or not isinstance(request.get("native_transaction"), str)
                        or not re.fullmatch("[0-9a-f]{32}", request["native_transaction"])):
                    raise RemoteError("Invalid native identity request")
                if recovery is None:
                    binding = self._identity_binding(row, request)
                    source_row = row
                else:
                    binding, source_row = self._identity_recovery(row, item, request, recovery)
                body = {k: v for k, v in request.items() if k != "request_sha256"}
                if request["request_sha256"] != self._identity_digest(body):
                    raise RemoteError("Native identity request digest mismatch")
                context = request["context"]
                if (not isinstance(context, dict) or set(context) != {"scenario_sha256", "profile_plan_sha256"}
                        or context["profile_plan_sha256"] is not None and
                        (not isinstance(context["profile_plan_sha256"], str) or
                         not re.fullmatch("[0-9a-f]{64}", context["profile_plan_sha256"]))):
                    raise RemoteError("Invalid native identity context")
                with self.storage.connection() as db:
                    version = db.execute("SELECT source FROM device_script_versions WHERE script_id=? AND version=?",
                                         (source_row["script_id"], source_row["version"])).fetchone()
                if version is None or context["scenario_sha256"] != hashlib.sha256(self.storage.vault.decrypt(version[0])).hexdigest():
                    raise RemoteError("Native identity scenario changed")
                target = request["target"]
                if (not isinstance(target, dict) or request["target_sha256"] != self._identity_digest(target)
                        or not isinstance(request["native_before"], dict)):
                    raise RemoteError("Native identity target digest mismatch")
                location = request["location_sidecar"]
                if (not isinstance(location, dict) or set(location) != {"simEpoch", "country", "profile", "profileDigest"}
                        or location.get("simEpoch") != target.get("simEpoch")
                        or location.get("profileDigest") != target.get("locationProfileDigest")):
                    raise RemoteError("Native identity SIM sidecar mismatch")
                values = values_from_native_target(target, location)
                before = native_identity_values(request["before_values"])
                stable_before = {"androidId": before["android_id"],
                    **{k: before[k] for k in ("serial", "imei", "imeisv")}}
                if (request["native_before"].get("containerId") != binding["container_id"]
                        or request["native_before"].get("stableDigest") != self._identity_digest(stable_before)):
                    raise RemoteError("Native identity before proof mismatch")
                reservation_identity = {"target_sha256": request["target_sha256"],
                    "before_sha256": self._identity_digest(request["native_before"]),
                    "context_sha256": self._identity_digest(context),
                    "location_sha256": self._identity_digest(location)}
                if request["phase"] == "reserve":
                    if recovery is not None:
                        if request["values"] is not None or request["native_state"] is not None:
                            raise RemoteError("Invalid native reserve state")
                        live_values, proof, captured_at = self._identity_recovery_observation(
                            ssh, row, item, request, recovery, before)
                        ledger.record_observation(binding, live_values, proof, captured_at=captured_at)
                        ready = ledger.ready()
                    if not ready:
                        # An already durable reservation may have lost only its
                        # ACK. Reconcile that same target; never allocate a new
                        # one while membership is incomplete.
                        if ledger.status(binding, request['native_transaction']).get('phase') != 'reserved':
                            continue
                    if request["values"] is not None or request["native_state"] is not None:
                        raise RemoteError("Invalid native reserve state")
                    try:
                        result = ledger.reserve(binding, request["native_transaction"], values,
                            {"kind": "before_native_journal_prepare", "sha256": request["request_sha256"]},
                            expected_before=before, reservation_identity=reservation_identity)
                    except ValueError as error:
                        if str(error) not in {"native_identity_collision", "native_generation_field_not_rotated"}:
                            raise
                        decision = "collision"
                    else:
                        if result.get("phase") != "reserved":
                            raise RemoteError("Native reservation requires status reconciliation")
                        decision = "reserved"
                else:
                    state = request["native_state"]
                    if (native_identity_values(request["values"]) != values or not isinstance(state, dict)
                            or state.get("schema") != "dev.xenoid.device-regenerate/v3"
                            or state.get("instanceId") != binding["instance_id"]
                            or state.get("phase") != "committed"
                            or state.get("transactionId") != request["native_transaction"]
                            or state.get("target") != target or state.get("before") != request["native_before"]):
                        raise RemoteError("Native committed identity proof mismatch")
                    if recovery is not None:
                        self._identity_recovery_observation(ssh, row, item, request, recovery, values)
                    result = ledger.finalize(binding, request["native_transaction"], values,
                        {"kind": "committed_native_readback", "sha256": request["request_sha256"]},
                        reservation_identity=reservation_identity)
                    if result.get("phase") != "current":
                        raise RemoteError("Native identity finalization not current")
                    decision = "finalized"
                # Recheck immediately before sending; a changed owner leaves the
                # already durable reservation held and sends no new permission.
                if recovery is None:
                    self._identity_binding(row, request)
                else:
                    self._identity_recovery(row, item, request, recovery)
                ack = {k: request[k] for k in ("request_sha256", "native_transaction", "target_sha256", "attempt", "operation_key")}
                ack["decision"] = decision
                if recovery is not None:
                    ack["identity_recovery"] = recovery
                answer = self._remote(ssh, ["identity-ack", str(row["device_id"]), "--run-id", row["run_id"]], ack)
                if (answer.get("acknowledged") is not True
                        or answer.get("request_sha256") != request["request_sha256"]):
                    raise RemoteError("Native identity ACK remains unconfirmed")
        except RemoteError:
            raise
        except Exception:
            raise RemoteError("Native identity synchronization is held") from None

    def _sync_profiles(self, ssh, rows, by_run):
        """Fetch full JSON only when the worker reports a new committed profile."""
        requests = []
        expected = {}
        now = time.monotonic()
        for row in rows:
            item = by_run.get(row["run_id"], {})
            status = item.get("profile_status")
            if not isinstance(status, dict) or status.get("state") != "applied":
                continue
            digest, revision, operation = (status.get(key) for key in ("sha256", "policy_revision", "operation_key"))
            application = status.get("application_status", "applied")
            audit_digest = status.get("audit_sha256")
            if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                    or type(revision) is not int or revision < 1 or not isinstance(operation, str)
                    or not 0 < len(operation) <= 4096 or not isinstance(application, str)
                    or application not in {"applied", "partial"}
                    or audit_digest is not None and (not isinstance(audit_digest, str)
                        or not re.fullmatch(r"[0-9a-f]{64}", audit_digest))):
                continue
            identity = (row["host_id"], row["device_id"])
            if now < self.profile_retry.get(identity, 0):
                continue
            local = self.storage.device_profile(*identity, include_profiles=False)
            # A verified original base must exist before updating the current
            # view; never relabel a post-apply JSON as the original baseline.
            if local is None or (local["instance_id"], local["resource_tag"]) != (row["instance_id"], row["resource_tag"]):
                continue
            if (local["current_sha256"] == digest and local["apply_status"] == application
                    and local["apply_revision"] == revision and local["apply_transaction"] == operation
                    and (audit_digest is None or local.get("audit_sha256") == audit_digest)):
                continue
            request = {key: row[key] for key in ("device_id", "instance_id", "resource_tag")}
            if row["startup_container_id"]:
                request["container_id"] = row["startup_container_id"]
            requests.append(request)
            expected[row["device_id"]] = (row, status)
        if not requests:
            return
        try:
            observed = fetch_profiles(ssh, requests)
        except Exception:
            for row, _ in expected.values():
                self.profile_retry[(row["host_id"], row["device_id"])] = now + 15
            LOGGER.warning("Committed device profile read will retry on host %s", rows[0]["host_id"])
            return
        for observation in observed:
            row, status = expected[observation["device_id"]]
            identity = (row["host_id"], row["device_id"])
            applied = observation.get("applied")
            if (observation.get("error") or not isinstance(applied, dict)
                    or observation.get("profile_sha256") != status["sha256"]
                    or applied.get("profile_sha256") != status["sha256"]
                    or applied.get("policy_revision") != status["policy_revision"]
                    or applied.get("operation_key") != status["operation_key"]
                    or applied.get("application_status", "applied") != status.get("application_status", "applied")
                    or status.get("audit_sha256") is not None and applied.get("audit_sha256") != status["audit_sha256"]
                    or applied.get("instance_id") != row["instance_id"]
                    or applied.get("resource_tag") != row["resource_tag"]):
                self.profile_retry[identity] = now + 15
                continue
            try:
                self.storage.record_device_profile_application(
                    row["host_id"], row["device_id"], row["instance_id"], row["resource_tag"],
                    applied["policy_revision"], applied["operation_key"], "applied",
                    profile=observation["profile"], observed_at=observation.get("captured_at"),
                    runtime_display=observation.get("runtime_display"),
                    field_audit=applied.get("field_audit"), audit_sha256=applied.get("audit_sha256"),
                    application_status=applied.get("application_status", "applied"))
                self.profile_retry.pop(identity, None)
            except (ValueError, KeyError):
                self.profile_retry[identity] = now + 15
                LOGGER.warning("Committed device profile did not match the panel binding on host %s device %s", *identity)

    def _pin_identity_container(self, db, row):
        # New runs only. Do not rewrite the configuration of an active or
        # unacknowledged older start, and do not overload startup_container_id:
        # that field also controls legacy startup/read-only-window semantics.
        if row["phase"] != "new":
            return row
        host = self.storage.get_host(row["host_id"], private=True)
        devices = host.get("devices") if isinstance(host, dict) else None
        matches = [d for d in devices if d.get("id") == row["device_id"]] if isinstance(devices, list) else []
        if (not row["is_current"] or len(matches) != 1 or matches[0].get("status") != "running"
                or any(matches[0].get(k) != row[k] for k in ("instance_id", "resource_tag"))
                or not isinstance(matches[0].get("container_id"), str)
                or not re.fullmatch("[0-9a-f]{64}", matches[0]["container_id"])):
            raise RemoteError("Native identity start binding is unavailable")
        cid = matches[0]["container_id"]
        if row["startup_container_id"] is not None and row["startup_container_id"] != cid:
            raise RemoteError("Native identity start container changed")
        if row["identity_container_id"] not in (None, cid):
            raise RemoteError("Native identity start was already pinned differently")
        db.execute("UPDATE device_script_runs SET identity_container_id=? WHERE run_id=? AND phase='new' AND is_current=1",
                   (cid, row["run_id"]))
        return {**dict(row), "identity_container_id": cid}

    def _transition(self, ssh, snapshot):
        if not readiness.schedule(self.storage, ssh, snapshot, event):
            return
        run_id = snapshot["run_id"]
        with self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM device_script_runs WHERE run_id=?", (run_id,)).fetchone()
            if row["phase"] == "done":
                return
            if row["desired"] == "run" and row["phase"] != "tracking":
                row = self._pin_identity_container(db, row)
                db.execute("UPDATE device_script_runs SET phase='sending' WHERE run_id=?", (run_id,))
                version = db.execute("SELECT language,source FROM device_script_versions WHERE script_id=? AND version=?",
                                     (row["script_id"], row["version"])).fetchone()
        try:
            if row["desired"] == "stop":
                # A timeout can precede remote DB insertion. Under its operation lock the helper
                # fences this run ID even when no row exists, so a delayed start can never revive it.
                answer = self._remote(ssh, ["stop", str(row["device_id"]), "--run-id", run_id])
                if (answer.get("device_id") != row["device_id"] or answer.get("run_id") != run_id
                        or answer.get("state") not in TERMINAL):
                    raise RemoteError("Device script stop has not been acknowledged")
            elif row["phase"] != "tracking":
                body = {key: row[key] for key in ("script_id", "version", "resource_tag", "instance_id", "run_id",
                                                   "repeat_count", "initial_delay", "interval", "timeout")}
                body.update(language=version["language"], source=self.storage.vault.decrypt(version["source"]).decode())
                if row["identity_container_id"] is not None:
                    body["identity_reservations"] = True
                    body["expected_container_id"] = row["identity_container_id"]
                body.update(json.loads(row["execution_options"]))
                if row["assigned_apk"] is not None:
                    body["assigned_apk"] = json.loads(row["assigned_apk"])
                if row["assigned_apk_size"] is not None:
                    body["assigned_apk_size"] = row["assigned_apk_size"]
                if row["qa_canary"]:
                    body["qa_canary"] = True
                if row["window_actions"]:
                    body["window_actions"] = True
                if row["startup_container_id"] is not None:
                    body["expected_container_id"] = row["startup_container_id"]
                    if row["shared_app"]:
                        body["shared_app"] = True
                    elif row["app_test"] is None:
                        body["read_only_window"] = True
                    else:
                        body["app_test"] = json.loads(row["app_test"])
                answer = self._remote(ssh, ["start", str(row["device_id"])], body)
                if answer.get("run_id") != run_id or answer.get("device_id") != row["device_id"]:
                    raise RemoteError("Remote script start returned a different identity")
            else:
                return
            with self.storage.connection() as db:
                phase = "draining" if row["desired"] == "stop" else "tracking"
                db.execute("UPDATE device_script_runs SET phase=? WHERE run_id=? AND phase<>'done'", (phase, run_id))
        except Rejected as error:
            if row["desired"] == "run":
                # systemctl may reject after the helper inserted the run. Collect that
                # run's actual state and final log; leave an unconfirmed result retryable.
                try:
                    answer = self._remote(ssh, ["poll"],
                                          [{"device_id": row["device_id"], "run_id": run_id, "after": 0}])
                    items = answer.get("items")
                    if (not isinstance(items, list) or len(items) != 1
                            or items[0].get("run_id") != run_id or items[0].get("device_id") != row["device_id"]):
                        raise RemoteError("Could not verify the rejected script start")
                    if items[0].get("state") == "missing":
                        self._finish(row, "failed", str(error))
                    else:
                        with self.storage.connection() as db:
                            db.execute("UPDATE device_script_runs SET phase='tracking' WHERE run_id=?", (run_id,))
                        self._ingest(row, items[0])
                except RemoteError as observed_error:
                    with self.storage.connection() as db:
                        self._mark_notice(db, row, str(observed_error)[:512])
            else:
                # A stop must be confirmed remotely before archiving; stale runs can be reported through poll.
                with self.storage.connection() as db:
                    self._mark_notice(db, row, str(error)[:512])
        except RemoteError as error:
            with self.storage.connection() as db:
                self._mark_notice(db, row, str(error)[:512])

    def _finish(self, row, state, detail):
        with self.storage.connection() as db:
            db.execute("""UPDATE device_script_runs SET state=?,phase='done',detail=?,updated_at=? WHERE run_id=?""",
                       (state, detail[:512], utc_now(), row["run_id"]))
            event(db, row, "error" if state == "failed" else "info", detail)

    def _ingest(self, row, item):
        state = item.get("state")
        if (item.get("device_id") != row["device_id"] or item.get("run_id") != row["run_id"]
                or item.get("resource_tag") not in (None, row["resource_tag"])):
            raise RemoteError("Remote script log identity mismatch")
        if state == "missing":
            if row["desired"] != "stop" or row["phase"] == "draining":
                self._finish(row, "stopped" if row["desired"] == "stop" else "failed",
                             "Remote run no longer exists")
            return
        if state not in HOST_STATES or not isinstance(item.get("events"), list):
            raise RemoteError("Invalid remote script status")
        with self.storage.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT * FROM device_script_runs WHERE run_id=?", (row["run_id"],)).fetchone()
            if current["phase"] == "done":
                return
            cursor = current["cursor"]
            pruned = item.get("pruned_through", 0)
            if type(pruned) is not int or pruned < 0:
                raise RemoteError("Invalid remote log retention marker")
            if cursor < pruned and item["events"]:
                event(db, row, "warning", "Earlier remote log entries expired before synchronization")
            for entry in item["events"]:
                if not isinstance(entry, dict) or entry.get("run_id", row["run_id"]) != row["run_id"]:
                    raise RemoteError("Invalid remote event identity")
                seq = entry.get("seq")
                if type(seq) is not int or not 0 < seq <= MAX_DEVICE:
                    raise RemoteError("Remote script log cursor is invalid")
                if seq <= cursor:
                    continue
                if not isinstance(entry.get("message"), str):
                    raise RemoteError("Remote script log message is invalid")
                timestamp = entry.get("time")
                event(db, row, str(entry.get("level", "info"))[:16], entry["message"],
                      entry.get("iteration") if type(entry.get("iteration")) is int else 0,
                      timestamp if isinstance(timestamp, str) and len(timestamp) <= 64 else None, seq)
                cursor = seq
            reported = item.get("cursor")
            if type(reported) is not int or reported != cursor:
                raise RemoteError("Remote script event cursor is inconsistent")
            stopping = current["desired"] == "stop" and current["phase"] != "draining"
            terminal = state in TERMINAL and not item.get("has_more") and not stopping
            detail = str(item.get("detail") or item.get("error") or "")[:512]
            if state == "failed" and not detail:
                last_error = db.execute("""SELECT message FROM device_script_events
                    WHERE run_id=? AND level='error' ORDER BY id DESC LIMIT 1""", (row["run_id"],)).fetchone()
                detail = last_error[0][:512] if last_error else "Remote run failed"
            iteration = item.get("iteration", current["iteration"])
            if type(iteration) is not int or not 0 <= iteration <= MAX_DEVICE:
                raise RemoteError("Invalid remote script iteration")
            if stopping and current["detail"]:
                detail = current["detail"]
            visible = "stopping" if current["desired"] == "stop" and not terminal else state
            if state in TERMINAL and not terminal and not stopping:
                visible = "syncing"
            changed = (cursor != current["cursor"] or visible != current["state"]
                       or detail != current["detail"] or iteration != current["iteration"])
            if changed or terminal:
                db.execute("""UPDATE device_script_runs SET cursor=?,iteration=?,state=?,detail=?,phase=?,updated_at=?
                    WHERE run_id=?""", (cursor, iteration, visible, detail, "done" if terminal else current["phase"],
                                          utc_now(), row["run_id"]))
                if terminal and not item["events"]:
                    event(db, row, "error" if state == "failed" else "info", detail or f"Run {state}")
