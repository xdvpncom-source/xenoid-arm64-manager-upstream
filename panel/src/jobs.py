"""Fleet operations built from the published installer and remote Xenoid CLI."""

import codecs
import hashlib
import json
import logging
import os
import re
import shlex
import sqlite3
import threading
import time
from collections import Counter, deque
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from apks import select_targets
from apk_replacement import replace_step
from panel_apk_install_mode_7fb835976296e88f1271ddb89a71d316cc46d7b2f76149a4b5bfb14217fc37f3 import install as install_apk_with_readback
from chrome_baseline import ChromeBaseline
from control_wire import PROXY_SOURCE_LIMIT
from remote import Cancelled, RemoteError
from panel_capacity_a3d40063a0e6dd5122e1c60ef458ed9e68587e5d38e4c248dd904ae7d35d216d import ensure_graphics_host, auto_capacity, updated as capacity_updated
GRAPHICS_BOOTSTRAP_DESCRIPTOR_SHA256='c4c40ddf340b310bf3937296e1a3639cc5594dfcc16ee42545275351a5c8c4f4'
from qa_resources import validate_qa_resources
from qa_graphics import validate_qa_graphics
from proxy_defaults import SCHEMA as PROXY_DEFAULT_SCHEMA, validate_default, STAGE_HOST_DEFAULT
from proxy_routing import validate_proxy_routing
from storage import utc_now

INSTALL_VERSION = "v0.1.54"
INSTALL_COMMAND = (
    "curl -fsSL https://raw.githubusercontent.com/xdvpncom-source/"
    f"xenoid-arm64-manager/{INSTALL_VERSION}/install.sh | sudo -H bash -s -- --accept-android-licenses"
)
ACTIONS = {"check", "install", "list", "create", "delete", "start", "stop", "command", "ssh_loop", "chrome_baseline", "qa_resources", "qa_graphics", "proxy_routing", "device_profile_policy"}
FLEET_LAUNCHER = "/usr/local/bin/xenoid-fleet"
PANEL_DEVICE_CREATE = Path(__file__).with_name("panel_device_create.py").read_text(encoding="utf-8")
PROXY_ACTIONS = {"proxy_set", "proxy_on", "proxy_off", "proxy_status"}
ACTIONS |= PROXY_ACTIONS
PROXY_KINDS = {"endpoint", "uri_list", "clash", "subscription"}
PROXY_ERRORS = {
    "source_invalid", "source_missing", "source_read_failed", "source_too_large", "source_file_invalid",
    "proxy_reconcile_failed", "proxy_disabled", "daemon_unreachable", "daemon_response_invalid",
    "proxy_engine_unavailable", "proxy_check_timeout", "off_unverified",
    "probe_timeout", "probe_failed", "proxy_outbound_unavailable", "probe_path_unverified",
}
PROXY_PHASES = {"starting", "quarantine", "quarantined", "prepared", "configured", "applying",
                "applied", "ready", "active", "disabled", "off", "error"}
PROXY_SOURCE_SCRIPT = '''set -eu
umask 077
source_file=$(mktemp /tmp/fleet-control-proxy.XXXXXXXXXX)
trap 'rm -f -- "$source_file"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$source_file"
device_id=$1
shift
xenoid-fleet run "$device_id" -- proxy set --source-file "$source_file" "$@"
'''
ADB_ENDPOINT = re.compile(r"127\.0\.0\.1:([1-9][0-9]{0,4})\Z")
DEVICE_NAME = re.compile(r"phone-([1-9][0-9]{0,25})\Z")
INSTANCE_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z")
CONTAINER_ID = re.compile(r"[0-9a-f]{64}\Z")
RESOURCE_TAG = re.compile(r"[0-9a-f]{12}\Z")
XENOID_ROOT = "/opt/xenoid-fleet/upstream"
DOCKER_FORMAT = (
    '[{{json .ID}},{{json .State}},{{json (.Label "dev.xenoid.owner")}},'
    '{{json (.Label "dev.xenoid.schema")}},{{json (.Label "dev.xenoid.instance_name")}},'
    '{{json (.Label "dev.xenoid.instance_id")}},{{json (.Label "dev.xenoid.resource_tag")}},{{json .Ports}}]'
)
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")
MAX_DEVICE = (1 << 53) - 1
MAX_JOBS = 40
LONG_OPERATION = 9_000
CANCELLED = "Stopped at a dispatch boundary. An SSH operation already submitted may have completed."
TRACKING_ERROR = "Could not save intermediate job results. Pending targets were cancelled and in-flight targets were drained."
LOGGER = logging.getLogger(__name__)


class InputError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def text_field(value, name, maximum=256, optional=False):
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or any(ord(char) < 32 for char in value):
        raise InputError(f"Invalid {name}")
    return value


def integer(value, name, low, high):
    if type(value) is not int or not low <= value <= high:
        raise InputError(f"{name} must be an integer between {low} and {high}")
    return value


def device_count(value, minimum=0):
    if value == "auto":
        return "auto"
    return integer(value, "device_count", minimum, 100)


def identifiers(values, name):
    if not isinstance(values, list) or len(values) > 100:
        raise InputError(f"{name} must be an array of up to 100 IDs")
    result = [integer(value, name, 1, MAX_DEVICE) for value in values]
    if len(result) != len(set(result)):
        raise InputError(f"{name} contains duplicate IDs")
    return result


def boolean(value, name):
    if type(value) is not bool:
        raise InputError(f"{name} must be a Boolean")
    return value


def proxy_parameters(data):
    source = data.get("source")
    if not isinstance(source, str) or not source.strip() or any(ord(char) < 32 and char not in "\t\r\n" for char in source):
        raise InputError("Provide a UTF-8 proxy source")
    try:
        raw = source.encode("utf-8")
    except UnicodeError as error:
        raise InputError("Provide a UTF-8 proxy source") from error
    if len(raw) > PROXY_SOURCE_LIMIT:
        raise InputError("The proxy source exceeds 64 KiB", 413)

    arguments = []
    kind = data.get("kind")
    if kind is not None:
        if not isinstance(kind, str) or kind not in PROXY_KINDS:
            raise InputError("Invalid Xenoid proxy source type")
        arguments.extend(("--kind", kind))
    name = text_field(data.get("name"), "proxy node name", optional=True)
    if name is not None:
        arguments.append("--name=" + name)
    for option in ("enable", "udp", "ipv6"):
        if not boolean(data.get(option, True), option):
            arguments.append("--no-" + option)
    if boolean(data.get("allow_insecure_http", False), "allow_insecure_http"):
        arguments.append("--allow-insecure-http")
    result = {"source": raw, "arguments": arguments}
    if boolean(data.get("save_default", False), "save_default"):
        try:
            result["global_default"] = validate_default({
                "schema": PROXY_DEFAULT_SCHEMA, "kind": kind, "source": source,
                "selectedNode": name or "", "enabled": boolean(data.get("enable", True), "enable"),
                "udpAllowed": boolean(data.get("udp", True), "udp"),
                "ipv6Allowed": boolean(data.get("ipv6", True), "ipv6"),
                "allowInsecureHttp": boolean(data.get("allow_insecure_http", False), "allow_insecure_http"),
            })
        except ValueError as error:
            raise InputError(str(error)) from error
        if "default_base_revision" in data:
            result["global_default_revision"] = integer(data["default_base_revision"], "default revision", 0, MAX_DEVICE)
    return result


def proxy_result(result):
    # Proxy source components can contain secrets. Persist only known codes and state fields.
    try:
        response = json.loads(result.stdout)
    except (UnicodeError, ValueError):
        response = {}
    if not isinstance(response, dict):
        response = {}
    if result.code or response.get("ok") is not True:
        code = response.get("code")
        reason = code if isinstance(code, str) and code in PROXY_ERRORS else "native proxy command failed"
        return False, reason

    details = []
    report = response.get("report")
    continuous = response.get("failurePolicy") is not None
    for key in ("configured", "enabled", "routingReady", "dataPlaneVerified"):
        value = response.get(key)
        if key == "dataPlaneVerified" and continuous and isinstance(report, dict):
            value = report.get(key)
        if type(value) is bool:
            details.append(f"{key}={str(value).lower()}")
    if continuous and isinstance(report, dict) and report.get("upstreamState") in {"unknown", "online", "retrying"}:
        details.append("lastDiagnostic=" + report["upstreamState"])
    phase = response.get("phase")
    if isinstance(phase, str) and phase in PROXY_PHASES:
        details.append(f"phase={phase}")
    return True, ", ".join(details)


def loop_parameters(data):
    commands = data.get("commands")
    if not isinstance(commands, list) or not 1 <= len(commands) <= 20:
        raise InputError("An SSH loop must contain 1 to 20 command lines")
    return {
        "commands": [text_field(command, "SSH command", 4096) for command in commands],
        "repeat_count": integer(data.get("repeat_count", 1), "repeat_count", 1, 10),
        "interval_seconds": integer(data.get("interval_seconds", 0), "interval_seconds", 0, 300),
        "stop_on_error": boolean(data.get("stop_on_error", True), "stop_on_error"),
    }


def loop_script(options):
    commands = options["commands"]
    rounds = options["repeat_count"]
    script = ["__fleet_panel_failed=0"]
    for iteration in range(1, rounds + 1):
        for index, command in enumerate(commands, 1):
            label = f"SSH loop round {iteration}/{rounds}, command {index}/{len(commands)}"
            script.extend((
                "printf '\\n%s\\n' " + shlex.quote(label),
                "if {",
                "  :",
                command,
                "} </dev/null; then",
                "  :",
                "else",
                "  __fleet_panel_rc=$?",
                "  printf 'SSH command exited with status %s\\n' \"$__fleet_panel_rc\" >&2",
                "  " + ('exit "$__fleet_panel_rc"' if options["stop_on_error"] else "__fleet_panel_failed=1"),
                "fi",
            ))
        if iteration < rounds and options["interval_seconds"]:
            script.append(f"sleep {options['interval_seconds']}")
    script.append('exit "$__fleet_panel_failed"')
    return ("\n".join(script) + "\n").encode()


def fleet_arguments(command):
    if isinstance(command, str):
        try:
            command = shlex.split(text_field(command, "Xenoid command", 4096))
        except ValueError as error:
            raise InputError("Invalid quoting in Xenoid command") from error
    if not isinstance(command, list) or not 1 <= len(command) <= 64:
        raise InputError("Provide one Xenoid command")
    for value in command:
        text_field(value, "Xenoid argument", 4096)
    if command[0].startswith("-"):
        raise InputError("Provide the Xenoid subcommand after the device selector")
    return command


def endpoint_supported(value):
    if not isinstance(value, str):
        return False
    match = ADB_ENDPOINT.fullmatch(value)
    return bool(match and int(match[1]) <= 65535)


def native_registry(ssh):
    result = ssh.root(["env", f"XENOID_PROJECT={XENOID_ROOT}", f"{XENOID_ROOT}/xenoid", "instance", "list"],
                      timeout=12, capture=262_144)
    try:
        payload = json.loads(result.stdout)
        if result.code or payload.get("ok") is not True or not isinstance(payload.get("instances"), list):
            raise ValueError
        if any(not isinstance(row, dict) or not isinstance(row.get("instanceName"), str) for row in payload["instances"]):
            raise ValueError
        return payload["instances"]
    except (AttributeError, TypeError, ValueError) as error:
        raise RemoteError("The native Xenoid registry could not be read. The prior inventory was retained.") from error


def registry_matches(row, name, instance_id, resource_tag):
    if (
        row.get("instanceName") != name or row.get("state") != "committed"
        or row.get("resourceTag") != resource_tag or row.get("ok") is False
        or not isinstance(instance_id, str) or not INSTANCE_ID.fullmatch(instance_id)
        or not isinstance(resource_tag, str) or not RESOURCE_TAG.fullmatch(resource_tag)
        or row.get("instanceId") not in (instance_id, instance_id[:8])
    ):
        return False
    # Xenoid publishes a UUID prefix and the SHA256 resource tag in instance list.
    # Bind a Docker label's full UUID to both values using the pinned v1 domain.
    expected = hashlib.sha256(b"xenoid-instance/v1\0" + instance_id.encode("ascii")).hexdigest()[:12]
    return resource_tag == expected


def owned_containers(ssh):
    result = ssh.root(["docker", "ps", "--all", "--no-trunc", "--filter", "label=dev.xenoid.owner=xenoid",
                       "--format", DOCKER_FORMAT], timeout=15, capture=1_048_576)
    try:
        rows = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        if result.code or any(not isinstance(row, list) or len(row) != 8
                              or not all(isinstance(field, str) for field in row) for row in rows):
            raise ValueError
        return rows
    except (TypeError, ValueError) as error:
        raise RemoteError("The Docker owner-label inventory could not be read") from error


def basic_device(row, containers, previous):
    name = row["instanceName"]
    number = int(DEVICE_NAME.fullmatch(name)[1])
    tag = row.get("resourceTag")
    info = {
        "id": number, "name": name, "status": "unknown", "model": None, "adb": None,
        "detail": "Live diagnostics unavailable in quick inventory.", "diagnostics": "unavailable",
        "instance_id": None, "resource_tag": tag if isinstance(tag, str) else None, "container_id": None,
    }
    if row.get("ok") is False or row.get("state") != "committed" or not isinstance(tag, str) or not RESOURCE_TAG.fullmatch(tag):
        info["detail"] = "Xenoid registry entry is incomplete or unhealthy."
        return info
    if containers is None:
        info["detail"] = "Docker runtime status unavailable."
        return info

    claims = [candidate for candidate in containers if candidate[4] == name or candidate[6] == tag]
    if not claims:
        info.update(status="stopped", detail="No owned runtime container is present.")
        return info
    if len(claims) != 1:
        info["detail"] = "Runtime ownership is ambiguous."
        return info
    identifier, state, owner, schema, registered_name, full_id, resource_tag, ports = claims[0]
    cached_id = previous.get("instance_id") if previous and previous.get("resource_tag") == tag else None
    if (
        not CONTAINER_ID.fullmatch(identifier) or owner != "xenoid" or schema != "1"
        or registered_name != name or not registry_matches(row, name, full_id, resource_tag)
        or (cached_id is not None and full_id != cached_id)
    ):
        info["detail"] = "Runtime ownership does not match the Xenoid registry."
        return info
    live = state == "running"
    slot = row.get("slot")
    endpoint = f"127.0.0.1:{5555 + slot}" if type(slot) is int and slot >= 0 else None
    if not live or not endpoint_supported(endpoint) or not any(binding.strip().startswith(endpoint + "->")
                                                               and binding.strip().endswith("/tcp") for binding in ports.split(",")):
        endpoint = None
    info.update(status="running" if live else "stopped" if state in {"exited", "created", "dead"} else "unknown",
                instance_id=full_id, container_id=identifier, adb=endpoint)
    if previous and previous.get("container_id") == identifier and previous.get("instance_id") == full_id:
        info["model"] = previous.get("model")
    return info


class Transcript:
    def __init__(self, storage, job_id, event, multi):
        self.storage = storage
        self.job_id = job_id
        self.event = event
        self.multi = multi
        self.output = ""
        self.last_flush = 0
        self.lock = threading.Lock()

    def check(self):
        if self.event.is_set():
            raise Cancelled(CANCELLED)

    def append(self, text, force=False):
        with self.lock:
            transcript = self.output + text
            if len(transcript) > 120_000:
                transcript = "[Earlier output omitted]\n" + transcript[-119_974:]
            self.output = transcript
            if force or time.monotonic() - self.last_flush > 0.75:
                try:
                    self.storage.update_job(self.job_id, output=self.output)
                except sqlite3.Error:
                    # A progress write is best effort. It must not close an in-flight SSH channel.
                    pass
                self.last_flush = time.monotonic()


class Journal:
    def __init__(self, transcript, host_id):
        self.transcript = transcript
        self.prefix = f"[Host #{host_id}] " if transcript.multi else ""
        self.secret = None
        self.device_results = {}

    def check(self):
        self.transcript.check()

    def redact(self, text):
        clean = ANSI.sub("", text)
        if self.secret:
            clean = clean.replace(self.secret, "[redacted]")
        return "".join(char for char in clean if char in "\n\t" or ord(char) >= 32)

    def write(self, text, force=False):
        clean = self.redact(text)
        prefixed = "".join(self.prefix + line for line in clean.splitlines(keepends=True))
        if prefixed and not prefixed.endswith("\n"):
            prefixed += "\n"
        self.transcript.append(prefixed, force)

    def ring(self):
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        remainder = ""

        def stream(chunk):
            nonlocal remainder
            remainder += decoder.decode(chunk, final=not chunk)
            remainder = remainder.replace("\r", "\n")
            lines, separator, tail = remainder.rpartition("\n")
            if separator:
                self.write(lines + "\n")
                remainder = tail
            if not chunk and remainder:
                self.write(remainder + "\n")
                remainder = ""
            if len(remainder) > 131072:
                remainder = "[oversized output line omitted]"
        return stream


@dataclass(frozen=True)
class HostTask:
    job_id: int
    host_id: int
    action: str
    selected: list
    parameters: dict
    transcript: Transcript
    result: Future


def target_result(status, error=None, started_at=None):
    return {"status": status, "error": error, "started_at": started_at, "finished_at": utc_now()}


class Jobs:
    def __init__(self, storage, pool, *, on_inventory=None):
        self.storage = storage
        self.pool = pool
        self.on_inventory = on_inventory
        self.chrome_baseline = ChromeBaseline.configured()
        workers = int(os.environ.get("FLEET_CONTROL_WORKERS", "6"))
        if not 1 <= workers <= 24:
            raise ValueError("FLEET_CONTROL_WORKERS must be between 1 and 24")
        self.worker_limit = workers
        self.executor = ThreadPoolExecutor(max_workers=MAX_JOBS, thread_name_prefix="fleet-job")
        self.host_executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="fleet-host")
        self.events = {}
        self.host_locks = {}
        self.pending_hosts = {}
        self.active_hosts = set()
        self.guard = threading.RLock()

    def host_lock(self, host_id):
        with self.guard:
            return self.host_locks.setdefault(host_id, threading.Lock())

    def _target_mapping(self, data):
        if "targets" in data:
            selection = data["targets"]
            if not isinstance(selection, list) or not 1 <= len(selection) <= 100:
                raise InputError("Select at least one registered host")
            targets = {}
            for item in selection:
                if not isinstance(item, dict):
                    raise InputError("Invalid host and device selection")
                host_id = integer(item.get("host_id"), "host_id", 1, MAX_DEVICE)
                if host_id in targets:
                    raise InputError("A host may occur only once")
                targets[host_id] = identifiers(item.get("device_ids", []), "device_ids")
            return targets
        hosts = identifiers(data.get("host_ids", []), "host_ids")
        if not hosts:
            raise InputError("Select at least one registered host")
        selected = identifiers(data.get("device_ids", []), "device_ids")
        return {host_id: selected for host_id in hosts}

    def submit(self, data):
        action = data.get("action")
        if not isinstance(action, str) or action not in ACTIONS:
            raise InputError("Unsupported job action")
        targets = self._target_mapping(data)
        parameters = {}
        if action in {"install", "create"}:
            if data.get("device_count") is not None:
                parameters["count"] = device_count(data["device_count"], 0 if action == "install" else 1)
        if action == "create":
            if "count" not in parameters and any(not ids for ids in targets.values()):
                raise InputError("Select device IDs or specify a device count")
            if "count" in parameters and any(targets.values()):
                raise InputError("Provide device IDs or a device count")
            profile = text_field(data.get("profile"), "remote profile path", 4096, optional=True)
            if profile and not profile.startswith("/"):
                raise InputError("The JSON profile must have an absolute path on the selected hosts")
            parameters["profile"] = profile
        if action == "delete":
            parameters["dry_run"] = boolean(data.get("dry_run", False), "dry_run")
            if not parameters["dry_run"] and data.get("confirm") is not True:
                raise InputError("Confirm permanent deletion before issuing the job")
        if action == "command":
            parameters["command"] = fleet_arguments(data.get("command"))
        if action == "device_profile_policy":
            saved = self.storage.get_device_profile_policy()
            if saved is None:
                raise InputError("Save a device profile policy before publishing it")
            parameters["device_profile_policy"] = saved["policy"]
        if action == "proxy_set":
            parameters = proxy_parameters(data)
        if action == "ssh_loop":
            if data.get("loop_id") is not None:
                loop_id = integer(data["loop_id"], "loop_id", 1, MAX_DEVICE)
                loop = self.storage.get_loop(loop_id)
                if loop is None:
                    raise InputError("Saved SSH loop was not found", 404)
                parameters = loop_parameters({**loop, **{key: data[key] for key in (
                    "repeat_count", "interval_seconds", "stop_on_error"
                ) if key in data}})
            else:
                parameters = loop_parameters(data)
        return self._submit(action, targets, parameters)

    def refresh_all(self):
        with self.guard:
            targets = {host["id"]: [] for host in self.storage.hosts()}
            return self._submit("list", targets, {}) if targets else None

    def register(self, host, count):
        with self.guard:
            if len(self.events) >= MAX_JOBS:
                raise InputError("The panel's job queue is full", 409)
            try:
                host_id = self.storage.put_host(host)
            except sqlite3.IntegrityError as error:
                raise InputError("This SSH host and port are already registered", 409) from error
            job = self._submit("install", {host_id: []}, {"count": count})
            return self.storage.get_host(host_id), job

    def submit_apk(self, apk_id, percent, library, selection=None, *, allow_recovery=True):
        allow_recovery = boolean(allow_recovery, "allow_recovery")
        with self.guard:
            apk = self.storage.get_apk(apk_id, private=True)
            if apk is None:
                raise InputError("Uploaded APK was not found", 404)
            if apk["job_id"] is not None and apk["job_id"] in self.events:
                raise InputError("This APK already has an active deployment", 409)
            hosts = self.storage.hosts()
            if selection is None:
                selected, target_count, total_count = select_targets(hosts, apk["sha256"], percent)
            else:
                requested = self._target_mapping({"targets": selection})
                available = {(h["id"], d["id"]): d for h in hosts for d in h["devices"]}
                selected = {}
                for host_id, device_ids in requested.items():
                    if not device_ids:
                        raise InputError("Choose explicit device IDs on each selected host")
                    selected[host_id] = {}
                    for device_id in device_ids:
                        device = available.get((host_id, device_id))
                        if (not device or not INSTANCE_ID.fullmatch(device.get("instance_id") or "")
                                or not RESOURCE_TAG.fullmatch(device.get("resource_tag") or "")):
                            raise InputError(f"Host {host_id}, device {device_id} lacks a verified identity. "
                                             "Refresh inventory.", 409)
                        selected[host_id][device_id] = {k: device[k] for k in ("instance_id", "resource_tag")}
                target_count = sum(len(ids) for ids in requested.values())
                total_count = len(available)
            targets = {host_id: sorted(devices) for host_id, devices in sorted(selected.items())}
            deployment = {"id": apk_id, "percent": percent if selection is None else apk["percent"],
                          "selection_mode": "percent" if selection is None else "devices",
                          "selected_count": target_count, "total_count": total_count,
                          "targets": [{"host_id": host, "device_ids": ids} for host, ids in targets.items()]}
            job = None
            if targets:
                source = library.path(apk["blob"])
                if not source.is_file():
                    raise InputError("The uploaded APK file is missing", 409)
                job = self._submit("apk_install", targets, {"source": source, "apk_id": apk_id, "sha256": apk["sha256"],
                                                             "identities": selected,
                                                             "allow_recovery": allow_recovery}, apk_deployment=deployment)
            else:
                self.storage.set_apk_deployment(deployment)
            return {"apk": self.storage.get_apk(apk_id), "job": job,
                    "selected_count": target_count, "total_count": total_count}

    def _submit(self, action, targets, parameters, apk_deployment=None):
        with self.guard:
            if action in {"install", "create", "start", "command"}:
                profile_policy = self.storage.get_device_profile_policy()
                parameters = {**parameters, "device_profile_policy": profile_policy["policy"] if profile_policy else None}
            if action in {"install", "create"}:
                settings = self.storage.provisioning_settings()
                parameters = {**parameters, **settings,
                              "proxy_default": self.storage.proxy_default(private=True)
                              if (settings.get("proxy_default") or {}).get("configured") else None}
            elif action in {"start", "qa_resources", "qa_graphics", "proxy_routing"} or (
                    action == "command" and parameters.get("command", [None])[0] in {"up", "start", "recreate"}):
                settings = self.storage.provisioning_settings()
                parameters = {**parameters, "qa_resources": settings["qa_resources"],
                              "proxy_routing": settings["proxy_routing"], "qa_graphics": settings["qa_graphics"]}
            elif action in {"proxy_set", "proxy_on"}:
                parameters = {**parameters, "proxy_routing": self.storage.provisioning_settings()["proxy_routing"]}
            if len(self.events) >= MAX_JOBS:
                raise InputError("The panel's job queue is full", 409)
            for host_id in targets:
                if self.storage.get_host(host_id) is None:
                    raise InputError("Registered SSH host was not found", 404)
            if action == "proxy_set" and parameters.get("global_default") is not None:
                try:
                    self.storage.save_proxy_default(parameters["global_default"], parameters.get("global_default_revision"))
                except ValueError as error:
                    raise InputError(str(error), 409) from error
            if apk_deployment is None:
                job_id = self.storage.put_job(action, list(targets))
            else:
                job_id = self.storage.put_job(action, list(targets), apk_deployment=apk_deployment)
            self.storage.update_job(job_id, status="running", started_at=utc_now())
            accepted = self.storage.get_job(job_id)
            event = threading.Event()
            transcript = Transcript(self.storage, job_id, event, multi=len(targets) > 1)
            tasks = [HostTask(job_id, host_id, action, selected, parameters, transcript, Future())
                     for host_id, selected in targets.items()]
            futures = {task.result: task.host_id for task in tasks}
            self.events[job_id] = event
            try:
                self.executor.submit(self._execute, job_id, transcript, futures)
            except RuntimeError as error:
                self.storage.update_job(job_id, status="failed", error="Fleet controller is shutting down",
                                        finished_at=utc_now())
                self.events.pop(job_id, None)
                raise InputError("Fleet controller is shutting down", 503) from error
            # Reserve every host queue slot before allowing the next submission into this guard.
            for task in tasks:
                self.pending_hosts.setdefault(task.host_id, deque()).append(task)
            self._dispatch_hosts()
            return accepted

    def cancel(self, job_id):
        with self.guard:
            job = self.storage.get_job(job_id)
            if job is None:
                raise InputError("Job was not found", 404)
            event = self.events.get(job_id)
            if event is not None and job["status"] in {"queued", "running"}:
                event.set()
                self._cancel_pending(job_id)
                if job["status"] == "queued":
                    self.storage.update_job(job_id, status="cancelled", cancel_requested=True, finished_at=utc_now())
                else:
                    self.storage.update_job(job_id, cancel_requested=True)
            return self.storage.get_job(job_id)

    def remove_host(self, host_id):
        with self.guard:
            if any(host_id in job["host_ids"] for job in self.storage.jobs(active=True)):
                raise InputError("Finish or cancel this host's active jobs before removing it", 409)
            if not self.storage.delete_host(host_id):
                raise InputError("Registered SSH host was not found", 404)
        self.pool.forget(host_id)

    def _cancel_pending(self, job_id, reason="Cancelled before this target was dispatched."):
        for host_id, pending in list(self.pending_hosts.items()):
            remaining = deque()
            for task in pending:
                if task.job_id == job_id:
                    task.result.set_result(target_result("cancelled", reason))
                else:
                    remaining.append(task)
            if remaining:
                self.pending_hosts[host_id] = remaining
            else:
                del self.pending_hosts[host_id]

    def _dispatch_hosts(self):
        for host_id in tuple(self.pending_hosts):
            if len(self.active_hosts) == self.worker_limit:
                break
            if host_id in self.active_hosts:
                continue
            pending = self.pending_hosts[host_id]
            task = pending.popleft()
            if not pending:
                del self.pending_hosts[host_id]
            self.active_hosts.add(host_id)
            try:
                self.host_executor.submit(self._run_host, task)
            except RuntimeError:
                self.active_hosts.remove(host_id)
                task.result.set_result(target_result("failed", "Fleet host workers are shutting down"))
                for queued in self.pending_hosts.values():
                    for unsent in queued:
                        unsent.result.set_result(target_result("failed", "Fleet host workers are shutting down"))
                self.pending_hosts.clear()
                break

    def _run_host(self, task):
        try:
            result = self._execute_host(task)
        except Exception:
            result = target_result("failed", "Unexpected error in the panel worker")
        with self.guard:
            self.active_hosts.remove(task.host_id)
            task.result.set_result(result)
            self._dispatch_hosts()

    def _execute(self, job_id, transcript, futures):
        results = {}
        tracking_failed = False
        for future in as_completed(futures):
            host_id = futures[future]
            try:
                result = future.result()
                results[host_id] = result
                if result["status"] == "cancelled" and result["started_at"] is None:
                    transcript.append(f"[Host #{host_id}] {result['error']}\n", force=True)
                if not tracking_failed:
                    self.storage.update_job(job_id, host_results=results)
            except Exception:
                results.setdefault(host_id, target_result("failed", "The host result could not be read"))
                if tracking_failed:
                    continue
                tracking_failed = True
                with self.guard:
                    transcript.event.set()
                    self._cancel_pending(job_id, "Cancelled before dispatch after a job progress storage error.")
                transcript.append("Job progress could not be saved. Waiting for in-flight targets to finish.\n", force=True)

        # Every Future completes only after its host lock is released or it is cancelled before dispatch.
        counts = Counter(result["status"] for result in results.values())
        if tracking_failed:
            status, error = "failed", TRACKING_ERROR
        elif counts["cancelled"]:
            status, error = "cancelled", CANCELLED
        elif counts["failed"]:
            status = "failed"
            error = next(iter(results.values()))["error"] if len(results) == 1 else f"{counts['failed']} target(s) failed"
        else:
            status, error = "succeeded", None
        if len(results) > 1:
            transcript.append(f"Targets complete: {counts['succeeded']} succeeded, {counts['failed']} failed, "
                              f"{counts['cancelled']} cancelled.\n", force=True)
        for attempt in range(3):
            try:
                with self.guard:
                    self.storage.update_job(job_id, status=status, output=transcript.output, error=error,
                                            host_results=results, finished_at=utc_now())
                    self.events.pop(job_id, None)
                return
            except sqlite3.Error:
                if attempt < 2:
                    time.sleep(0.1 * (attempt + 1))
        LOGGER.error("Job %s has settled but its final result could not be saved", job_id)

    def _execute_host(self, task):
        host_id = task.host_id
        log = Journal(task.transcript, host_id)
        started_at = None
        status, error = "succeeded", None
        try:
            log.check()
            lock = self.host_lock(host_id)
            while not lock.acquire(timeout=0.5):
                log.check()
            try:
                log.check()
                started_at = utc_now()
                host = self.storage.get_host(host_id, private=True)
                if host is None:
                    raise RemoteError("Host registration was removed")
                log.secret = host["password"]
                log.write(f"[{host['name']}] {host['hostname']}:{host['port']}\n", force=True)
                try:
                    connection = self.pool.get(host)
                except RemoteError as connection_error:
                    self.storage.update_host(host_id, state="offline", last_checked=utc_now(),
                                             last_error=log.redact(str(connection_error)))
                    raise
                self.storage.update_host(host_id, state="online", last_checked=utc_now(), last_error=None)
                try:
                    self._operate(host, connection, task.action, task.selected, task.parameters, log)
                except Cancelled:
                    raise
                except RemoteError as operation_error:
                    self.storage.update_host(host_id, state="error", last_checked=utc_now(),
                                             last_error=log.redact(str(operation_error)))
                    raise
            finally:
                lock.release()
        except Cancelled:
            status, error = "cancelled", CANCELLED
        except (RemoteError, OSError) as failure:
            status, error = "failed", log.redact(str(failure))
        if started_at is not None and task.transcript.multi:
            log.write(f"Target {status}" + (f": {error}" if error else "") + "\n", force=True)
        elif error and started_at is not None:
            log.write(f"Error: {error}\n", force=True)
        result = target_result(status, error, started_at)
        if task.action in {"apk_install", "apk_uninstall"}:
            if error is not None:
                for device_id in task.selected:
                    log.device_results.setdefault(device_id, {"status": status, "error": error})
            result["device_results"] = log.device_results
        return result

    def _fleet(self, ssh, arguments, log, timeout=LONG_OPERATION, launcher="xenoid-fleet", description=None):
        log.check()
        log.write("$ " + (description or shlex.join([launcher, *arguments])) + "\n", force=True)
        stream = log.ring()
        try:
            result = ssh.root([launcher, *arguments], timeout=timeout, capture=None, log=stream)
        finally:
            stream(b"")
        log.check()
        if result.code:
            raise RemoteError(f"xenoid-fleet exited with status {result.code}")
        return result

    def _present(self, host, ssh, log):
        log.check()
        result = ssh.exec("command -v xenoid-fleet >/dev/null 2>&1", timeout=20)
        installed = result.code == 0
        self.storage.update_host(host["id"], installed=installed, last_checked=utc_now())
        return installed

    def _host_details(self, host, ssh, log):
        log.check()
        result = ssh.exec(
            "uname -m; . /etc/os-release; printf '%s\\n' \"$PRETTY_NAME\"; uptime -p",
            timeout=20, capture=16384,
        )
        if result.code == 0:
            fields = result.stdout.decode(errors="replace").splitlines()
            self.storage.update_host(host["id"], details=dict(zip(("architecture", "os", "uptime"), fields)))

    def _inventory(self, host, ssh, log):
        log.check()
        log.write("Reading the native Xenoid registry and Docker owner labels.\n", force=True)
        rows = native_registry(ssh)
        log.check()
        try:
            containers = owned_containers(ssh)
        except Cancelled:
            raise
        except RemoteError as error:
            log.write(f"Runtime status unavailable: {error}\n")
            containers = None
        cached = self.storage.get_host(host["id"])
        previous = {item["id"]: item for item in cached["devices"]}
        devices = {}
        for row in rows:
            match = DEVICE_NAME.fullmatch(row["instanceName"])
            if not match:
                continue
            number = int(match[1])
            if number in devices:
                raise RemoteError("The native Xenoid registry returned duplicate device IDs. The prior inventory was retained.")
            devices[number] = basic_device(row, containers, previous.get(number))
        devices = [devices[number] for number in sorted(devices)]
        self.storage.update_host(host["id"], devices=devices, installed=True, last_checked=utc_now())
        log.write(f"Read {len(devices)} registered device(s).\n", force=True)
        try:
            from device_profile_transport import fetch_profiles
            profiles = fetch_profiles(ssh, devices)
            for item in profiles:
                if item.get("error") or not item.get("profile"):
                    continue
                self.storage.capture_device_profile(host["id"], item["device_id"], item["instance_id"],
                    item["resource_tag"], item["profile"], captured_at=item.get("captured_at"),
                    source="native-effective-json", runtime_display=item.get("runtime_display"))
                applied = item.get("applied")
                if applied:
                    self.storage.record_device_profile_application(host["id"], item["device_id"],
                        item["instance_id"], item["resource_tag"], applied["policy_revision"],
                        applied["operation_key"], "applied", profile=item["profile"],
                        observed_at=applied.get("applied_at"), runtime_display=item.get("runtime_display"),
                        field_audit=applied.get("field_audit"), audit_sha256=applied.get("audit_sha256"),
                        application_status=applied.get("application_status", "applied"))
            log.write(f"Recorded {sum(bool(item.get('profile')) for item in profiles)} native device profile(s).\n", force=True)
        except (ImportError, ValueError, RemoteError, OSError) as error:
            log.write(f"Native profile capture is pending: {error}\n", force=True)
        if self.on_inventory and containers is not None:
            try:
                started = self.on_inventory(host["id"], devices)
            except sqlite3.Error:
                LOGGER.exception("Unable to queue startup script for host %d", host["id"])
                log.write("Startup script could not be queued. Refresh the inventory to retry.\n", force=True)
            else:
                if started:
                    log.write(f"Queued startup script for {started} device(s).\n", force=True)
        return devices

    def _install(self, host, ssh, log, install_only=False):
        log.check()
        self.storage.update_host(host["id"], install_retry=True)
        if not host.get("devices") and not host.get("installed"):
            from panel_prebuilt_09cad85eaa34199e28d3e8ae0486c239b49a45d42bf230d7b857ba3da8c1ef2c import prepare_tools
            prepare_tools(ssh, log)
        command = INSTALL_COMMAND + (" --install-only" if install_only else "")
        log.write("$ " + command + "\n", force=True)
        stream = log.ring()
        try:
            result = ssh.root(["bash", "-o", "pipefail", "-c", command], timeout=14_400,
                              capture=None, log=stream)
        finally:
            stream(b"")
        if result.code == 0:
            self.storage.update_host(host["id"], install_retry=False, installed=True, last_checked=utc_now())
        else:
            self._present(host, ssh, log)
            raise RemoteError(f"The published {INSTALL_VERSION} installer exited with status {result.code}")
        log.check()

    def _fleet_wrapper_current(self, ssh):
        result = ssh.root([FLEET_LAUNCHER, "--version"], timeout=15, capture=2048)
        return result.code == 0 and result.stdout.strip() == f"xenoid-fleet {INSTALL_VERSION}".encode()

    def _ensure_fleet_wrapper(self, host, ssh, log):
        if not self._fleet_wrapper_current(ssh):
            self._install(host, ssh, log, install_only=True)
            if not self._fleet_wrapper_current(ssh):
                raise RemoteError("The installed Xenoid Fleet wrapper could not be verified for device setup")

    def _prepare_chrome(self, host, ssh, log):
        if self.chrome_baseline is None:
            raise RemoteError("A private Chrome baseline archive is not configured on the controller")
        self.chrome_baseline.validate(log.check)
        log.check()
        self._ensure_fleet_wrapper(host, ssh, log)
        self.chrome_baseline.stage(ssh, log)

    def _configure_qa_resources(self, ssh, profile, log):
        profile = validate_qa_resources(profile)
        log.check()
        log.write("Saving panel QA resource defaults for new devices and container starts.\n", force=True)
        result = ssh.root(
            [FLEET_LAUNCHER, "qa", "configure", "--json-stdin"],
            stdin=(json.dumps(profile, sort_keys=True, allow_nan=False) + "\n").encode(),
            timeout=60, capture=16_384,
        )
        log.check()
        if result.code:
            raise RemoteError(f"QA resource configuration exited with status {result.code}")

    def _configure_proxy_default(self, ssh, profile, log):
        if profile is None:
            return
        profile = validate_default(profile)
        log.check()
        log.write("Saving the private panel proxy default before native device creation.\n", force=True)
        result = ssh.root(["python3", "-B", "-c", STAGE_HOST_DEFAULT],
                          stdin=(json.dumps(profile, sort_keys=True, allow_nan=False) + "\n").encode(),
                          timeout=60, capture=4096)
        log.check()
        if result.code:
            raise RemoteError("Private host proxy default could not be saved")
        try:
            receipt = json.loads(result.stdout)
        except (ValueError, UnicodeError):
            raise RemoteError("Private host proxy default receipt was invalid") from None
        if receipt.get("ok") is not True or receipt.get("source_sha256") != hashlib.sha256(profile["source"].encode()).hexdigest():
            raise RemoteError("Private host proxy default receipt did not match")

    def _configure_qa_graphics(self, ssh, profile, log):
        profile = validate_qa_graphics(profile)
        log.check()
        result = ssh.root([FLEET_LAUNCHER, "graphics", "configure", "--json-stdin"],
                          stdin=(json.dumps(profile, sort_keys=True, allow_nan=False) + "\n").encode(),
                          timeout=30, capture=16384)
        if result.code:
            raise RemoteError("The reported renderer default could not be saved on this host")
        log.write("Saved the independent reported renderer default for current and future devices.\n", force=True)

    def _configure_device_profile_policy(self, ssh, policy, log):
        if policy is None:
            return
        log.check()
        program = '''import json,os,sys,tempfile
from pathlib import Path
sys.path.insert(0,"/opt/xenoid-fleet/panel-scripts")
from qa_device_profile import validate_policy
policy=validate_policy(json.load(sys.stdin))
path=Path("/etc/xenoid-fleet/device-profile-policy.json")
path.parent.mkdir(parents=True,exist_ok=True)
fd,name=tempfile.mkstemp(prefix=".device-profile-policy.",dir=str(path.parent))
try:
 with os.fdopen(fd,"w") as stream:
  os.fchmod(stream.fileno(),0o600);json.dump(policy,stream,sort_keys=True,allow_nan=False);stream.write("\\n");stream.flush();os.fsync(stream.fileno())
 os.replace(name,path)
 directory=os.open(str(path.parent),os.O_RDONLY)
 try:os.fsync(directory)
 finally:os.close(directory)
finally:
 if os.path.exists(name):os.unlink(name)
print(json.dumps({"ok":True,"revision":policy["revision"],"enabled":policy["enabled"]}))
'''
        result = ssh.root(["python3", "-c", program],
                          stdin=(json.dumps(policy, sort_keys=True, allow_nan=False)+"\n").encode(),
                          timeout=30, capture=16384)
        if result.code:
            raise RemoteError("The device profile policy could not be installed on this host")
        log.write("Saved device profile policy; it will apply after the next selected regeneration.\n", force=True)

    def _configure_proxy_routing(self, ssh, policy, log):
        policy = validate_proxy_routing(policy)
        log.check()
        log.write("Saving panel domain exceptions for current and future devices.\n", force=True)
        result = ssh.root(
            [FLEET_LAUNCHER, "proxy-routing", "configure", "--json-stdin"],
            stdin=(json.dumps(policy, sort_keys=True, allow_nan=False) + "\n").encode(),
            timeout=60, capture=16_384,
        )
        log.check()
        if result.code:
            raise RemoteError(f"Proxy routing configuration exited with status {result.code}")

    def _device_capacity(self, ssh, requested, log, *, install=False):
        result = ssh.root([FLEET_LAUNCHER, "capacity", "--json"], timeout=30, capture=16384)
        try:
            report = json.loads(result.stdout)
            recommended = report["recommended_count"]
            if (result.code or report.get("schema") != "dev.xenoid.fleet.capacity/v1"
                    or report.get("ok") is not True or type(recommended) is not int
                    or recommended < 0):
                raise ValueError("invalid capacity report")
        except (ValueError, KeyError, TypeError):
            raise RemoteError("Could not verify fresh-device capacity on this host") from None
        minimum = 0 if install else 1
        if requested != "auto" and (type(requested) is not int or not minimum <= requested <= 100):
            raise RemoteError(f"Device count must be auto or an integer from {minimum} to 100")
        count = auto_capacity(ssh, report) if requested == "auto" else requested
        if requested == "auto" and report.get("swap_capacity_ok") is not True:
            raise RemoteError("Automatic capacity requires the configured host swap reserve")
        log.write(f"Fresh-device capacity: {recommended} recommended; {count} selected.\n", force=True)
        if count > recommended:
            log.write("Explicit count override exceeds the reserved CPU/RAM capacity.\n", force=True)
        per_device = report.get("per_device", {})
        host = report.get("host", {})
        if (type(per_device.get("swap_limit_bytes")) is int and type(host.get("swap_total_bytes")) is int
                and count * per_device["swap_limit_bytes"] > host["swap_total_bytes"]):
            log.write("Selected device swap limits exceed available host swap.\n", force=True)
        return count

    def _create_devices(self, host, ssh, arguments, log, auto_install_chrome, qa_resources, proxy_routing,
                        device_profile_policy=None, proxy_default=None, qa_graphics=None, *, prebuilt=None):
        qa_resources = validate_qa_resources(qa_resources)
        if qa_resources.get("render_fps") != 15:
            raise RemoteError("Fresh Pixel 6a creation requires the explicit fresh resource configuration; legacy settings were preserved")
        self._ensure_fleet_wrapper(host, ssh, log)
        ensure_graphics_host(host["id"], ssh, log, descriptor_sha256=GRAPHICS_BOOTSTRAP_DESCRIPTOR_SHA256, error=RemoteError)
        if prebuilt is None and not host.get("devices"):
            from panel_capacity_a3d40063a0e6dd5122e1c60ef458ed9e68587e5d38e4c248dd904ae7d35d216d import prepare as prepare_prebuilt
            prebuilt = _managed_cache(prepare_prebuilt(ssh, log), qa_graphics)
        create_source = (_prebuilt_create_source(PANEL_DEVICE_CREATE) if prebuilt or capacity_updated(ssh) else PANEL_DEVICE_CREATE)
        digest = "-"
        if auto_install_chrome:
            self._prepare_chrome(host, ssh, log)
            digest = self.chrome_baseline.expected
        else:
            self._ensure_fleet_wrapper(host, ssh, log)
            log.write("Automatic Chrome installation is off.\n", force=True)
        self._configure_proxy_default(ssh, proxy_default, log)
        self._configure_proxy_routing(ssh, proxy_routing, log)
        self._configure_qa_resources(ssh, qa_resources, log)
        self._configure_qa_graphics(ssh, validate_qa_graphics({} if qa_graphics is None else qa_graphics), log)
        self._configure_device_profile_policy(ssh, device_profile_policy, log)
        return self._fleet(
            ssh, ["-c", create_source, INSTALL_VERSION, digest, *arguments],
            log, launcher="/usr/bin/python3", description=shlex.join(["panel-device-create", *arguments]),
            timeout=float("inf"),
        )

    def _operate(self, host, ssh, action, ids, parameters, log):
        if action == "apk_uninstall":
            from apk_uninstall import uninstall
            return uninstall(self.storage, host, ssh, ids, parameters, log)
        import upstream_panel
        if upstream_panel.dispatch(self, host, ssh, action, ids, parameters, log):
            return
        if action == "device_profile_policy":
            self._ensure_fleet_wrapper(host, ssh, log)
            self._configure_device_profile_policy(ssh, parameters["device_profile_policy"], log)
            return
        if action == "apk_install":
            self._install_apk(host, ssh, ids, parameters, log)
            return
        if action in PROXY_ACTIONS:
            if action in {"proxy_set", "proxy_on"}:
                self._ensure_fleet_wrapper(host, ssh, log)
                self._configure_proxy_routing(ssh, parameters["proxy_routing"], log)
                if action == "proxy_set":
                    self._configure_proxy_default(ssh, parameters.get("global_default"), log)
            self._proxy(ssh, action, ids, parameters, log)
            return
        if action == "ssh_loop":
            self._loop(ssh, parameters, log)
            return
        if action == "chrome_baseline":
            self._prepare_chrome(host, ssh, log)
            log.write("The approved Chrome baseline is ready for native Fleet startup.\n", force=True)
            return
        if action == "qa_resources":
            self._ensure_fleet_wrapper(host, ssh, log)
            self._configure_qa_resources(ssh, parameters["qa_resources"], log)
            selector = ",".join(map(str, ids)) if ids else "all"
            self._fleet(ssh, ["qa", "reconcile", selector, "--force"], log, timeout=float("inf"))
            return
        if action == "qa_graphics":
            self._ensure_fleet_wrapper(host, ssh, log)
            self._configure_qa_graphics(ssh, parameters["qa_graphics"], log)
            selector = ",".join(map(str, ids)) if ids else "all"
            self._fleet(ssh, ["graphics", "reconcile", selector], log, timeout=float("inf"))
            return
        if action == "proxy_routing":
            self._ensure_fleet_wrapper(host, ssh, log)
            self._configure_proxy_routing(ssh, parameters["proxy_routing"], log)
            selector = ",".join(map(str, ids)) if ids else "all"
            self._fleet(ssh, ["proxy-routing", "reconcile", selector, "--timeout", "0"],
                        log, timeout=float("inf"))
            return
        if action in {"check", "install", "list"}:
            self._host_details(host, ssh, log)
            installed = self._present(host, ssh, log)
            required_devices = parameters.get("count", "auto" if action == "install" else 0)
            if action == "install" and (not installed or host["install_retry"]):
                self._install(host, ssh, log, install_only=True)
                installed = True
            if not installed:
                self.storage.update_host(host["id"], devices=[])
                log.write("Xenoid Fleet is not installed on this host.\n", force=True)
                return
            if action == "install":
                self._ensure_fleet_wrapper(host, ssh, log)
                ensure_graphics_host(host["id"], ssh, log, descriptor_sha256=GRAPHICS_BOOTSTRAP_DESCRIPTOR_SHA256, error=RemoteError)
                prebuilt = False
                if not host.get("devices"):
                    from panel_capacity_a3d40063a0e6dd5122e1c60ef458ed9e68587e5d38e4c248dd904ae7d35d216d import prepare as prepare_prebuilt
                    prebuilt = _managed_cache(prepare_prebuilt(ssh, log), parameters.get("qa_graphics"))
                required_devices = self._device_capacity(ssh, required_devices, log, install=True)
                self._configure_proxy_routing(ssh, parameters["proxy_routing"], log)
                self._configure_qa_resources(ssh, parameters["qa_resources"], log)
                self._configure_qa_graphics(ssh, parameters["qa_graphics"], log)
                self._configure_device_profile_policy(ssh, parameters.get("device_profile_policy"), log)
                self._configure_proxy_default(ssh, parameters.get("proxy_default"), log)
            devices = self._inventory(host, ssh, log)
            missing = sorted(set(range(1, required_devices + 1)) - {item["id"] for item in devices})
            if missing:
                self._create_devices(host, ssh, [",".join(map(str, missing))], log,
                                     parameters["auto_install_chrome"], parameters["qa_resources"],
                                     parameters["proxy_routing"], parameters.get("device_profile_policy"),
                                     parameters.get("proxy_default"), parameters.get("qa_graphics"), prebuilt=prebuilt if action == "install" else None)
                self._inventory(host, ssh, log)
            return
        selector = ",".join(map(str, ids)) if ids else "all"
        if action == "create":
            if "count" in parameters:
                self._ensure_fleet_wrapper(host, ssh, log)
                count = self._device_capacity(ssh, parameters["count"], log)
                devices = self._inventory(host, ssh, log)
                ids = sorted(set(range(1, count + 1)) - {item["id"] for item in devices})
                if not ids:
                    self._ensure_fleet_wrapper(host, ssh, log)
                    self._configure_proxy_routing(ssh, parameters["proxy_routing"], log)
                    self._configure_qa_resources(ssh, parameters["qa_resources"], log)
                    self._configure_qa_graphics(ssh, parameters["qa_graphics"], log)
                    self._configure_device_profile_policy(ssh, parameters.get("device_profile_policy"), log)
                    self._configure_proxy_default(ssh, parameters.get("proxy_default"), log)
                    log.write("All requested device IDs are already registered.\n", force=True)
                    return
                selector = ",".join(map(str, ids))
            arguments = [selector]
            if parameters["profile"]:
                arguments.append(parameters["profile"])
        elif action == "delete":
            arguments = ["delete", selector, "--dry-run" if parameters["dry_run"] else "--yes"]
        else:
            command = parameters.get("command") or ["up" if action == "start" else "stop"]
            arguments = ["run", selector, "--", *command]
        operation = None
        try:
            if action == "create":
                self._create_devices(host, ssh, arguments, log, parameters["auto_install_chrome"],
                                     parameters["qa_resources"], parameters["proxy_routing"],
                                     parameters.get("device_profile_policy"), parameters.get("proxy_default"),
                                     parameters.get("qa_graphics"))
            else:
                if "qa_resources" in parameters:
                    self._ensure_fleet_wrapper(host, ssh, log)
                    self._configure_proxy_routing(ssh, parameters["proxy_routing"], log)
                    self._configure_qa_resources(ssh, parameters["qa_resources"], log)
                    self._configure_qa_graphics(ssh, parameters["qa_graphics"], log)
                    self._configure_device_profile_policy(ssh, parameters.get("device_profile_policy"), log)
                self._fleet(ssh, arguments, log,
                            timeout=float("inf") if "qa_resources" in parameters else LONG_OPERATION)
        except Cancelled:
            raise
        except RemoteError as error:
            operation = error
        if action in {"start", "stop", "create", "delete"} and not parameters.get("dry_run"):
            try:
                self._inventory(host, ssh, log)
            except Cancelled:
                raise
            except RemoteError as error:
                if operation is None:
                    raise
                log.write(f"Inventory refresh also failed: {error}\n", force=True)
        if operation:
            raise operation

    def _proxy(self, ssh, action, ids, parameters, log):
        log.check()
        if not ids:
            matches = [DEVICE_NAME.fullmatch(row["instanceName"]) for row in native_registry(ssh)]
            ids = sorted(int(match[1]) for match in matches if match)
            if len(ids) != len(set(ids)):
                raise RemoteError("The native Xenoid registry returned duplicate device IDs")
        if not ids:
            log.write("No registered Xenoid devices.\n", force=True)
            return

        operation = action.removeprefix("proxy_")
        failed = []
        for device_id in ids:
            log.check()
            log.write(f"phone-{device_id}: running native proxy {operation}.\n", force=True)
            try:
                if operation == "set":
                    result = ssh.root(
                        ["bash", "-c", PROXY_SOURCE_SCRIPT, "fleet-control-proxy", str(device_id),
                         *parameters["arguments"]],
                        stdin=parameters["source"], timeout=600, capture=262_144,
                    )
                else:
                    result = ssh.root(["xenoid-fleet", "run", str(device_id), "--", "proxy", operation],
                                      timeout=600, capture=262_144)
                ok, details = proxy_result(result)
            except Cancelled:
                raise
            except RemoteError:
                ok, details = False, "SSH completion was not confirmed"
            if not ok:
                failed.append(device_id)
            outcome = "succeeded" if ok else "failed"
            suffix = f" ({details})" if details else ""
            log.write(f"phone-{device_id}: proxy {operation} {outcome}{suffix}.\n", force=True)
        log.check()
        if failed:
            raise RemoteError(f"Proxy {operation} failed for device IDs {', '.join(map(str, failed))}")

    def _loop(self, ssh, options, log):
        log.check()
        stream = log.ring()
        try:
            result = ssh.exec("bash -s", stdin=loop_script(options), timeout=LONG_OPERATION,
                              capture=None, log=stream)
        finally:
            stream(b"")
        log.check()
        if result.code:
            raise RemoteError(f"SSH sequence exited with status {result.code}")

    def _install_apk(self, host, ssh, ids, parameters, log, *, official_runtime=False):
        current = {device["id"]: device for device in self._inventory(host, ssh, log)}
        identities = parameters["identities"][host["id"]]
        eligible = []
        for device_id in ids:
            expected = identities[device_id]
            device = current.get(device_id)
            if (device is None or not expected["resource_tag"] or device["resource_tag"] != expected["resource_tag"]
                    or (expected["instance_id"] is not None and device["instance_id"] != expected["instance_id"])):
                self._apk_device_result(log, device_id, "failed", "Device identity changed after selection")
            elif device["status"] != "running":
                self._apk_device_result(log, device_id, "failed", "Device is not running")
            else:
                eligible.append(device_id)
        if eligible:
            self._transfer_apk(ssh, host["id"], {device_id: current[device_id] for device_id in eligible}, parameters, log, official_runtime=official_runtime)
        if official_runtime and parameters.get("enrollment_only"):
            from device_enrollment import warm_network
            warm_network(self, host["id"], ssh, parameters, log)
        if self.on_inventory and any(row["status"] == "succeeded" for row in log.device_results.values()):
            # A startup app test may now qualify. Take a fresh ownership snapshot
            # after persisting confirmed APK bindings.
            try:
                self._inventory(host, ssh, log)
            except Cancelled:
                raise
            except RemoteError as error:
                log.write(f"Inventory refresh after APK installation failed: {error}\n", force=True)
        failures = sum(row["status"] == "failed" for row in log.device_results.values())
        if failures:
            raise RemoteError(f"APK installation failed on {failures} of {len(ids)} selected device(s)")

    @staticmethod
    def _apk_device_result(log, device_id, status, error=None):
        log.device_results[device_id] = {"status": status, "error": error}
        log.write(f"phone-{device_id}: APK installation {status}" + (f" ({error})\n" if error else "\n"), force=True)

    def _transfer_apk(self, ssh, host_id, devices, parameters, log, *, official_runtime=False):
        directory = None
        try:
            log.check()
            result = ssh.exec("umask 077; mktemp -d -- /tmp/xenoid-fleet-apk.XXXXXXXXXX", timeout=15, capture=2048)
            directory = result.stdout.decode(errors="replace").strip()
            if result.code or not re.fullmatch(r"/tmp/xenoid-fleet-apk\.[A-Za-z0-9]{10}", directory):
                directory = None
                raise RemoteError("Could not allocate a private remote APK staging directory")
            target = f"{directory}/package.apk"
            ssh.upload(parameters["source"], target, log.check)
            signed = ssh.exec(shlex.join(["sha256sum", "--", target]), timeout=40, capture=2048)
            if signed.code or signed.stdout.partition(b" ")[0] != parameters["sha256"].encode():
                raise RemoteError("Remote APK SHA-256 verification failed")
            for device_id, identity in devices.items():
                try:
                    previous = self.storage.installed_apk_binding(host_id, device_id)
                    if parameters.get("enrollment_only"):
                        expected = parameters["identities"][host_id][device_id]
                        prior = parameters.get("retired_bindings", {}).get(device_id)
                        if (not official_runtime or previous != prior or not expected.get("container_id")
                                or expected["container_id"] != identity.get("container_id")):
                            raise RemoteError("Android runtime or APK binding changed before enrollment")
                    superseded = (previous is not None and previous["instance_id"] == identity["instance_id"]
                                  and previous["resource_tag"] == identity["resource_tag"]
                                  and previous["apk_id"] != parameters["apk_id"]
                                  and previous["sha256"] != parameters["sha256"])
                    old_apk = {key: previous[key] for key in ("sha256", "size")} if superseded else None
                    new_apk = {"sha256": parameters["sha256"], "size": parameters["source"].stat().st_size}
                    import upstream_panel
                    if upstream_panel.official(ssh) != official_runtime:
                        raise RemoteError("Host runtime changed during APK deployment")
                    if official_runtime:
                        def live_devices():
                            rows = native_registry(ssh)
                            containers = owned_containers(ssh)
                            return [basic_device(row, containers, None) for row in rows
                                    if DEVICE_NAME.fullmatch(row["instanceName"])]
                        from panel_apk_installer_c92e913f1cf7dfdcd66c8571e53a7046c65622fa83280c9e0247ab2223756e69 import manifest_package
                        selected_apk = {**new_apk, 'package': manifest_package(parameters['source'], new_apk)}
                        def can_restart():
                            with self.storage.connection() as db:
                                return not db.execute(
                                    "SELECT EXISTS(SELECT 1 FROM device_script_runs "
                                    "WHERE host_id=? AND device_id=? AND phase<>'done')",
                                    (host_id, device_id)).fetchone()[0]
                        selected_apk['_can_restart'] = can_restart
                        selected_apk['_log'] = lambda message: log.write(
                            f'phone-{device_id}: {message}\n', force=True)
                        proof, verified = upstream_panel.install_apk(
                            ssh, device_id, identity, target, selected_apk, live_devices)
                        if proof.get('recovered'):
                            log.write(f"phone-{device_id}: native APK late completion verified; "
                                      "installer=com.android.vending\n", force=True)
                    else:
                        proof, verified = install_apk_with_readback(
                            self, ssh, host_id, device_id, identity, previous, old_apk,
                            new_apk, parameters, target, log)
                    if superseded and not verified:
                        if self.storage.installed_apk_binding(host_id, device_id) != previous:
                            raise RemoteError("APK binding changed before superseded app cleanup")
                        stopped = replace_step(ssh, device_id, identity, old_apk, new_apk, proof=proof)
                        log.write(f"phone-{device_id}: Superseded APK cleanup {stopped['result']}\n", force=True)
                    if (INSTANCE_ID.fullmatch(identity.get("instance_id") or "")
                            and RESOURCE_TAG.fullmatch(identity.get("resource_tag") or "")):
                        try:
                            changed = self.storage.bind_installed_apk(host_id, device_id, identity, parameters["apk_id"],
                                log.transcript.job_id, previous_binding=previous)
                        except ValueError as error:
                            raise RemoteError(str(error)) from error
                        if not changed:
                            raise RemoteError("APK binding was superseded by a newer deployment")
                except Cancelled:
                    raise
                except RemoteError as error:
                    self._apk_device_result(log, device_id, "failed", log.redact(str(error)))
                else:
                    self._apk_device_result(log, device_id, "succeeded")
        except Cancelled:
            raise
        except RemoteError as error:
            for device_id in devices:
                if device_id not in log.device_results:
                    self._apk_device_result(log, device_id, "failed", log.redact(str(error)))
            raise
        finally:
            if directory is not None:
                try:
                    result = ssh.exec(f"rm -f -- {shlex.quote(target)} && rmdir -- {shlex.quote(directory)}", timeout=15)
                    if result.code:
                        raise RemoteError("Remote APK cleanup failed")
                except RemoteError as error:
                    log.write(f"Could not remove remote APK staging files: {log.redact(str(error))}\n", force=True)



def _prebuilt_create_source(source):
    line = '    upstream = fleet["Upstream"]()\n'
    if hashlib.sha256(source.encode()).hexdigest() != '4b6636148f20b63104c7e7975b3b72911de2f5e42c57f49e415fe978041739b6' or source.count(line) != 1:
        raise RemoteError("Unsupported panel creation script")
    return source.replace(line, '    class PrebuiltUpstream(fleet["Upstream"]):\n        def require(self, device_id, arguments):\n            if arguments[:1] == ["up"] and "--skip-build" not in arguments:\n                arguments = [*arguments, "--skip-build"]\n            return super().require(device_id, arguments)\n\n    upstream = PrebuiltUpstream()\n')


def _managed_cache(receipt, graphics):
    if not isinstance(receipt, dict) or receipt.get("ok") is not True:
        raise RemoteError("Invalid prebuilt cache receipt")
    if receipt.get("mode") == "existing":
        return False
    if receipt.get("mode") not in ("seed", "cached"):
        raise RemoteError("Unconfirmed prebuilt cache")
    settings = validate_qa_graphics({} if graphics is None else graphics)
    if settings.get("renderer_label") != "Mali-G78":
        raise RemoteError("Prebuilt devices require the default reported renderer (Mali-G78)")
    return True
