#!/usr/bin/env python3
"""Local daemon owning Fleet credentials, SSH sessions, and the job queue."""

import ipaddress
import json
import os
import re
import socket
import socketserver
import sqlite3
import stat
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from apks import ApkLibrary, upload_metadata
from device_scripts import DeviceScripts
from device_profiles import DeviceProfiles
from control_wire import ControlError, REQUEST_LIMIT, RESULT_LIMIT, decode, encode, receive, socket_path, transmit
from jobs import (CONTAINER_ID, INSTANCE_ID, RESOURCE_TAG, InputError, Jobs, MAX_DEVICE,
                  device_count, integer, loop_parameters, native_registry, registry_matches, text_field)
from apk_uninstall import Uninstaller
from remote import ConnectionPool, RemoteError, private_key
from qa_resources import validate_qa_resources
from qa_graphics import validate_qa_graphics
from proxy_routing import validate_proxy_routing
from storage import Storage
from live_preview import preview, REMOTE, CONVERTER

HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
SSH_USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\Z")
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
PNG_START = b"\x89PNG\r\n\x1a\n"
PNG_END = b"\x00\x00\x00\x00IEND\xaeB`\x82"


def hostname(value):
    name = text_field(value, "SSH hostname", 253).rstrip(".")
    try:
        return ipaddress.ip_address(name).compressed
    except ValueError:
        if not all(HOST_LABEL.fullmatch(label) for label in name.split(".")):
            raise InputError("Use an IP address or DNS hostname for SSH")
        return name.lower()


def host_parameters(data):
    address = hostname(data.get("hostname"))
    username = text_field(data.get("username"), "SSH username", 64)
    if not SSH_USER.fullmatch(username):
        raise InputError("Invalid SSH username")
    fingerprint = data.get("host_key_fingerprint") or None
    if fingerprint is not None and (not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint)):
        raise InputError("Use an OpenSSH SHA256 host key fingerprint")
    password, identity, passphrase = data.get("password"), data.get("identity"), data.get("identity_passphrase")
    if (password is None) == (identity is None):
        raise InputError("Provide either an SSH password or a private key")
    if identity is not None:
        if not isinstance(identity, str) or not 1 <= len(identity) <= 65_536 or not identity.isascii() or "\x00" in identity:
            raise InputError("Invalid SSH private key")
        identity = identity.strip() + "\n"
        passphrase = text_field(passphrase, "SSH key passphrase", 1024, optional=True)
        try:
            private_key(identity, passphrase)
        except RemoteError as error:
            raise InputError(str(error)) from error
    else:
        if passphrase is not None:
            raise InputError("A key passphrase requires an SSH private key")
        password = text_field(password, "SSH password", 1024)
    return {
        "name": text_field(data.get("name") or address, "host name", 128),
        "hostname": address,
        "port": integer(data.get("port", 22), "SSH port", 1, 65535),
        "username": username,
        "password": password,
        "identity": identity,
        "identity_passphrase": passphrase,
        "host_key_fingerprint": fingerprint,
    }


def required_id(parameters, field):
    return integer(parameters.get(field), field, 1, MAX_DEVICE)


class Controller:
    def __init__(self, directory):
        self.storage = Storage(directory)
        self.apks = ApkLibrary(self.storage)
        self.pool = ConnectionPool(self.storage)
        self.scripts = DeviceScripts(self.storage, self.pool)
        self.jobs = Jobs(self.storage, self.pool, on_inventory=self.scripts.queue_startup)
        self.uninstaller = Uninstaller(self.jobs)
        self.profiles = DeviceProfiles(self.storage, on_policy_saved=self.publish_device_profile_policy)
        self.shots = threading.BoundedSemaphore(4)
        self.registry_cache = {}
        self.methods = {
            "status": self.status,
            "settings.get": self.get_settings,
            "settings.set": self.set_settings,
            "server.list": self.list_hosts,
            "server.add": self.register_host,
            "server.edit": self.update_host,
            "server.remove": self.remove_host,
            "device.screenshot": self.screenshot,
            "device.live_preview": lambda data: preview(self, data),
            "job.list": self.list_jobs,
            "job.submit": self.create_job,
            "job.show": self.job_status,
            "job.cancel": self.cancel_job,
            "loop.list": self.list_loops,
            "loop.add": self.create_loop,
            "loop.remove": self.remove_loop,
            "script.list": self.scripts.list,
            "script.get": self.scripts.get,
            "script.save": self.scripts.save,
            "script.remove": self.scripts.remove,
            "script.start": self.scripts.start,
            "script.startup.get": self.scripts.get_startup,
            "script.startup.set": self.set_startup_script,
            "script.shared.get": self.scripts.get_shared,
            "script.shared.save": self.save_shared_script,
            "script.shared.run": self.scripts.run_shared,
            "script.shared.stop": self.scripts.stop_shared,
            "script.stop": self.scripts.stop,
            "script.assignments": self.scripts.assignments,
            "script.logs": self.scripts.logs,
            "apk.list": self.list_apks,
            "apk.deploy": self.deploy_apk,
            "apk.installations": self.uninstaller.preview,
            "apk.uninstall": self.uninstaller.submit,
            "device_profile.list": self.profiles.list,
            "device_profile.get": self.profiles.get,
            "device_profile.policy_get": self.profiles.policy_get,
            "device_profile.policy_set": self.profiles.policy_set,
            "device_profile.preview": self.profiles.preview,
        }

    def publish_device_profile_policy(self, policy):
        targets = {host["id"]: [] for host in self.storage.hosts() if host.get("installed")}
        if not targets:
            return {"status": "saved", "host_count": 0, "job_id": None}
        job = self.jobs._submit("device_profile_policy", targets, {"device_profile_policy": policy})
        return {"status": "queued", "host_count": len(targets), "job_id": job["id"]}

    def run(self, request):
        method = request.get("method")
        data = request.get("parameters") if "parameters" in request else {}
        if not isinstance(method, str) or method not in self.methods or not isinstance(data, dict):
            raise InputError("Invalid controller method or parameters")
        return self.methods[method](data)

    def status(self, _):
        return {"controller": "running", "hosts": len(self.storage.hosts()),
                "active_jobs": len(self.storage.jobs(active=True))}

    def get_settings(self, _):
        return self.storage.provisioning_settings()

    def set_settings(self, data):
        if not data or set(data) - {"auto_install_chrome", "qa_resources", "proxy_routing", "qa_graphics"}:
            raise InputError("Provide auto_install_chrome, qa_resources, proxy_routing or qa_graphics settings")
        if "auto_install_chrome" in data and type(data["auto_install_chrome"]) is not bool:
            raise InputError("Provide a boolean auto_install_chrome setting")
        if "qa_resources" in data:
            try:
                validate_qa_resources(data["qa_resources"])
            except ValueError as error:
                raise InputError(str(error)) from error
        if "proxy_routing" in data:
            try:
                validate_proxy_routing(data["proxy_routing"])
            except ValueError as error:
                raise InputError(str(error)) from error
        if "qa_graphics" in data:
            try:
                validate_qa_graphics(data["qa_graphics"])
            except ValueError as error:
                raise InputError(str(error)) from error
        return self.storage.update_provisioning_settings(**data)

    def set_startup_script(self, data):
        result = self.scripts.set_startup(data)
        result["refresh_job_ids"] = []
        if result["startup"] is not None:
            self._refresh_script_assignments(result)
        return result

    def save_shared_script(self, data):
        result = self.scripts.save_shared(data)
        result["refresh_job_ids"] = []
        self._refresh_script_assignments(result)
        return result

    def _refresh_script_assignments(self, result):
        try:
            job = self.jobs.refresh_all()
        except InputError as error:
            result["refresh_error"] = str(error)
        else:
            if job is not None:
                result["refresh_job_ids"].append(job["id"])

    def list_hosts(self, _):
        return {"hosts": self.storage.hosts()}

    def list_apks(self, _):
        return {"apks": self.storage.apks()}

    def deploy_apk(self, data):
        if ("percent" in data) == ("targets" in data):
            raise InputError("Choose either a percentage or explicit devices")
        percent = integer(data["percent"], "percent", 0, 100) if "percent" in data else None
        if percent is None and not isinstance(data["targets"], list):
            raise InputError("Select at least one registered device")
        allow_recovery = data.get("allow_recovery", True)
        if type(allow_recovery) is not bool:
            raise InputError("allow_recovery must be a Boolean")
        return self.jobs.submit_apk(required_id(data, "apk_id"), percent, self.apks,
                                    data.get("targets"), allow_recovery=allow_recovery)

    def receive_apk(self, data, connection):
        if not isinstance(data, dict):
            raise InputError("Invalid APK upload parameters")
        name, size = upload_metadata(data.get("name"), data.get("size"))
        with self.apks.receive_slot():
            transmit(connection, encode({"ok": True, "type": "upload"}), RESULT_LIMIT)
            connection.settimeout(30)
            return self.apks.receive(name, size, connection)

    def register_host(self, data):
        host = host_parameters(data)
        count = device_count(data.get("device_count", "auto"))
        registered, job = self.jobs.register(host, count)
        return {"host": registered, "job": job}

    @contextmanager
    def host_change(self, host_id):
        lock = self.jobs.host_lock(host_id)
        if not lock.acquire(blocking=False):
            raise InputError("This host is busy with a job or frame capture. Retry when it finishes.", 409)
        try:
            yield
        finally:
            lock.release()

    def update_host(self, data):
        host_id = required_id(data, "host_id")
        fields = set(data) - {"host_id"}
        editable = {"name", "hostname", "port", "username", "password", "identity", "identity_passphrase", "host_key_fingerprint"}
        if not fields or not fields <= editable:
            raise InputError("Provide at least one editable SSH host field")
        if "password" in data and {"identity", "identity_passphrase"}.intersection(data):
            raise InputError("Provide either an SSH password or a private key")
        with self.host_change(host_id), self.jobs.guard, self.scripts.guard:
            existing = self.storage.get_host(host_id, private=True)
            if existing is None:
                raise InputError("Registered SSH host was not found", 404)
            if any(host_id in job["host_ids"] for job in self.storage.jobs(active=True)):
                raise InputError("Finish or cancel this host's active jobs before editing it", 409)
            updated = {**existing, **data}
            if "password" in data:
                updated.update(identity=None, identity_passphrase=None)
            elif "identity" in data:
                updated.update(password=None, identity_passphrase=data.get("identity_passphrase"))
            proposed = host_parameters(updated)
            changed_endpoint = any(proposed[key] != existing[key] for key in ("hostname", "port"))
            if changed_endpoint and "host_key_fingerprint" not in data:
                proposed["host_key_fingerprint"] = None
            security_fields = editable - {"name"}
            changed_connection = any(proposed[key] != existing[key] for key in security_fields)
            if changed_connection:
                self.scripts.check_host_change(host_id)
                proposed.update(state="pending", installed=None, devices=[], details={},
                                last_checked=None, last_error=None)
                if changed_endpoint:
                    proposed["install_retry"] = False
            try:
                self.storage.edit_host(host_id, proposed)
            except sqlite3.IntegrityError as error:
                raise InputError("This SSH host and port are already registered", 409) from error
            if changed_connection:
                self.pool.forget(host_id)
                self.registry_cache.pop(host_id, None)
            return {"host": self.storage.get_host(host_id)}

    def remove_host(self, data):
        host_id = required_id(data, "host_id")
        with self.host_change(host_id), self.scripts.guard:
            self.scripts.check_host_change(host_id)
            self.jobs.remove_host(host_id)
            self.registry_cache.pop(host_id, None)
        return {"removed": True}

    def list_jobs(self, _):
        return {"jobs": self.storage.jobs()}

    def create_job(self, data):
        return {"job": self.jobs.submit(data)}

    def job_status(self, data):
        job = self.storage.get_job(required_id(data, "job_id"))
        if job is None:
            raise InputError("Job was not found", 404)
        return {"job": job}

    def cancel_job(self, data):
        return {"job": self.jobs.cancel(required_id(data, "job_id"))}

    def list_loops(self, _):
        return {"loops": self.storage.loops()}

    def create_loop(self, data):
        loop = loop_parameters(data)
        loop["name"] = text_field(data.get("name"), "loop name", 128)
        loop_id = self.storage.put_loop(loop)
        return {"loop": self.storage.get_loop(loop_id)}

    def remove_loop(self, data):
        if not self.storage.delete_loop(required_id(data, "loop_id")):
            raise InputError("Saved SSH loop was not found", 404)
        return {"removed": True}

    def screenshot(self, data):
        host_id = required_id(data, "host_id")
        device_id = required_id(data, "device_id")
        if not self.shots.acquire(blocking=False):
            raise InputError("All frame capture slots are busy", 429)
        try:
            host_lock = self.jobs.host_lock(host_id)
            if not host_lock.acquire(timeout=2):
                raise InputError("Host operations are active. Retry the capture after they finish.", 409)
            try:
                result = self.capture(host_id, device_id)
            finally:
                host_lock.release()
        except RemoteError as error:
            raise InputError(str(error), 502) from error
        finally:
            self.shots.release()
        frame = result.stdout
        if result.code or not frame.startswith(PNG_START) or not frame.endswith(PNG_END):
            raise InputError("No complete Android frame was returned. Refresh the device status.", 502)
        return frame

    def capture(self, host_id, device_id):
        host = self.storage.get_host(host_id, private=True)
        if host is None:
            raise InputError("Registered SSH host was not found", 404)
        device = next((item for item in host["devices"] if item["id"] == device_id), None)
        if device is None:
            raise InputError("This device is absent from the host inventory. Refresh the host first.", 404)
        container_id = device.get("container_id")
        instance_id = device.get("instance_id")
        resource_tag = device.get("resource_tag")
        if device.get("status") != "running" or not all(
            isinstance(value, str) and pattern.fullmatch(value)
            for value, pattern in ((container_id, CONTAINER_ID), (instance_id, INSTANCE_ID), (resource_tag, RESOURCE_TAG))
        ):
            raise InputError("This device has no verified running container. Refresh the host first.", 409)

        ssh = self.pool.get(host)
        current = self.live_registry(host_id, ssh)
        name = f"phone-{device_id}"
        matching = [row for row in current if row["instanceName"] == name]
        if len(matching) != 1 or not registry_matches(matching[0], name, instance_id, resource_tag):
            raise InputError("The registered device identity changed. Refresh the host first.", 409)
        request = {"devices": [{"device_id": device_id, "container_id": container_id,
                                "instance_id": instance_id, "resource_tag": resource_tag}],
                   "converter": CONVERTER, "max_edge": 480, "single_png": True}
        return ssh.root(["python3", "-B", "-c", REMOTE],
                        stdin=json.dumps(request).encode(), timeout=25, capture=1_000_000)

    def live_registry(self, host_id, ssh):
        now = time.monotonic()
        cached = self.registry_cache.get(host_id)
        if cached is not None and cached[0] is ssh and now - cached[1] < 2:
            return cached[2]
        registry = native_registry(ssh)
        self.registry_cache[host_id] = (ssh, now, registry)
        return registry


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(12)
        try:
            data = decode(receive(self.request, REQUEST_LIMIT))
            if data.get("method") == "apk.upload":
                result = self.server.controller.receive_apk(data.get("parameters"), self.request)
            else:
                result = self.server.controller.run(data)
            if isinstance(result, bytes):
                reply = {"ok": True, "type": "png"}
            else:
                reply = {"ok": True, "result": result}
                result = None
        except (ControlError, InputError) as error:
            reply, result = {"ok": False, "error": str(error), "status": error.status}, None
        except OSError:
            return
        except Exception:
            reply, result = {"ok": False, "error": "Unexpected local controller error", "status": 500}, None
        try:
            transmit(self.request, encode(reply), RESULT_LIMIT)
            if result is not None:
                transmit(self.request, result, RESULT_LIMIT)
        except (OSError, ControlError):
            return


class ControllerServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 32


def prepare_socket(path):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
        raise RuntimeError("The local controller socket path is already occupied")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(2)
        try:
            connection.connect(str(path))
        except ConnectionRefusedError:
            path.unlink()
        else:
            raise RuntimeError("A Fleet controller is already running")


def main():
    path = Path(socket_path())
    prepare_socket(path)
    with ControllerServer(str(path), Handler) as server:
        try:
            server.controller = Controller(os.environ.get("FLEET_CONTROL_DATA", "/var/lib/xenoid-fleet-panel"))
            path.chmod(0o660)
            print(f"Fleet controller listening on {path}", flush=True)
            server.serve_forever()
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
