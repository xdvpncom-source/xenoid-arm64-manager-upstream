"""Web views and authentication for the standalone Fleet control CLI."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import threading
import time
from io import BytesIO
from pathlib import Path

from flask import Flask, jsonify, request, send_file, session
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from control_wire import APK_LIMIT, REQUEST_LIMIT, ControlError, request as controller_request

ROOT = Path(__file__).resolve().parent


class WebError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def password_setting(path):
    value = Path(path).read_text().rstrip("\r\n")
    if not value or len(value) > 1024 or "\n" in value or "\r" in value:
        raise RuntimeError("FLEET_PANEL_ADMIN_PASSWORD_FILE must contain a single password")
    return value


def session_key(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    permissions = directory.stat()
    if directory.is_symlink() or permissions.st_uid != os.getuid() or permissions.st_mode & 0o077:
        raise RuntimeError("FLEET_PANEL_DATA must be a private directory owned by the web user")
    path = directory / "web-session.key"
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
            if os.fstat(stream.fileno()).st_mode & 0o077:
                raise RuntimeError("Web session key must be private")
            secret = stream.read()
            if len(secret) != 32:
                raise RuntimeError("Web session key has an invalid length")
            return secret
    with os.fdopen(descriptor, "wb") as stream:
        secret = secrets.token_bytes(32)
        stream.write(secret)
        stream.flush()
        os.fsync(stream.fileno())
    return secret


def create_app(data_directory=None, admin_password=None, secure_cookies=None, cli_path=None):
    app = Flask(__name__, static_folder=str(ROOT / "static"), static_url_path="/static")
    directory = data_directory or os.environ.get("FLEET_PANEL_DATA", "/var/lib/xenoid-fleet-panel-web")
    cli = str(cli_path or os.environ.get("FLEET_PANEL_CONTROL_CLI", ROOT / "fleet-control"))
    if admin_password is None:
        password_file = os.environ.get("FLEET_PANEL_ADMIN_PASSWORD_FILE")
        if not password_file:
            raise RuntimeError("Set FLEET_PANEL_ADMIN_PASSWORD_FILE to the web admin password file")
        admin_password = password_setting(password_file)
    admin_name = os.environ.get("FLEET_PANEL_ADMIN_USERNAME", "admin")
    password_hash = generate_password_hash(admin_password)
    signing_key = session_key(directory)
    auth_epoch = hmac.digest(signing_key, b"admin\x00" + admin_name.encode() + b"\x00" + admin_password.encode(),
                             hashlib.sha256).hex()
    del admin_password
    app.secret_key = hmac.digest(signing_key, b"flask-session", hashlib.sha256)
    app.config.update(
        MAX_CONTENT_LENGTH=131072, SESSION_COOKIE_NAME="fleet_session", SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=bool(secure_cookies) if secure_cookies is not None
        else os.environ.get("FLEET_PANEL_SECURE_COOKIES") == "1",
        PERMANENT_SESSION_LIFETIME=8 * 60 * 60,
    )
    login_lock = threading.Lock()
    attempts = []

    def authenticated():
        stored = session.get("auth")
        return isinstance(stored, str) and hmac.compare_digest(stored, auth_epoch)

    def session_payload():
        auth = authenticated()
        return {"authenticated": auth, "csrf": session.get("csrf") if auth else None,
                "username": admin_name if auth else None}

    def object_body():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            raise WebError("Provide a JSON object")
        return body

    def control(method, parameters=None):
        try:
            result = subprocess.run(
                [cli, "rpc"],
                input=json.dumps({"method": method, "parameters": parameters or {}}, ensure_ascii=False).encode(),
                capture_output=True, timeout=55, check=False,
            )
            payload = json.loads(result.stdout)
        except (OSError, subprocess.TimeoutExpired, ValueError) as error:
            raise WebError("Cannot reach the local Fleet control CLI", 503) from error
        if not isinstance(payload, dict):
            raise WebError("Unexpected response from the local Fleet control CLI", 502)
        if result.returncode or payload.get("ok") is not True:
            status = payload.get("status")
            status = status if type(status) is int and 400 <= status < 600 else 502
            raise WebError(payload.get("error", "Local Fleet control operation failed"), status)
        if payload.get("type") == "png":
            try:
                return base64.b64decode(payload["image"], validate=True)
            except (KeyError, ValueError, TypeError) as error:
                raise WebError("Invalid frame data from the local Fleet control CLI", 502) from error
        return payload["result"]

    @app.before_request
    def protect_api():
        if not request.path.startswith("/api/") or request.endpoint in {"get_session", "login"}:
            return None
        if not authenticated():
            raise WebError("Sign in to the Fleet panel", 401)
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            submitted = request.headers.get("X-CSRF-Token", "")
            expected = session.get("csrf")
            if not expected or not hmac.compare_digest(submitted.encode(), expected.encode()):
                raise WebError("The session's CSRF token is missing or invalid", 403)
        return None

    @app.before_request
    def request_body_limits():
        if request.endpoint == "upload_apk":
            request.max_content_length = APK_LIMIT + 1024 * 1024
            request.max_form_parts = 4
        elif request.endpoint == "save_shared_script":
            # Keep 1 KiB for the CLI envelope and JSON separators.
            request.max_content_length = REQUEST_LIMIT - 1024

    @app.after_request
    def headers(response):
        if request.path.startswith("/api/") or request.path == "/":
            response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; connect-src 'self'; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
        )
        return response

    @app.errorhandler(WebError)
    def api_error(error):
        return jsonify(error=str(error)), error.status

    @app.errorhandler(HTTPException)
    def http_error(error):
        if request.path.startswith("/api/"):
            return jsonify(error=error.description), error.code
        return error

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/api/session")
    def get_session():
        return jsonify(session_payload())

    @app.post("/api/login")
    def login():
        body = object_body()
        username, password = body.get("username"), body.get("password")
        if not all(isinstance(item, str) and 0 < len(item) <= 1024 for item in (username, password)):
            raise WebError("Invalid panel username or password", 401)
        now = time.monotonic()
        with login_lock:
            attempts[:] = [stamp for stamp in attempts if now - stamp < 60]
            if len(attempts) >= 10:
                raise WebError("Too many sign-in attempts. Try in a minute.", 429)
            attempts.append(now)
        password_ok = check_password_hash(password_hash, password)
        if not password_ok or not hmac.compare_digest(username.encode(), admin_name.encode()):
            raise WebError("Invalid panel username or password", 401)
        with login_lock:
            attempts.clear()
        session.clear()
        session.permanent = True
        session["auth"] = auth_epoch
        session["csrf"] = secrets.token_urlsafe(32)
        return jsonify(session_payload())

    @app.post("/api/logout")
    def logout():
        session.clear()
        return jsonify(session_payload())

    @app.get("/api/hosts")
    def list_hosts():
        return jsonify(control("server.list"))

    @app.get("/api/settings")
    def get_settings():
        return jsonify(control("settings.get"))

    @app.put("/api/settings")
    def put_settings():
        return jsonify(control("settings.set", object_body()))

    @app.get("/api/device-profiles")
    def list_device_profiles():
        return jsonify(control("device_profile.list"))

    @app.get("/api/device-profiles/policy")
    def get_device_profile_policy():
        return jsonify(control("device_profile.policy_get"))

    @app.put("/api/device-profiles/policy")
    def put_device_profile_policy():
        return jsonify(control("device_profile.policy_set", object_body()))

    @app.get("/api/device-profiles/<int:host_id>/<int:device_id>")
    def get_device_profile(host_id, device_id):
        return jsonify(control("device_profile.get", {"host_id": host_id, "device_id": device_id}))

    @app.post("/api/device-profiles/preview")
    def preview_device_profile():
        return jsonify(control("device_profile.preview", object_body()))

    @app.post("/api/hosts")
    def register_host():
        return jsonify(control("server.add", object_body())), 202

    @app.patch("/api/hosts/<int:host_id>")
    def edit_host(host_id):
        return jsonify(control("server.edit", {**object_body(), "host_id": host_id}))

    @app.delete("/api/hosts/<int:host_id>")
    def remove_host(host_id):
        control("server.remove", {"host_id": host_id})
        return "", 204

    @app.get("/api/jobs")
    def list_jobs():
        return jsonify(control("job.list"))

    @app.post("/api/jobs")
    def create_job():
        return jsonify(control("job.submit", object_body())), 202

    @app.get("/api/jobs/<int:job_id>")
    def job_status(job_id):
        return jsonify(control("job.show", {"job_id": job_id}))

    @app.post("/api/jobs/<int:job_id>/cancel")
    def cancel_job(job_id):
        return jsonify(control("job.cancel", {"job_id": job_id}))

    @app.get("/api/apks")
    def list_apks():
        return jsonify(control("apk.list"))

    @app.post("/api/apks")
    def upload_apk():
        files = request.files.getlist("file")
        if len(request.files) != 1 or len(files) != 1 or not files[0].filename.lower().endswith(".apk"):
            raise WebError("Choose a single APK file")
        upload = files[0]
        name = upload.filename
        if len(name) > 255 or any(ord(char) < 32 or char in "/\\" for char in name):
            raise WebError("The APK filename is invalid")
        with upload.stream as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(0)
            if not size:
                raise WebError("The APK is empty")
            if size > APK_LIMIT:
                raise WebError("The APK upload limit is 250 MiB", 413)
            try:
                result = subprocess.run([cli, "--json", "apk", "upload", "-", "--name", name,
                                         "--size", str(size)], stdin=stream, capture_output=True, timeout=100)
            except (OSError, subprocess.TimeoutExpired) as error:
                raise WebError("Cannot reach the local Fleet control CLI", 503) from error
        if result.returncode:
            error = result.stderr.decode(errors="replace").strip()
            if error.startswith("fleet-control: ") and "\n" not in error:
                raise WebError(error.removeprefix("fleet-control: "))
            raise WebError("The Fleet control CLI could not store the APK", 502)
        try:
            data = json.loads(result.stdout)
            if not isinstance(data, dict) or not isinstance(data.get("apk"), dict):
                raise ValueError
        except ValueError as error:
            raise WebError("Unexpected response from the local Fleet control CLI", 502) from error
        return jsonify(data), 201

    @app.get("/api/apks/<int:apk_id>/installations")
    def apk_installations(apk_id):
        return jsonify(control("apk.installations", {"apk_id": apk_id}))

    @app.post("/api/apks/<int:apk_id>/uninstall")
    def uninstall_apk(apk_id):
        data = object_body()
        if set(data) != {"confirm", "sha256", "devices"} or data.get("confirm") is not True:
            raise WebError("حذف برنامه را برای دستگاه‌های انتخاب‌شده تأیید کن.")
        return jsonify(control("apk.uninstall", {"apk_id": apk_id, **data})), 202

    @app.post("/api/apks/<int:apk_id>/deploy")
    def deploy_apk(apk_id):
        selection = object_body()
        if set(selection) - {"allow_recovery"} not in ({"percent"}, {"targets"}):
            raise WebError("Select either a fleet percentage or explicit target devices")
        if type(selection.get("allow_recovery", True)) is not bool:
            raise WebError("allow_recovery must be a Boolean")
        data = control("apk.deploy", {"apk_id": apk_id, **selection})
        return jsonify(data), 202 if data.get("job") else 200

    @app.get("/api/loops")
    def list_loops():
        return jsonify(control("loop.list"))

    def script_filters(*keys):
        filters = {}
        for key in keys:
            if key not in request.args:
                continue
            if key == "run_id":
                filters[key] = request.args[key]
            else:
                value = request.args.get(key, type=int)
                if value is None:
                    raise WebError(f"Invalid integer for {key}")
                filters[key] = value
        return filters

    @app.get("/api/scripts")
    def list_scripts():
        return jsonify(control("script.list"))

    @app.get("/api/scripts/<int:script_id>")
    def get_script(script_id):
        return jsonify(control("script.get", {"script_id": script_id, **script_filters("version")}))

    @app.post("/api/scripts")
    def save_script():
        return jsonify(control("script.save", object_body())), 201

    @app.delete("/api/scripts/<int:script_id>")
    def remove_script(script_id):
        return jsonify(control("script.remove", {"script_id": script_id}))

    @app.post("/api/scripts/start")
    def start_scripts():
        return jsonify(control("script.start", object_body())), 202

    @app.get("/api/scripts/startup")
    def get_startup_script():
        return jsonify(control("script.startup.get"))

    @app.put("/api/scripts/startup")
    def set_startup_script():
        return jsonify(control("script.startup.set", object_body()))

    @app.get("/api/scripts/shared")
    def get_shared_script():
        return jsonify(control("script.shared.get"))

    @app.put("/api/scripts/shared")
    def save_shared_script():
        return jsonify(control("script.shared.save", object_body()))

    @app.post("/api/scripts/shared/run")
    def rerun_shared_script():
        return jsonify(control("script.shared.run", object_body())), 202

    @app.post("/api/scripts/shared/stop")
    def stop_shared_script():
        return jsonify(control("script.shared.stop", object_body()))

    @app.post("/api/scripts/stop")
    def stop_scripts():
        return jsonify(control("script.stop", object_body())), 202

    @app.get("/api/scripts/assignments")
    def script_assignments():
        from vpn_health import attach_observations
        result = control("script.assignments", script_filters("host_id", "device_id", "script_id"))
        return jsonify(attach_observations(result))

    @app.get("/api/scripts/logs")
    def script_logs():
        return jsonify(control("script.logs", script_filters("host_id", "device_id", "script_id", "run_id", "after", "limit")))

    @app.post("/api/loops")
    def create_loop():
        return jsonify(control("loop.add", object_body())), 201

    @app.delete("/api/loops/<int:loop_id>")
    def remove_loop(loop_id):
        control("loop.remove", {"loop_id": loop_id})
        return "", 204

    @app.get("/api/hosts/<int:host_id>/devices/<int:device_id>/screenshot")
    def screenshot(host_id, device_id):
        frame = control("device.screenshot", {"host_id": host_id, "device_id": device_id})
        if not isinstance(frame, bytes):
            raise WebError("Invalid image response from the local Fleet control CLI", 502)
        return send_file(BytesIO(frame), mimetype="image/png", max_age=0)

    @app.get("/api/hosts/<int:host_id>/live-preview")
    def live_preview(host_id):
        values = request.args.get("device_ids", "").split(",")
        if (not 1 <= len(values) <= 6 or any(not value.isascii() or not value.isdecimal()
                                           or len(value) > 16 for value in values)):
            raise WebError("Select between one and six device IDs for a preview batch")
        try:
            return jsonify(controller_request("device.live_preview", {
                "host_id": host_id, "device_ids": [int(value) for value in values],
            }))
        except ControlError as error:
            raise WebError(str(error), error.status) from error

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("FLEET_PANEL_PORT", "8787")))
