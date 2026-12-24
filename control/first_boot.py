"""One-shot Ubuntu ARM preflight for an explicitly new, empty panel host.

The controller submits this file as data over the already pinned SSH channel.
No local operation, import, or direct invocation can schedule a reboot.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import tarfile
import tempfile
import time

GRUB = Path("/boot/grub/grub.cfg")
DROP = Path("/etc/default/grub.d/99-xenoid-fleet-bpf.cfg")
ZRAM = {
    "deploy/xenoid-qa-zram": ("/usr/local/sbin/xenoid-qa-zram", 0o755),
    "deploy/xenoid-qa-zram.default": ("/etc/default/xenoid-qa-zram", 0o644),
    "deploy/xenoid-qa-zram.service": ("/etc/systemd/system/xenoid-qa-zram.service", 0o644),
}


def _require(condition, code):
    if not condition:
        raise RuntimeError(code)


def _run(*args, timeout=30):
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=timeout, check=True).stdout


def _trusted(path, directory=False):
    mode = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    _require(path.resolve() == path and kind(mode.st_mode) and not mode.st_mode & 0o022
             and mode.st_uid == 0 and (directory or mode.st_nlink == 1), "unsafe_path")
    return mode


def _create(path, data, mode):
    _trusted(path.parent, directory=True)
    with path.open("xb") as file:
        os.fchmod(file.fileno(), mode)
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def _empty():
    # An empty controller inventory alone does not establish an unused OS.
    home = Path("/home")
    _require(not home.is_symlink(), "host_not_empty")
    for user in home.iterdir() if home.exists() else ():
        _require(user.name == "ubuntu" and not user.is_symlink() and user.is_dir(), "host_not_empty")
        for item in user.iterdir():
            if item.name == ".ssh" and not item.is_symlink() and item.is_dir():
                # Cloud-init also creates this directory on images using root SSH.
                _require(all(f.name == "authorized_keys" and not f.is_symlink() and f.is_file()
                             for f in item.iterdir()), "host_not_empty")
                continue
            default = Path("/etc/skel") / item.name
            _require(not item.is_symlink() and item.is_file() and default.is_file()
                     and not default.is_symlink() and item.stat().st_size == default.stat().st_size
                     and item.read_bytes() == default.read_bytes(), "host_not_empty")
    for name in ("/opt", "/srv", "/var/www", "/usr/local/bin", "/usr/local/sbin"):
        directory = Path(name)
        _require(not directory.is_symlink() and (not directory.exists() or not any(directory.iterdir())),
                 "host_not_empty")
    for name in ("/var/lib/docker", "/var/lib/containerd", "/var/lib/containers",
                 "/var/lib/postgresql", "/var/lib/mysql", "/var/lib/redis", "/var/lib/mongodb",
                 "/var/lib/libvirt", "/var/lib/kubelet", "/run/docker.sock", "/etc/docker",
                 "/root/.xenoid", "/var/lib/xenoid", "/etc/xenoid", "/run/reboot-required"):
        _require(not os.path.lexists(name), "host_not_empty")
    for folder in ("/etc/systemd/system", "/var/lib", "/etc", "/root"):
        _require(not any(Path(folder).glob("xenoid*")), "host_not_empty")
    # A stock cloud image listens for SSH and the local resolver. A listening
    # application or another logged-in operator makes a reboot inappropriate.
    _require(not _run("who").strip(), "interactive_session")
    listeners = _run("ss", "-H", "-ltnp")
    for line in listeners.splitlines():
        names = set(re.findall(r'\("([^"]+)",pid=', line))
        _require(names and names <= {"sshd", "systemd-resolve", "systemd-resolved", "systemd"}
                 and not (names == {"systemd"} and ":22 " not in line), "host_has_workloads")


def _state():
    distro = platform.freedesktop_os_release()
    _require(os.geteuid() == 0 and platform.machine() == "aarch64" and
             (distro.get("ID"), distro.get("VERSION_ID")) == ("ubuntu", "24.04")
             and Path("/proc/1/comm").read_text().strip() == "systemd"
             and Path("/sys/kernel/btf/vmlinux").is_file(), "unsupported_host")
    machine = Path("/etc/machine-id").read_text().strip()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    modules = Path("/sys/kernel/security/lsm").read_text().strip().split(",")
    _require(re.fullmatch("[0-9a-f]{32}", machine) and re.fullmatch("[0-9a-f-]{36}", boot)
             and "capability" in modules and len(modules) == len(set(modules))
             and all(re.fullmatch("[a-z0-9_]+", item) for item in modules), "invalid_host_state")
    return {"machine": hashlib.sha256(machine.encode()).hexdigest(), "boot": boot,
            "lsm": modules, "swap": len(Path("/proc/swaps").read_text().splitlines()) > 1}


def _kernels(text):
    return [line.split() for line in text.splitlines()
            if re.match(r"^\s*(?:linux|linuxefi)\s+", line)]


def _check_grub(before, after, option, release):
    old, new = _kernels(before), _kernels(after)
    _require(old and len(old) == len(new) and
             any(line[1].endswith("/vmlinuz-" + release) for line in old if len(line) > 1),
             "unknown_boot_entry")
    for original, staged in zip(old, new):
        _require(len(original) > 1 and not any("lsm=" in arg for arg in original)
                 and staged.count(option) == 1
                 and [arg for arg in staged if arg != option] == original, "grub_conflict")


def _arm_reboot(state):
    _require("bpf" not in state["lsm"] and not os.path.lexists(DROP)
             and "lsm=" not in Path("/proc/cmdline").read_text(), "lsm_already_managed")
    release = platform.release()
    kernel = Path("/boot/config-" + release).read_text()
    _require("CONFIG_BPF_LSM=y" in kernel.splitlines(), "bpf_lsm_unavailable")
    # Keep configured, presently dormant modules as well as all active ones.
    default = re.search(r'^CONFIG_LSM="([a-z0-9_,]+)"$', kernel, re.M)
    modules = [name for name in default[1].split(",") if name and name != "bpf"] if default else []
    # capability is built in regardless of the lsm= list.
    modules.extend(name for name in state["lsm"] if name not in modules and name != "capability")
    option = "lsm=" + ",".join(modules + ["bpf"])
    config = ('GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX} ' + option + '"\n').encode()
    _trusted(GRUB.parent, directory=True)
    meta = _trusted(GRUB)
    original = GRUB.read_bytes()
    _run("grub-script-check", str(GRUB))
    # Never edit /etc/default/grub. Validate the generated menu off to the side.
    with tempfile.TemporaryDirectory(dir=GRUB.parent) as tmp:
        staged = Path(tmp) / "grub.cfg"
        _create(DROP, config, 0o644)
        try:
            _run("grub-mkconfig", "-o", str(staged), timeout=80)
            _trusted(staged)
            _run("grub-script-check", str(staged))
            _check_grub(original.decode(), staged.read_text(), option, release)
            _empty()
            _require(_state() == state and GRUB.read_bytes() == original
                     and DROP.read_bytes() == config, "host_changed")
            os.chown(staged, meta.st_uid, meta.st_gid)
            staged.chmod(stat.S_IMODE(meta.st_mode))
            os.replace(staged, GRUB)
        except Exception:
            if DROP.read_bytes() == config:
                DROP.unlink()
            raise
    # The exclusive drop-in also prevents a second reboot if the response is lost.
    _run("systemd-run", "--quiet", "--unit=xenoid-first-boot-reboot", "--on-active=5s",
         "/usr/bin/systemctl", "--no-block", "reboot")


def _ensure_module():
    try:
        _run("modprobe", "--dry-run", "zram")
        return
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass
    kernel = platform.release()
    _require(re.fullmatch(r"[a-zA-Z0-9._+-]+", kernel), "unknown_kernel")
    apt = ("env", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l",
           "apt-get", "-o", "DPkg::Lock::Timeout=60")
    _run(*apt, "update", timeout=240)
    _run(*apt, "install", "--no-remove", "--no-install-recommends", "-y",
         "kmod", "linux-modules-extra-" + kernel, timeout=360)
    _run("modprobe", "--dry-run", "zram")


def _install_swap(files):
    _require(set(files) == set(ZRAM), "bad_zram_payload")
    targets = [Path(target) for target, _ in ZRAM.values()]
    _require(not any(os.path.lexists(target) for target in targets)
             and not any(Path("/sys/block").glob("zram*"))
             and not any(Path("/etc/systemd").glob("zram-generator.conf*"))
             and not any(os.path.lexists(folder + "/xenoid-qa-zram.service")
                         for folder in ("/run/systemd/system", "/usr/lib/systemd/system"))
             and not os.path.lexists("/etc/systemd/system/xenoid-qa-zram.service.d")
             and not any(row.split()[2:3] == ["swap"] for row in Path("/etc/fstab").read_text().splitlines()
                         if not row.lstrip().startswith("#")), "existing_swap_configuration")
    _ensure_module()
    for name, (target, mode) in ZRAM.items():
        _create(Path(target), files[name], mode)
    _run("systemctl", "daemon-reload")
    _run("systemctl", "enable", "--now", "xenoid-qa-zram.service", timeout=90)
    _run("systemctl", "is-enabled", "--quiet", "xenoid-qa-zram.service")
    _run("systemctl", "is-active", "--quiet", "xenoid-qa-zram.service")
    device = Path("/run/xenoid-qa-zram.device").read_text().strip()
    _require(re.fullmatch(r"/dev/zram[0-9]+", device)
             and any(row.split()[0] == device and int(row.split()[2]) > 0
                     for row in Path("/proc/swaps").read_text().splitlines()[1:]), "zram_inactive")


def _host(action, expected, files):
    state = _state()
    if action == "poll":
        _require(state["machine"] == expected["machine"], "host_changed")
        return state
    if action == "inspect" and "bpf" in state["lsm"] and state["swap"]:
        # A previous job can have finished this preflight before setup began.
        # A read-only answer must not reject its now-enabled service files.
        return state
    _empty()
    if action == "inspect":
        return state
    _require(state == expected, "host_changed")
    if action == "reboot":
        _arm_reboot(state)
        return {"scheduled": True}
    _require(action == "swap" and "bpf" in state["lsm"] and not state["swap"], "host_changed")
    _install_swap(files)
    return _state()


def _entry(*args):
    try:
        print(json.dumps({"ok": True, "data": _host(*args)}))
    except RuntimeError as error:
        print(json.dumps({"error": str(error)}))
    except subprocess.CalledProcessError as error:
        print(json.dumps({"error": "failed_" + error.cmd[0]}))
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(json.dumps({"error": type(error).__name__}))


# Panel-side code. The remote interpreter needs neither the panel nor its keys.
def _files(payload):
    from remote import RemoteError
    try:
        files = {}
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            for info in archive:
                if info.name in ZRAM:
                    if not info.isfile() or not 1 <= info.size <= 16384 or info.name in files:
                        raise ValueError
                    files[info.name] = archive.extractfile(info).read()
        if files.keys() != ZRAM.keys():
            raise ValueError
        return files
    except (tarfile.TarError, OSError, EOFError, ValueError) as error:
        raise RemoteError("Incomplete official host zram assets") from error


def _call(ssh, action, state=None, files=None):
    from remote import RemoteError
    script = Path(__file__).read_bytes() + ("\n_entry(%r, %r, %r)\n" % (action, state, files)).encode()
    runner = ("import hashlib,sys; p=sys.stdin.buffer.read(); "
              "hashlib.sha256(p).hexdigest()==sys.argv[1] or sys.exit(2); exec(p)")
    timeout = {"swap": 900, "reboot": 200}.get(action, 30)
    result = ssh.root(["python3", "-IB", "-c", runner, hashlib.sha256(script).hexdigest()],
                      stdin=script, timeout=timeout, capture=4096)
    try:
        message = json.loads(result.stdout)
        if result.code or not isinstance(message, dict):
            raise ValueError
        if message.get("ok") is not True:
            code = message.get("error", "")
            if not isinstance(code, str) or not re.fullmatch("[a-zA-Z0-9_ -]{1,60}", code):
                raise ValueError
            raise RemoteError("First boot " + action + " failed: " + code)
        data = message.get("data")
        if not isinstance(data, dict):
            raise ValueError
        if action != "reboot" and not (
                re.fullmatch("[0-9a-f]{64}", data.get("machine", "")) and
                re.fullmatch("[0-9a-f-]{36}", data.get("boot", "")) and
                isinstance(data.get("lsm"), list) and "capability" in data["lsm"]
                and all(re.fullmatch("[a-z0-9_]+", item) for item in data["lsm"])
                and isinstance(data.get("swap"), bool)):
            raise ValueError
        return data
    except (ValueError, TypeError) as error:
        raise RemoteError("Invalid first boot reply for " + action) from error


def _registration(pool, host_id, expected=None, *, private=False):
    from remote import RemoteError
    host = pool.storage.get_host(host_id, private=private)
    if (not host or host.get("id") != host_id or host.get("devices") != []
            or host.get("installed") not in (False, None) or not host.get("host_key_fingerprint")
            or expected and any(host.get(k) != expected.get(k)
                                for k in ("hostname", "port", "username", "host_key_fingerprint"))):
        raise RemoteError("First boot requires an unchanged, pinned, empty host registration")
    return host


def _reconnect(pool, registered, previous, log):
    from remote import RemoteError
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        log.check()
        time.sleep(5)
        log.check()
        host = _registration(pool, registered["id"], registered, private=True)
        try:
            ssh = pool.get(host)
            current = _call(ssh, "poll", previous)
        except RemoteError as error:
            if str(error).startswith(("SSH connection failed:", "SSH ended unexpectedly.",
                                      "SSH channel closed", "SSH connection closed",
                                      "Could not open an SSH command channel", "SSH exceeded its ")):
                continue
            raise
        if current.get("boot") == previous["boot"]:
            continue
        if (not current.get("boot") or current.get("machine") != previous["machine"]
                or not set(previous["lsm"] + ["bpf"]) <= set(current.get("lsm", []))):
            raise RemoteError("First boot did not preserve existing LSMs and activate BPF")
        return ssh, current
    raise RemoteError("First boot did not reconnect and verify within five minutes")


def prepare(ssh, log, payload, *, fresh=False, pool=None, host_id=None):
    """Return the usable pooled Connection, replacing it only after a verified boot."""
    if fresh is not True:
        return ssh
    from remote import RemoteError
    if pool is None or pool.connections.get(host_id) is not ssh:
        raise RemoteError("First boot requires the current managed SSH connection")
    registered = _registration(pool, host_id)
    log.check()
    state = _call(ssh, "inspect")
    files = _files(payload)
    if "bpf" not in state.get("lsm", []):
        _registration(pool, host_id, registered)
        log.check()
        log.write("New empty ARM host. Preserving LSMs and scheduling one boot for BPF.\n", force=True)
        if _call(ssh, "reboot", state).get("scheduled") is not True:
            raise RemoteError("First boot was not confirmed. Inspect the host before retrying.")
        ssh.close()
        ssh, state = _reconnect(pool, registered, state, log)
    if state.get("swap") is False:
        _registration(pool, host_id, registered)
        log.check()
        log.write("No active swap. Enabling the packaged compressed swap service.\n", force=True)
        final = _call(ssh, "swap", state, files)
        if final != {**state, "swap": True}:
            raise RemoteError("Compressed swap was not verified on the same host boot")
    log.check()
    return ssh
