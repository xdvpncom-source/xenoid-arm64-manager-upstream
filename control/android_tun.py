"""Install only the missing Android TUN node on a verified official Docker guest.

The host installer is standalone. Keep the node publication protocol from
nativebundle/source/scripts/ensure-android-tun.py without loading the legacy
runtime, and check the official instance name, owner and private /dev mount.
"""
from __future__ import annotations

import errno
import json
import os
import re
import stat
import subprocess
import uuid

LABEL = b"u:object_r:tun_device:s0\0"
DEVICE = os.makedev(10, 200)


def require(value, code):
    if not value:
        raise RuntimeError(code)


def validate_node(meta, label):
    require(stat.S_ISCHR(meta.st_mode) and meta.st_rdev == DEVICE,
            "android_tun_node_conflict")
    require((meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) == (1000, 1016, 0o660),
            "android_tun_metadata_conflict")
    require(label.rstrip(b"\0") == LABEL.rstrip(b"\0") and b"\0" not in label.rstrip(b"\0"),
            "android_tun_label_conflict")


def node(fd, name):
    try:
        value = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    # /proc/self/fd resolves the already-open directory, never a caller path.
    try:
        label = os.getxattr(f"/proc/self/fd/{fd}/{name}", "security.selinux", follow_symlinks=False)
    except OSError as exc:
        if exc.errno != errno.ENODATA:
            raise
        label = b""
    after = os.stat(name, dir_fd=fd, follow_symlinks=False)
    require(same_inode(value, after), "android_tun_node_changed")
    return after, label


def same_inode(left, right):
    return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)


def ensure_node(fd, *, checkpoint):
    """A missing node can be published; an unknown existing inode is never edited."""
    existing = node(fd, "tun")
    if existing is not None:
        validate_node(*existing)
        checkpoint()
        return {"ok": True, "ready": True, "created": False}
    checkpoint()
    temporary = ".xenoid-tun-" + uuid.uuid4().hex
    created = published = None
    success = False
    try:
        os.mknod(temporary, stat.S_IFCHR | 0o600, DEVICE, dir_fd=fd)
        created = os.stat(temporary, dir_fd=fd, follow_symlinks=False)
        os.chown(temporary, 1000, 1016, dir_fd=fd, follow_symlinks=False)
        os.chmod(temporary, 0o660, dir_fd=fd, follow_symlinks=False)
        os.setxattr(f"/proc/self/fd/{fd}/{temporary}", "security.selinux", LABEL,
                    follow_symlinks=False)
        staged = node(fd, temporary)
        require(staged is not None and same_inode(created, staged[0]), "android_tun_node_changed")
        validate_node(*staged)
        checkpoint()
        # link() is exclusive: an unexpected concurrent node is not replaced.
        os.link(temporary, "tun", src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        published = created
        current = os.stat("tun", dir_fd=fd, follow_symlinks=False)
        require(same_inode(created, current), "android_tun_publication_changed")
        os.unlink(temporary, dir_fd=fd)
        checkpoint()
        final = node(fd, "tun")
        require(final is not None and same_inode(created, final[0]), "android_tun_publication_changed")
        validate_node(*final)
        success = True
        return {"ok": True, "ready": True, "created": True}
    finally:
        # Roll back only our new inode, never an unknown replacement.
        for name, expected in ((temporary, created), ("tun", published if not success else None)):
            if expected is not None:
                try:
                    current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if same_inode(current, expected):
                        os.unlink(name, dir_fd=fd)
                except FileNotFoundError:
                    pass


def inspect_container(expected):
    proc = subprocess.run(["docker", "--context", "default", "inspect", "--type=container", expected["containerId"]],
                          capture_output=True, text=True, timeout=10)
    require(proc.returncode == 0, "android_tun_container_unavailable")
    result = json.loads(proc.stdout)
    require(isinstance(result, list) and len(result) == 1, "android_tun_container_ambiguous")
    item = result[0]
    labels = item.get("Config", {}).get("Labels", {}) or {}
    state = item.get("State", {})
    require(item.get("Id") == expected["containerId"]
            and item.get("Image") == expected["imageId"]
            and labels.get("dev.xenoid.owner") == "xenoid"
            and labels.get("dev.xenoid.instance_name") == expected["instanceName"]
            and labels.get("dev.xenoid.instance_id") == expected["instanceId"]
            and labels.get("dev.xenoid.resource_tag") == expected["resourceTag"]
            and state.get("Running") is True
            and type(state.get("Pid")) is int and state["Pid"] > 1
            and isinstance(state.get("StartedAt"), str) and state["StartedAt"]
            and item.get("HostConfig", {}).get("Privileged") is True,
            "android_tun_container_conflict")
    pid = state["Pid"]
    with open(f"/proc/{pid}/stat") as stream:
        parts = stream.read().rsplit(")", 1)[1].split()
    require(len(parts) > 19 and parts[19].isdigit(), "android_tun_pid_invalid")
    return pid, state["StartedAt"], parts[19]


def ensure(number, status):
    runtime = status.get("runtimeIdentity") or {}
    instance = status.get("instance") or {}
    require(isinstance(runtime, dict) and isinstance(instance, dict)
            and instance.get("instanceName") == f"phone-{number}",
            "android_tun_instance_mismatch")
    expected = {key: runtime.get(key) for key in ("containerId", "imageId", "instanceId")}
    expected.update(instanceName=instance["instanceName"], resourceTag=instance.get("resourceTag"))
    require(os.geteuid() == 0, "android_tun_engine_root_required")
    for key, pattern in (("containerId", r"[0-9a-f]{64}"),
                         ("imageId", r"sha256:[0-9a-f]{64}"),
                         ("instanceId", r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"),
                         ("resourceTag", r"[0-9a-f]{12}")):
        require(isinstance(expected.get(key), str) and re.fullmatch(pattern, expected[key]),
                "android_tun_request_invalid")
    owner = inspect_container(expected)

    def checkpoint():
        require(inspect_container(expected) == owner, "android_tun_runtime_changed")

    root = os.open(f"/proc/{owner[0]}/root", os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Pin the metadata to this image's actual Android policy, not a new
        # rule or an assumption about the host's SELinux enforcement mode.
        def policy(path):
            with open(f"/proc/self/fd/{root}/{path}") as stream:
                text = stream.read(2 * 1024 * 1024 + 1)
            require(len(text) <= 2 * 1024 * 1024, "android_tun_policy_invalid")
            return [line.split("#", 1)[0].split() for line in text.splitlines()]
        uevent = [line for line in policy("system/etc/ueventd.rc") if line and line[0] == "/dev/tun"]
        contexts = [line for line in policy("system/etc/selinux/plat_file_contexts") if line and line[0] == "/dev/tun"]
        require(uevent == [["/dev/tun", "0660", "system", "vpn"]]
                and contexts == [["/dev/tun", LABEL.rstrip(b"\0").decode()]],
                "android_tun_policy_conflict")
        fd = os.open("dev", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
        try:
            directory = os.fstat(fd)
            require(directory.st_dev != os.stat("/dev").st_dev
                    and directory.st_dev != os.fstat(root).st_dev
                    and directory.st_uid == 0 and not stat.S_IMODE(directory.st_mode) & 0o022,
                    "android_tun_directory_conflict")
            result = ensure_node(fd, checkpoint=checkpoint)
        finally:
            os.close(fd)
    finally:
        os.close(root)
    return result
