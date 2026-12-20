#!/usr/bin/env python3
"""Wrong-family GLES exports must never receive modern context queries."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

FIXTURE = Path(__file__).resolve().parent


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="Pinned native source checkout")
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    if not (root / "native/xenoid-zygote/xenoid_gles_vk.c").is_file():
        parser.error("The native graphics source is missing")
    compiler = shutil.which("cc")
    if not compiler:
        raise RuntimeError("host_c_compiler_unavailable")
    prebuilt = Path(subprocess.check_output(
        ["bash", "-c", 'source scripts/android-sdk-root.sh && '
         'xenoid_ndk_prebuilt "$(xenoid_ndk_require "$(xenoid_android_sdk_root)")"'],
        cwd=root, text=True, timeout=5,
    ).strip())
    macos = sys.platform == "darwin"
    with tempfile.TemporaryDirectory(prefix="xenoid-graphics-dispatch-") as temporary:
        work = Path(temporary)
        for directory in ("EGL", "GLES3", "KHR", "vulkan", "vk_video"):
            (work / directory).symlink_to(prebuilt / "sysroot/usr/include" / directory, target_is_directory=True)
        base = [compiler, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-DUSE_OZONE", "-I", str(work)]
        shared = ["-dynamiclib"] if macos else ["-shared", "-fPIC"]
        libraries = [work / "libwrong-GLESv1.so", work / "libGLESv2.so"]
        for source, library in zip(("gles1.c", "gles2.c"), libraries):
            subprocess.run([*base, *shared, str(FIXTURE / source), "-o", str(library)], check=True, timeout=10)
        probe = work / "dispatch-probe"
        subprocess.run([
            *base, "-DXENOID_GRAPHICS_TEST", "-Dgetuid=xenoid_graphics_test_uid",
            str(root / "native/xenoid-zygote/xenoid_gles_vk.c"), str(FIXTURE / "probe.c"),
            *map(str, libraries), "-pthread", *([] if macos else ["-ldl"]), "-o", str(probe),
        ], check=True, timeout=10)
        environment = dict(os.environ)
        library_path = "DYLD_LIBRARY_PATH" if macos else "LD_LIBRARY_PATH"
        environment[library_path] = str(work) + os.pathsep + environment.get(library_path, "")
        subprocess.run([str(probe)], check=True, timeout=5, env=environment)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
