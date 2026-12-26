"""Reviewed controller variants shared by recovery runtime and installation."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys


BASE_API = "b73cff2ab3ac6b8020a33f4e3035cba7f674bc2fd21b726c6848be321ae354db"
START_API = "93546bba1c6eb513d543de0955f25640a27560df3937343b1417988990c9cac1"
NATIVE_OWNER_API = "3ed606deb9ba95f01a1d3f470c21715fa5acafa2d61dbb322545bce010da111a"
CURRENT_WORKFLOW = "fba683a41ba79ff42ddf7750ef2e120e91719ff97d12a4e1908e1561f0986e91"
PREVIOUS_ADAPTIVE_WORKFLOW = "eec2926c9dfce102d16e82968e44b3247101fda6b1b1315ff0b4c4f7ddb20cb5"
ADAPTIVE_WORKFLOW = "b74af34aabae15ce56a9223788972b2db7258db28d0fbdae058a52e5de731c2a"
DEBUG_WORKFLOW = "088a30b9ca9135e047dd774db5bdf6255d4fa2ffb45d8295b8d07207a92a9cb8"
WORKFLOWS = frozenset((
    DEBUG_WORKFLOW,
    "e061ca0dd00806f88f87afa86363c2469d1f871003b98eac03eb697ffd7b3a0e",
    "77009c66d29d0c250b95a0804ec2c2063e3bad479cab8fd5050e18d26452d2aa",
    CURRENT_WORKFLOW,
    PREVIOUS_ADAPTIVE_WORKFLOW,
    ADAPTIVE_WORKFLOW,
))
READER = "e88c59ad3555aaadb28c061e2eb8d486c3ba3a4d5a108a3a4842eb5dba07354e"
START_MODULE = "a5feb661b794d0610b1d9b38730e71e22f1a1cccea621ab1a7fed773ec2a516e"
# The full controller pin covers its import names and call sites. Every extra
# immutable module it imports must also match its reviewed generated content.
# Manual Start on the official bridge with the verified prebuilt host bundle.
OFFICIAL_START_API = "67f5f83af39bed59f21f856d8fb9d1d8afd4767efa7b61165ae33962b265099d"
STOP_INTENT_API = "7c128a0bd654c2b76dc3f10cbeeb4c5669f18202a0bd108db97b7f3c2e82b968"
PREVIOUS_START_DEPENDENCIES = {
    "jobs.py": "ebdec4db5ef21962b8070ac82564300257f0ca2575230a4d3c74e53216fdde25",
    "upstream_panel.py": "fd208279ff888de7e7938a6125792b2c553f4fca596f555d367d3d6747131894",
    "upstream_worker.py": "9d71f7a980f5ac9fd9a9d209e5416e2d30837c56296e379d1343c2eb69c6c830",
    "official-host.tar.gz": "15dcedb3ef00652badf10e03a4365f4f83a9a5b97b09234c9d89979bb809adc4",
    "upstream_regeneration.py": "238bcc7bce788c1d0ae9a97eda51b89032af378660f20802e1e51715742bf318",
    "first_boot.py": "c97567494053c4e6af560a274642d1879e3823306fef28360218f60bca41f3bf",
    "device_enrollment.py": "d792747da67a95922f79f3a365de5c7e63004664e37134f3024392a0aeafcbc3",
    "build_seed.py": "6a112a27deb2edecfad4723502e95a78c47f73a5f09ed02b371c2bf2e5790f76",
    "official_start_readiness.py": "27e3fb70f7afc891119efa9b5217aa19f7b80f0739f25e5aac54f739445b9bbc",
}
V102_START_DEPENDENCIES = {
    "jobs.py": "ea54a170e39375568bf7304a09199517d55262bf1d6823dc9a982e00cab5f9e9",
    "upstream_panel.py": "050638a2b9fb2d4241c6d3fbb42c27f70e9b904369f144923bcafeed09fe1bba",
    "upstream_worker.py": "e925f2e21d04d39af6b1af29c78d3c1b3796de2badd9efa1da9ac5c9125f19ba",
    "official-host.tar.gz": "b3a6248a6a46b64f429ee5aa6c9bf53374439fcb1ba22fa2e52b00b648c63c46",
    "upstream_regeneration.py": "238bcc7bce788c1d0ae9a97eda51b89032af378660f20802e1e51715742bf318",
    "first_boot.py": "c97567494053c4e6af560a274642d1879e3823306fef28360218f60bca41f3bf",
    "device_enrollment.py": "d792747da67a95922f79f3a365de5c7e63004664e37134f3024392a0aeafcbc3",
    "build_seed.py": "6a112a27deb2edecfad4723502e95a78c47f73a5f09ed02b371c2bf2e5790f76",
    "official_start_readiness.py": "27e3fb70f7afc891119efa9b5217aa19f7b80f0739f25e5aac54f739445b9bbc",
}
V103_START_DEPENDENCIES = {
    **V102_START_DEPENDENCIES,
    "jobs.py": "ebdec4db5ef21962b8070ac82564300257f0ca2575230a4d3c74e53216fdde25",
    "upstream_panel.py": "234e9d7d113092576e99fe82c5af5fe367b6f8aafbef8e2cdea0e66372554953",
    "upstream_worker.py": "9d71f7a980f5ac9fd9a9d209e5416e2d30837c56296e379d1343c2eb69c6c830",
    "official-host.tar.gz": "cde159ce8294b7c38ad73806a178ebf59234a7da4c1faa1a611ace18448c4af5",
    "upstream_input.py": "f43b756583423a9750b89b202b9e3dec31001512a012f7b3d750b21db16f88e1",
    "apk_uninstall.py": "2ab704152707c4087956b0b30c96b1169ab59389ef135e71ce6131a858ba52c4",
}
PRIOR_START_DEPENDENCIES = {
    **V103_START_DEPENDENCIES,
    "official_start_readiness.py": "ee440fc88f5527ac3916ab48552e71ce8c0f46a34072c2905767628773416b95",
}
# Existing controllers may update the reboot adapter independently of the
# host archive. Pin the complete preceding bridge, including its panel code.
IN_PLACE_START_DEPENDENCIES = {
    **PREVIOUS_START_DEPENDENCIES,
    "official_start_readiness.py": PRIOR_START_DEPENDENCIES["official_start_readiness.py"],
}
SHELL_RETRY_DEPENDENCIES = {
    **V103_START_DEPENDENCIES,
    "official_start_readiness.py": "237dbf797999a629e98342ed1f2b424d3cb7eb72b1d20a97949a8be19baf77cf",
}
IN_PLACE_SHELL_RETRY_DEPENDENCIES = {
    **PREVIOUS_START_DEPENDENCIES,
    "official_start_readiness.py": SHELL_RETRY_DEPENDENCIES["official_start_readiness.py"],
}
DEPLOY_RETRY_DEPENDENCIES = {
    **V103_START_DEPENDENCIES,
    "official_start_readiness.py": "638cf1e27eef2e8d9754a666c8a4fb8d2f2dd8db640c73d75ed4288d0f463005",
}
IN_PLACE_DEPLOY_RETRY_DEPENDENCIES = {
    **PREVIOUS_START_DEPENDENCIES,
    "official_start_readiness.py": DEPLOY_RETRY_DEPENDENCIES["official_start_readiness.py"],
}
FIRST_RECOVERY_DEPENDENCIES = {
    **PREVIOUS_START_DEPENDENCIES,
    "official_start_readiness.py": "c0f8669787989082d8020d1af31949bf6311f42d32f79ef2b64797a5995779ce",
}
CAPACITY_DEPENDENCIES = {
    **PRIOR_START_DEPENDENCIES,
    "official-host.tar.gz": "5d365cd71b17facca6371325174fb74638e124ebb915ee6582317b3536543ebf",
    "upstream_panel.py": "fc4e50430ffa4c05aa46d6ccd5d5fb2ff2f759f7c81c4f64b9999762d914d952",
    "upstream_worker.py": "6e16d858e5bbea7fa531c4352fddfe52feb4023d5a71204bc941df3c33974bf3",
}
IN_PLACE_CAPACITY_DEPENDENCIES = {
    **IN_PLACE_START_DEPENDENCIES,
    "official-host.tar.gz": "4486e91d7430be8503606338c111f0f81ad3fe127f5f961703ce06ef985b2dcd",
    "upstream_panel.py": "352137cec025876f04ced4a226d9e795b5c85fcc48f35208f9fe81745e814497",
    "upstream_worker.py": "6e16d858e5bbea7fa531c4352fddfe52feb4023d5a71204bc941df3c33974bf3",
}
BOOT_RECOVERY_DEPENDENCIES = {
    **CAPACITY_DEPENDENCIES,
    "official_start_readiness.py": "3e12d49c32344f1b63a785f49fc09d44d79d47a74fdd92fab33ea48d4f1c4d9c",
}
IN_PLACE_BOOT_RECOVERY_DEPENDENCIES = {
    **IN_PLACE_CAPACITY_DEPENDENCIES,
    "official_start_readiness.py": BOOT_RECOVERY_DEPENDENCIES["official_start_readiness.py"],
}
OFFICIAL_START_DEPENDENCIES = {
    **BOOT_RECOVERY_DEPENDENCIES,
    "official_start_readiness.py": "17c329ea71dbac57acc510a0c6733b13902514030a49f63137625129931317b3",
}
IN_PLACE_RECOVERY_DEPENDENCIES = {
    **IN_PLACE_BOOT_RECOVERY_DEPENDENCIES,
    "official_start_readiness.py": OFFICIAL_START_DEPENDENCIES["official_start_readiness.py"],
}
# The Stop-aware deployment includes both helpers on existing panels as well.
IN_PLACE_STOP_DEPENDENCIES = {
    **IN_PLACE_RECOVERY_DEPENDENCIES,
    **{key: OFFICIAL_START_DEPENDENCIES[key] for key in ("upstream_input.py", "apk_uninstall.py")},
}
TRUSTED_PANEL_APIS = {
    STOP_INTENT_API: OFFICIAL_START_DEPENDENCIES,
    OFFICIAL_START_API: OFFICIAL_START_DEPENDENCIES,
    BASE_API: {},
    START_API: {"panel_start_readiness_" + START_MODULE + ".py": START_MODULE},
    NATIVE_OWNER_API: {"panel_start_readiness_" + START_MODULE + ".py": START_MODULE},
}


def need(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def _read(path, *, owner):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == owner
             and before.st_nlink == 1 and not before.st_mode & 0o022
             and 0 < before.st_size <= 8 * 1024**2, "untrusted_source")
        raw = stream.read(before.st_size + 1)
        after = os.fstat(stream.fileno())
    fields = lambda value: (value.st_dev, value.st_ino, value.st_size,
                            value.st_mtime_ns, value.st_ctime_ns)
    need(fields(before) == fields(after) and len(raw) == before.st_size,
         "source_changed")
    return raw


def validate_panel(panel, *, owner=0):
    """Read existing files only. Unknown API or dependency content blocks repair."""
    panel = Path(panel).resolve(strict=True)
    info = panel.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == owner
         and not info.st_mode & 0o022, "untrusted_panel")
    sha = lambda raw: hashlib.sha256(raw).hexdigest()
    controller = sha(_read(panel / "device_scripts.py", owner=owner))
    need(controller in TRUSTED_PANEL_APIS, "panel_changed")
    reader = sha(_read(panel / "qa_ui_reader.py", owner=owner))
    need(reader == READER, "reader_changed")
    actual = {"qa_ui_reader.py": reader}
    variants = [TRUSTED_PANEL_APIS[controller]]
    if controller == STOP_INTENT_API:
        variants.append(IN_PLACE_STOP_DEPENDENCIES)
    if controller == OFFICIAL_START_API:
        variants.extend([IN_PLACE_RECOVERY_DEPENDENCIES, BOOT_RECOVERY_DEPENDENCIES,
                         IN_PLACE_BOOT_RECOVERY_DEPENDENCIES, CAPACITY_DEPENDENCIES,
                         IN_PLACE_CAPACITY_DEPENDENCIES, PRIOR_START_DEPENDENCIES,
                         IN_PLACE_START_DEPENDENCIES, SHELL_RETRY_DEPENDENCIES,
                         IN_PLACE_SHELL_RETRY_DEPENDENCIES, DEPLOY_RETRY_DEPENDENCIES,
                         IN_PLACE_DEPLOY_RETRY_DEPENDENCIES, FIRST_RECOVERY_DEPENDENCIES,
                         V103_START_DEPENDENCIES, V102_START_DEPENDENCIES, PREVIOUS_START_DEPENDENCIES])
    # Read each file once. As soon as one pin differs, exclude that entire
    # release. Only the new release requires the two additional helpers.
    for name in TRUSTED_PANEL_APIS[controller]:
        if all(name not in variant for variant in variants):
            continue
        actual[name] = sha(_read(panel / name, owner=owner))
        variants = [variant for variant in variants if variant.get(name) == actual[name]]
        need(variants, "dependency_changed")
    need(any(actual == {"qa_ui_reader.py": reader, **variant} for variant in variants),
         "dependency_changed")
    return {"controller": controller, "dependencies": actual}


if __name__ == "__main__":
    need(len(sys.argv) == 2, "expected_panel_directory")
    print(json.dumps(validate_panel(Path(sys.argv[1])), sort_keys=True))
