"""Load the official CLI package without sharing per-operation overrides."""
import importlib.util
import hashlib
import os
from pathlib import Path
import secrets
import sys


class OfficialRegenerationPending(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def official_operation_id(config, key, receipt=None, state=None):
    """Keep the same native transaction for a durable worker operation."""
    run = config.get("run_id")
    if not isinstance(run, str) or not run or not isinstance(key, str) or not key:
        raise OfficialRegenerationPending("official_regeneration_operation_invalid")
    expected = hashlib.sha256((run + "\0" + key).encode()).hexdigest()[:32]
    saved = receipt.get("native_journal") if receipt is not None else None
    for journal in (saved, state):
        if journal is not None and (not isinstance(journal, dict)
                                    or journal.get("transactionId") != expected):
            raise OfficialRegenerationPending("official_regeneration_operation_mismatch")
    return expected


def official_native_gate(config, store, key, receipt):
    """Use native transaction checks only when no legacy request is owned.

    Existing legacy reservations require their original recovery path. Refuse
    both their durable receipt context and any active request, without editing
    or adopting either one.
    """
    if "identity_reservation_context" in receipt:
        raise OfficialRegenerationPending("official_legacy_identity_receipt_pending")
    root = Path(store.folder)
    legacy = root / "identity-reservations"
    if root.is_symlink() or legacy.is_symlink():
        raise OfficialRegenerationPending("official_legacy_identity_request_pending")
    if os.path.lexists(legacy):
        if not legacy.is_dir():
            raise OfficialRegenerationPending("official_legacy_identity_request_pending")

        def unreadable(error):
            raise OfficialRegenerationPending("official_legacy_identity_request_unreadable") from error

        for directory, folders, files in os.walk(legacy, followlinks=False, onerror=unreadable):
            for name in folders + files:
                path = Path(directory) / name
                if name == "active.json" or path.is_symlink():
                    raise OfficialRegenerationPending("official_legacy_identity_request_pending")
    official_operation_id(config, key, receipt)
    return None


def load_cli(upstream):
    """Return a private CLI facade for an already imported official runtime.

    The caller owns release verification and operation authorization. Loading
    this facade never starts a runtime command or changes a device profile.
    """
    source = Path(upstream).resolve(strict=True) / "src" / "xenoid"
    canonical = sys.modules.get("xenoid")
    if (canonical is None
            or Path(getattr(canonical, "__file__", "") or "").resolve() != source / "__init__.py"
            or tuple(Path(p).resolve() for p in getattr(canonical, "__path__", ())) != (source,)):
        raise ValueError("official_cli_runtime_source_mismatch")
    package = source / "cli"
    entry = package / "__init__.py"
    if not entry.is_file() or entry.is_symlink():
        raise ValueError("official_cli_package_unavailable")
    name = "xenoid._panel_regeneration_" + secrets.token_hex(8)
    if name in sys.modules:
        raise ValueError("official_cli_package_name_in_use")
    spec = importlib.util.spec_from_file_location(
        name, entry, submodule_search_locations=[str(package)])
    if spec is None or spec.loader is None:
        raise ValueError("official_cli_package_unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
        # Official command modules import _pkg from ._common. Bind their global
        # lookup to this facade so operation-local overrides stay private.
        for alias, child in list(sys.modules.items()):
            if alias == name or alias.startswith(name + "."):
                if "_pkg" in vars(child):
                    child._pkg = lambda: module

        def emit_result(data, args=None, *, view=None):
            module.print_json(data)

        module.emit_result = emit_result
        return module
    finally:
        # Functions retain their defining globals after the aliases disappear.
        for alias in list(sys.modules):
            if alias == name or alias.startswith(name + "."):
                del sys.modules[alias]
