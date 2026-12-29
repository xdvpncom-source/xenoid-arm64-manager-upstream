"""Read-only deadline checks, appended to the recovery companion's host reader."""
from datetime import datetime, timezone


def overdue_events(db, row, limit, now):
    run, state, iteration, _ = row
    require(state == "running" and iteration > 0, "inactive")
    rows = db.execute("""SELECT time FROM events WHERE run_id=? AND iteration=?
        AND level='info' AND message=? LIMIT 2""",
        (run, iteration, f"Iteration {iteration} started")).fetchall()
    require(len(rows) == 1, "start_missing")
    elapsed = (now - datetime.fromisoformat(rows[0][0])).total_seconds()
    require(elapsed >= limit, "too_early")
    require(not db.execute("""SELECT 1 FROM regeneration_receipts
        WHERE json_extract(document, '$.status') IS NOT 'committed' LIMIT 1""").fetchone(),
        "native_receipt_pending")
    require(not db.execute("""SELECT 1 FROM events WHERE run_id=? AND iteration=?
        AND (message=? OR message LIKE 'Iteration % finished%' OR message LIKE 'Iteration % failed%')
        LIMIT 1""", (run, iteration, TARGET["legacy_consent"])).fetchone(), "boundary_changed")


def inspect_deadline(h, db, folder, d, row, config, admission):
    import identity_reservations as identity
    from qa_resource_runtime import pending_profile
    require(config.get("timeout") == 0 and config.get("interval") == 0, "settings_changed")

    def current():
        require(db.execute("SELECT id,state,iteration,config FROM runs WHERE current=1").fetchall() == [row],
                "run_changed")
        now = datetime.now(timezone.utc)
        overdue_events(db, row, TARGET["seconds"], now)
        # Allow a worker returning to its supervisor to finish normally.
        latest = db.execute("""SELECT time,message FROM events WHERE run_id=? AND iteration=?
            ORDER BY seq DESC LIMIT 1""", (row[0], row[2])).fetchone()
        require(latest and ((now - datetime.fromisoformat(latest[0])).total_seconds() >= 20
                or not latest[1].startswith(("QA cycle completed", "QA app cycle completed:",
                    "Retry requested", "QA attempt failed:", "Official Xenoid regeneration committed",
                    "Official Xenoid regenerate selected", "App data cleared;", "Assigned VPN route verified"))),
                "finishing")

    options = TARGET["options"]
    # v45 starts with no package override, then records the verified APK's
    # package via configure_run. Admit just these two states for a pinned APK.
    allowed = {options.get("package") or None}
    if not options.get("package") and TARGET.get("runtime_package"):
        allowed.add(TARGET["runtime_package"])
    require(config.get("assigned_apk") == TARGET["apk"] and config.get("assigned_apk_size") == TARGET["size"]
            and config.get("command_timeout") == options["command_timeout"]
            and config.get("android_user") == options.get("android_user")
            and (config.get("package") or None) in allowed
            and not any(config.get(k) for k in ("qa_canary", "window_actions", "app_test")), "options_changed")
    current()
    manager = h.trusted_device(d, config)
    with admission(), manager.instance_operation_lock(timeout_seconds=3):
        current()
        require(manager._observe_pending_operations() == {"regeneration": None, "convergence": None}
                and manager._pending_proxy_restore is None, "native_pending")
        owned, _ = manager._owned_container_record(timeout=4)
        require(owned and owned["Id"] == config["expected_container_id"] and owned["State"]["Running"] is True
                and not pending_profile(manager, owned), "owner_changed")
        root = identity.run_folder(folder, row[0])
        if root and os.path.lexists(root / "active.json"):
            active, req = identity.active_request(root, row[0])
            ack = identity._recovery_ack((root / active["path"]).with_suffix(".ack.json"), req)
            require(ack and ack["decision"] == "finalized", "reservation_pending")
        current()
    return "expired"

