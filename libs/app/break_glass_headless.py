"""Headless offline expiry runner for SysApps break-glass grants."""
from __future__ import annotations

from datetime import datetime, timezone
import os
import sys


def main() -> int:
    if os.geteuid() != 0:
        print(
            "SysApps break-glass expiry requires root.",
            file=sys.stderr,
        )
        return 77

    from libs.app import cfg
    try:
        cfg.load()
    except Exception:
        print(
            "SysApps break-glass configuration initialization failed.",
            file=sys.stderr,
        )
        return 1

    from libs.JBLibs.helper import getLogger, setLng
    from libs.app.break_glass_local import revoke_record_artifacts
    from libs.app.break_glass_lock import BreakGlassBusy, break_glass_lock
    from libs.app.break_glass_store import reconcile_expired

    log = getLogger(__name__)
    from libs.app.runtime_log import start_record
    log.info("%s", start_record(cfg.VERSION, "break-glass-expire"))
    try:
        setLng(cfg.LANGUAGE)
    except Exception:
        log.exception(
            "SysApps break-glass headless language initialization failed."
        )
        return 1

    machine_id = str(
        getattr(getattr(cfg, "machineInfo", None), "machine_id", "")
        or ""
    ).strip()
    if not machine_id:
        log.error(
            "SysApps break-glass expiry cannot run without machine_id."
        )
        return 1

    try:
        with break_glass_lock():
            result = reconcile_expired(
                machine_id=machine_id,
                now=datetime.now(timezone.utc),
                revoke=revoke_record_artifacts,
            )
    except BreakGlassBusy:
        log.info(
            "SysApps break-glass expiry skipped: lifecycle operation is busy."
        )
        return 0
    except Exception:
        log.exception("SysApps break-glass expiry reconcile failed.")
        return 1

    if result.failed:
        log.error(
            "SysApps break-glass expiry incomplete: revoked=%d, "
            "rejected=%d, failed=%d.",
            result.revoked,
            result.rejected_expired,
            result.failed,
        )
        return 2

    log.info(
        "SysApps break-glass expiry finished: revoked=%d, rejected=%d.",
        result.revoked,
        result.rejected_expired,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
