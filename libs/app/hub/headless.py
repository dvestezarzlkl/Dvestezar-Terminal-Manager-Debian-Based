"""Noninteractive SysApps Hub entrypoint for a systemd oneshot service."""
from __future__ import annotations

from logging import Logger
import os
from pathlib import Path
import re
import sys


def _ack_post_update_sync(log: Logger) -> None:
    """Acknowledge only a successful sync for the exact claimed release."""
    receipt = os.environ.get("SYSAPPS_POST_UPDATE_REQUEST", "")
    match = re.fullmatch(r"([0-9a-f]{40}):([0-9a-f]{32}):([0-9]{1,13})", receipt)
    if not match:
        return
    from libs.app.post_update_sync import Request, complete
    from libs.app.scheduler_state import SchedulerStateError
    from libs.app.self_updater import ApplicationUpdater
    request = Request(match.group(1), match.group(2), int(match.group(3)))
    try:
        root = Path(__file__).resolve().parents[3]
        if ApplicationUpdater(root)._head() == request.sha:
            complete(request)
    except (OSError, SchedulerStateError):
        log.warning("scheduler post-update hub request error code=ack-failed")


def main() -> int:
    # Run outside menuBoss/c_menu and its interactive /tmp/jb_sys_apps.lock.
    if os.geteuid() != 0:
        print("SysApps Hub collection requires root.", file=sys.stderr)
        return 77

    # Take the collector lock before importing cfg/providers, not only
    # immediately before database writes. Update holds the same lock.
    from .sync_lock import HubSyncBusy, hub_sync_lock
    try:
        with hub_sync_lock():
            return _main_locked()
    except HubSyncBusy:
        print("SysApps Hub collection deferred: another operation owns the lock.", file=sys.stderr)
        return 75  # Retry at the next tick, without advancing normal cadence.
    except OSError:
        print("SysApps Hub collection failed to acquire its lock.", file=sys.stderr)
        return 1


def _main_locked() -> int:
    from libs.app import cfg
    try:
        cfg.load()
    except Exception:
        print("SysApps Hub headless configuration initialization failed.", file=sys.stderr)
        return 1

    # Match the interactive bootstrap: logging is initialized after cfg.load().
    from libs.JBLibs.helper import getLogger, setLng
    from .provider_discovery import register_collectors
    from .runtime import hub_runtime

    log = getLogger(__name__)
    from libs.app.runtime_log import start_record
    log.info("%s", start_record(cfg.VERSION, "hub-sync"))
    try:
        setLng(cfg.LANGUAGE)
    except Exception:
        log.exception("SysApps Hub headless language initialization failed.")
        return 1

    post_update = bool(os.environ.get("SYSAPPS_POST_UPDATE_REQUEST"))
    if not cfg.HUB_ENABLED:
        log.info("SysApps Hub collection skipped: Hub is disabled.")
        return 1 if post_update else 0

    if post_update:
        from .sync_policy import effective_sync_mode

        if effective_sync_mode() != "timer":
            log.info("SysApps post-update Hub collection deferred: timer mode is inactive.")
            return 1

    if post_update:
        from libs.app.scheduler_outcome import queue_verified_request
        from libs.app.scheduler_state import SchedulerStateError, load_pending
        from libs.app.self_updater import ApplicationUpdater

        try:
            if load_pending() is None:
                updater = ApplicationUpdater(Path(__file__).resolve().parents[3])
                sha, version = updater._head(), updater._read_release_version()
                if sha and version:
                    queue_verified_request(sha, version)
        except (OSError, SchedulerStateError):
            log.warning("scheduler update outcome deferred reason=local-queue")
            return 1

    hub_runtime.clear_providers()
    try:
        warnings = register_collectors(hub_runtime)
    except Exception:
        log.exception("SysApps Hub collector discovery failed.")
        return 1

    progress = None
    raw_fd = os.environ.pop("SYSAPPS_HUB_PROGRESS_FD", "")
    if post_update and re.fullmatch(r"[0-9]{1,9}", raw_fd):
        fd = int(raw_fd)
        if fd > 2 and os.isatty(fd):
            from libs.app.update_progress import hub_steps
            os.set_inheritable(fd, False)
            progress = hub_steps(fd)
    report = hub_runtime.sync_all(progress) if progress is not None else hub_runtime.sync_all()
    if report.error:
        log.error("SysApps Hub scheduled collection failed: %s", report.error)
        return 1
    for warning in warnings + report.warnings:
        log.warning("SysApps Hub scheduled collection warning: %s", warning)
    log.info(
        "SysApps Hub scheduled collection finished: %d provider(s), %d warning(s).",
        len(report.provider_counts),
        len(warnings) + len(report.warnings),
    )
    if warnings or report.warnings:
        return 2
    if report.success:
        _ack_post_update_sync(log)
    elif post_update:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
