"""Headless scheduler: one tick, independent update-check and Hub cadence.

No terminal recovery, forced logout, database migration or guarded policy
Apply. An interrupted install is quarantined for explicit manual Update.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from libs.app import cfg, scheduler_outcome
from libs.app.hub.sync_lock import HubSyncBusy, hub_sync_lock
from libs.app.hub.sync_policy import effective_sync_mode
from libs.app.runtime_lock import RuntimeLockError, try_acquire_interactive_lock
from libs.app.scheduler_state import (
    HUB_INTERVALS, UPDATE_CHECK_INTERVALS, History, SchedulerStateError,
    due, finish_install, load_history, load_pending, save_history, next_due_at,
)
from libs.app.post_update_sync import Request
from libs.app.process_utils import run_bounded
from libs.app.scheduler_retry import BusyRelease, load_busy_release, save_busy_release
from libs.app.self_updater import (
    ApplicationUpdater, ReleaseTarget, normalize_update_channel,
)

APP_ROOT = Path(__file__).resolve().parents[2]
TICK_LOCK = Path("/run/lock/jb_sys_apps_scheduler.lock")
_SHA = re.compile(r"[0-9a-f]{40}")
_HUB_LOCK_BUSY = 75
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?")
log = logging.getLogger(__name__)
_POLICY_REASONS = {
    "Invalid release SHA.": "invalid-sha",
    "OS is not a supported Debian-family distribution.": "unsupported-os",
    "A working Python 3.10+ virtual environment is required.": "invalid-runtime",
    "Untrusted submodule source change.": "submodule-source",
    "Invalid runtime input.": "invalid-runtime",
    "Cannot verify unattended release compatibility.": "verification-failed",
    "Candidate runtime preparation failed.": "dependency-stage-failed",
    "Target requirements must use exact package pins.": "requirements-format",
    "Invalid target requirements manifest.": "requirements-manifest",
    "Target requirements contain duplicate packages.": "requirements-duplicates",
}


def _child(
    root: Path, args: list[str], timeout: int, *,
    extra_env: dict[str, str] | None = None, progress_fd: int | None = None,
) -> int:
    try:
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
        env.pop("SYSAPPS_POST_UPDATE_REQUEST", None)
        env.pop("SYSAPPS_HUB_PROGRESS_FD", None)
        if progress_fd is not None:
            env["SYSAPPS_HUB_PROGRESS_FD"] = str(progress_fd)
        if extra_env:
            env.update(extra_env)
        return run_bounded(
            [str(root / "run.sh"), *args], cwd=root,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=timeout,
            env=env,
            # The previous updater may already have imported the old run_bounded.
            **({"pass_fds": (progress_fd,)} if progress_fd is not None else {}),
        )
    except (OSError, subprocess.SubprocessError):
        return 1


def sync_post_update_hub(root: Path, request: Request, *, interactive: bool = False) -> int:
    """Keep child output private. Only a manual terminal gets a separate progress FD."""
    receipt = {"SYSAPPS_POST_UPDATE_REQUEST": f"{request.sha}:{request.token}:{request.attempt}"}
    if interactive and os.name == "posix":
        try:
            fd = os.dup(sys.stdout.fileno()) if sys.stdout.isatty() else None
        except (OSError, ValueError):
            fd = None
        if fd is not None:
            try:
                return _child(root, ["--hub-sync"], 600, extra_env=receipt, progress_fd=fd)
            finally:
                os.close(fd)
    return _child(root, ["--hub-sync"], 600, extra_env=receipt)


def verify_installed_subprocess(root: Path, sha: str, version: str) -> bool:
    if not _SHA.fullmatch(sha) or not _VERSION.fullmatch(version):
        return False
    return _child(root, ["--scheduler-verify", sha, version], 120) == 0


def verify_runtime_for_post_update(root: Path, sha: str, version: str) -> bool:
    """Verify installed runtime in a fresh process without requiring Hub online."""
    if not _SHA.fullmatch(sha) or not _VERSION.fullmatch(version):
        return False
    return _child(root, ["--scheduler-verify", sha, version, "--offline"], 120) == 0


def verify_installed(root: Path, sha: str, version: str, *, require_hub: bool = True) -> bool:
    """Verify the exact release, its runtime imports and optionally Hub readiness."""
    if not _SHA.fullmatch(sha) or not _VERSION.fullmatch(version):
        return False
    try:
        cfg.load()
        from libs.JBLibs.helper import setLng
        from libs.JBLibs import __version__ as library_version
        setLng(cfg.LANGUAGE)
        from libs.JBLibs.helper import getLogger
        from libs.app.runtime_log import start_record
        verifier_log = getLogger(__name__)
        verifier_log.info("%s", start_record(cfg.VERSION, "scheduler-verify"))
        updater = ApplicationUpdater(root)
        if cfg.VERSION != version or updater._head() != sha or updater._read_release_version() != version:
            return False
        if not library_version or not updater._verify_clean_worktrees():
            return False
        if not updater._verify_submodule("libs/JBLibs")[0]:
            return False
        # Import the normal bootstrap modules, but never start a menu,
        # apply cached policies, or run any startup settings import.
        from libs.app.menus import menuBoss
        from libs.app.hub.runtime import hub_runtime
        if require_hub and cfg.HUB_ENABLED and not hub_runtime.refresh_status().ready:
            return False
        # A previous-version scheduler verifies the freshly installed code in
        # this process. Persist before it clears its interrupted-install marker.
        pending = load_pending()
        if pending is not None and pending.target_sha == sha and pending.version == version:
            if version in ("2.26.22-rc.1", "2.26.22"):
                # The old installer calls the online finalizer while holding
                # both locks. Staging and the fresh offline check are read-only.
                if not require_hub:
                    return True
                if (root / "venv310").is_symlink():
                    from libs.app.setup_runtime import finish_legacy_install
                    if not updater._verify_scheduled_base():
                        return False
                    verifier_log.info("scheduler finalize phase=physical-venv version=%s", version)
                    finish_legacy_install(root, pending, lambda: verify_runtime_for_post_update(root, sha, version))
                    verifier_log.info("scheduler finalize result=ok phase=physical-venv")
                else:
                    from libs.app.setup_runtime import verify_physical_install
                    verify_physical_install(root, sha)
            from libs.app.post_update_sync import mark
            try:
                mark(sha)
            except (OSError, SchedulerStateError):
                log.warning("scheduler post-update hub request error code=write-failed")
        verifier_log.info("scheduler verify result=ok phase=installed-runtime")
        return True
    except Exception as exc:
        log.warning("scheduler verify result=failed phase=installed-runtime kind=%s", type(exc).__name__)
        return False


def _queue_verified_current(updater: ApplicationUpdater) -> None:
    if not cfg.HUB_ENABLED:
        return
    try:
        sha, version = updater._head(), updater._read_release_version()
        if sha and version:
            scheduler_outcome.queue_verified_request(sha, version)
    except (OSError, SchedulerStateError):
        log.warning("scheduler update outcome deferred reason=local-queue")


def _queue_failed_outcome(
    updater: ApplicationUpdater, target: ReleaseTarget, result: str,
    reason: str, rollback: str,
) -> None:
    if not cfg.HUB_ENABLED:
        return
    try:
        sha = updater._head() or ""
        version = updater._read_release_version() or ""
        scheduler_outcome.queue(scheduler_outcome.failure(
            target.version, target.sha, version, sha, result, reason, rollback,
        ))
    except (OSError, SchedulerStateError):
        log.warning("scheduler update outcome deferred reason=local-queue")


def _attempt_update(
    root: Path, target: ReleaseTarget, history: History, *, before_sha: str | None = None,
) -> bool:
    """Returns True only for a newly installed, freshly verified release."""
    history.update.start(int(time.time()))
    save_history(history)
    lock = None
    installed = False
    try:
        lock, _owner = try_acquire_interactive_lock()
        if lock is None:
            # A live interactive menu owns the authoritative flock. Never
            # wait for it, terminate it, or mutate the checkout beside it;
            # the next due scheduler attempt will retry the release.
            history.update.finish(int(time.time()), "busy")
            log.warning("scheduler update skipped reason=interactive-busy")
            return False
        with lock.operation_scope("sysapps.scheduled-update"), hub_sync_lock():
            if load_pending() is not None:
                log.warning("scheduler update blocked reason=repair-required")
                history.update.finish(int(time.time()), "repair-required")
                return False
            updater = ApplicationUpdater(
                root,
                scheduled_target=target,
                channel=normalize_update_channel(
                    getattr(cfg, "SCHEDULER_UPDATE_CHANNEL", "main")
                ),
            )
            _queue_verified_current(updater)
            if before_sha is not None and updater._head() != before_sha:
                history.update.finish(int(time.time()), "blocked-base")
                _queue_failed_outcome(updater, target, "blocked-base", "changed-base", "not-needed")
                log.warning("scheduler update retry discarded reason=changed-base")
                return False
            try:
                report = updater.run()
            except Exception:
                partial = load_pending() is not None
                result = "repair-required" if partial else "failed"
                history.update.finish(int(time.time()), result)
                _queue_failed_outcome(
                    updater, target, result, "unexpected-error", "repair-required" if partial else "not-needed",
                )
                log.warning("scheduler update failed reason=unexpected-error")
                return False
            if not report.success:
                history.update.finish(
                    int(time.time()), "repair-required" if load_pending() is not None else report.scheduled_status
                )
                log.warning("scheduler update result=%s", history.update.result)
                if history.update.result == "blocked-policy":
                    log.warning("scheduler update blocked-policy reason=%s", _POLICY_REASONS.get(report.error, "unknown"))
                rollback = getattr(report, "rollback_state", "not-needed")
                if history.update.result == "repair-required" and rollback == "not-needed":
                    rollback = "repair-required"
                reason = getattr(report, "failure_phase", "") or _POLICY_REASONS.get(report.error) or {
                    "blocked-base": "changed-base", "blocked-hub": "hub-compatibility",
                    "blocked": "release-verification",
                }.get(history.update.result, "unknown")
                _queue_failed_outcome(updater, target, history.update.result, reason, rollback)
                if rollback == "verified":
                    log.warning("scheduler update rollback verified")
                return False
            # Only fixed codes are logged; plugin identifiers and exception text
            # may contain configuration or secrets and are never emitted here.
            known_codes = ("skip-disabled", "skip-auto-update-disabled", "skip-private-not-installed", "optional-failure", "catalog-error")
            warning_codes = getattr(report, "warning_codes", ())
            for code in known_codes:
                count = warning_codes.count(code)
                if count:
                    log.info("scheduler update warning code=%s count=%d", code, count)
            unclassified = len(report.warnings) - sum(warning_codes.count(code) for code in known_codes)
            if unclassified > 0:
                log.info("scheduler update warning code=unclassified count=%d", unclassified)
            if not getattr(report, 'scheduled_verified', False):
                pending = load_pending()
                if pending is None or pending.target_sha != target.sha or pending.version != target.version:
                    log.warning("scheduler update blocked reason=pending-marker")
                    history.update.finish(int(time.time()), "repair-required")
                    _queue_failed_outcome(updater, target, "repair-required", "pending-marker", "repair-required")
                    return False
                if not verify_installed_subprocess(root, target.sha, target.version):
                    log.warning("scheduler update blocked reason=verification-failed")
                    history.update.finish(int(time.time()), "repair-required")
                    _queue_failed_outcome(updater, target, "repair-required", "installed-verification", "repair-required")
                    return False
                try:
                    finish_install(pending)
                except (OSError, SchedulerStateError):
                    history.update.finish(int(time.time()), "repair-required")
                    _queue_failed_outcome(updater, target, "repair-required", "pending-marker", "repair-required")
                    return False
            _queue_verified_current(updater)
            history.update.finish(
                int(time.time()), "warning" if report.warnings else "installed", ok=True,
            )
            installed = True
            log.info("scheduler update result=%s version=%s", history.update.result, target.version)
    except HubSyncBusy:
        log.warning("scheduler update skipped reason=hub-busy")
        history.update.finish(int(time.time()), "busy")
    except (OSError, RuntimeLockError, SchedulerStateError):
        log.warning("scheduler update failed reason=runtime-or-state")
        history.update.finish(int(time.time()), "repair-required" if load_pending() is not None else "failed")
    finally:
        if lock is not None:
            lock.close()
        save_history(history)
    return installed


def _install_selected(
    root: Path, target: ReleaseTarget, history: History, *, before_sha: str | None = None,
) -> None:
    log.info("scheduler update started version=%s", target.version)
    try:
        if before_sha is None:
            _attempt_update(root, target, history)
        else:
            _attempt_update(root, target, history, before_sha=before_sha)
    except Exception:
        log.warning("scheduler update failed reason=unexpected-error")
        history.update.finish(int(time.time()), "failed")
        save_history(history)


def _save_retry(selected: BusyRelease | None) -> None:
    try:
        save_busy_release(selected)
    except (OSError, SchedulerStateError):
        log.warning("scheduler deferred release state could not be saved")


def _retry_busy_release(root: Path, history: History, channel: str) -> bool:
    """Retry the selected release and report whether it still waits on a lock."""
    if history.check.result != "available" or history.update.result != "busy":
        return False
    try:
        selected = load_busy_release()
    except (OSError, SchedulerStateError):
        log.warning("scheduler deferred release state could not be read")
        return False
    if selected is None or (
        selected.channel != channel
        or selected.version != history.available_version
        or selected.checked_at != history.check.success
    ):
        return False
    log.info("scheduler update retry after busy version=%s", selected.version)
    _install_selected(root, selected.target, history, before_sha=selected.before_sha)
    if history.update.result == "busy":
        return True
    _save_retry(None)
    return False


def tick(root: Path = APP_ROOT) -> int:
    """Run due jobs once; history uses only finite codes and UTC timestamps."""
    cfg.load()
    from libs.JBLibs.helper import getLogger
    global log
    log = getLogger(__name__)
    from libs.app.runtime_log import start_record
    log.info("%s", start_record(cfg.VERSION, "scheduler-tick"))
    history = load_history()
    now = int(time.time())
    pending = load_pending()
    if pending is not None:
        log.warning("scheduler jobs blocked reason=repair-required")
        history.update.finish(now, "repair-required")
        save_history(history)
        # An interrupted install may have mixed code/dependencies. Do not
        # run the Hub against it until a manual Update verifies the runtime.
        return 1

    check_enabled = cfg.SCHEDULER_UPDATE_CHECK is True
    auto_install = cfg.SCHEDULER_AUTO_INSTALL is True
    update_waiting_for_lock = False
    scheduler_rc = 0
    check_interval = cfg.SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES
    check_interval_valid = (
        type(check_interval) is int and check_interval in UPDATE_CHECK_INTERVALS
    )
    channel = normalize_update_channel(getattr(cfg, "SCHEDULER_UPDATE_CHANNEL", "main"))
    if check_enabled and check_interval_valid and due(history.check, now, check_interval * 60):
        log.info("scheduler release-check started interval_min=%d", check_interval)
        history.check.start(now, "checking")
        save_history(history)
        try:
            available = ApplicationUpdater(root, channel=channel).check_availability(
                timeout=15, cache_ttl=0
            )
            code = available.state.replace("_", "-")
            if code not in ("current", "available", "unknown", "local-ahead"):
                code = "unknown"
            history.available_version = (
                available.remote_version if _VERSION.fullmatch(available.remote_version) else ""
            )
            history.check.finish(int(time.time()), code, ok=code != "unknown")
            log.info("scheduler release-check result=%s version=%s", code, history.available_version or "-")
            save_history(history)
            if code == "available" and auto_install:
                if (
                    _SHA.fullmatch(available.target_sha)
                    and _VERSION.fullmatch(available.remote_version)
                    and available.remote_tag == "sys-apps-v" + available.remote_version
                ):
                    target = ReleaseTarget(available.remote_version, available.target_sha, available.remote_tag)
                    _install_selected(root, target, history)
                    if history.update.result == "busy" and _SHA.fullmatch(available.local_head):
                        _save_retry(BusyRelease(
                            available.local_head, target.sha, target.version, channel, history.check.success,
                        ))
                        update_waiting_for_lock = True
                else:
                    log.warning("scheduler update blocked reason=invalid-target")
                    history.update.finish(int(time.time()), "blocked")
            elif code == "available":
                log.info("scheduler update skipped reason=disabled")
                history.update.finish(int(time.time()), "disabled")
        except Exception:
            # Git/lookup failures do not suppress a due independent Hub job.
            history.check.finish(int(time.time()), "unknown")
            log.warning("scheduler release-check failed reason=lookup-error")
    elif check_enabled and not check_interval_valid:
        log.warning("scheduler release-check blocked reason=invalid-interval")
        history.check.finish(now, "blocked")
        scheduler_rc = 1
    elif not check_enabled:
        log.debug("scheduler release-check skipped reason=disabled")
        history.check.finish(now, "disabled")
    else:
        log.debug("scheduler release-check skipped reason=not-due next_epoch=%d", next_due_at(history.check, now, check_interval * 60))
        if auto_install:
            update_waiting_for_lock = _retry_busy_release(root, history, channel)
    save_history(history)

    if load_pending() is not None:
        log.warning("scheduler hub-sync blocked reason=repair-required")
        history.update.finish(int(time.time()), "repair-required")
        save_history(history)
        return 1

    interval = cfg.HUB_SYNC_INTERVAL_MINUTES
    hub_active = cfg.HUB_ENABLED and effective_sync_mode() == "timer"
    if hub_active and (type(interval) is not int or interval not in HUB_INTERVALS):
        log.warning("scheduler hub-sync blocked reason=invalid-interval")
        history.hub.finish(int(time.time()), "blocked")
        save_history(history)
        return 1
    if hub_active:
        if update_waiting_for_lock:
            # Even if the other process releases its flock moments later, keep
            # this tick from starting a collector before the queued install.
            log.info("scheduler hub-sync deferred reason=update-waiting-for-lock")
            return scheduler_rc
        now = int(time.time())
        from libs.app.post_update_sync import begin
        hub_was_busy = history.hub.result == "busy"
        try:
            outcomes_waiting = scheduler_outcome.has_pending()
        except (OSError, SchedulerStateError):
            log.warning("scheduler update outcome deferred reason=local-queue")
            outcomes_waiting = False
        try:
            retry_receipt = hub_was_busy or outcomes_waiting
            request = begin(now=now, retry_pending=True) if retry_receipt else begin(now=now)
        except (OSError, SchedulerStateError):
            log.warning("scheduler post-update hub request error code=read-or-claim-failed")
            request = None
        if request is not None and ApplicationUpdater(root)._head() != request.sha:
            log.warning("scheduler post-update hub-sync deferred reason=release-changed")
            request = None
        if request is not None or outcomes_waiting or hub_was_busy or due(history.hub, now, interval * 60):
            log.info("scheduler hub-sync started interval_min=%d", interval)
            history.hub.start(now)
            save_history(history)
            if request is None:
                rc = _child(root, ["--hub-sync"], 600)
            else:
                rc = sync_post_update_hub(root, request)
            result = {0: "ok", 2: "warning", _HUB_LOCK_BUSY: "busy"}.get(rc, "failed")
            history.hub.finish(int(time.time()), result, ok=rc == 0)
            log.info("scheduler hub-sync finished result=%s rc=%d", history.hub.result, rc)
            save_history(history)
            if rc == _HUB_LOCK_BUSY:
                return scheduler_rc
            if rc:
                return 2 if rc == 2 else 1
        else:
            log.debug("scheduler hub-sync skipped reason=not-due next_epoch=%d", next_due_at(history.hub, now, interval * 60))
    else:
        log.debug("scheduler hub-sync skipped reason=disabled")
        history.hub.finish(int(time.time()), "disabled")
        save_history(history)
    return scheduler_rc


def main(args: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if args is None else args)
    if os.geteuid() != 0:
        return 77
    if len(args) == 3 and args[0] == "--scheduler-verify":
        return 0 if verify_installed(APP_ROOT, args[1], args[2]) else 1
    if len(args) == 4 and args[0] == "--scheduler-verify" and args[3] == "--offline":
        return 0 if verify_installed(APP_ROOT, args[1], args[2], require_hub=False) else 1
    if args != ["--scheduler-tick"]:
        return 2
    try:
        with hub_sync_lock(path=TICK_LOCK):
            started = time.monotonic()
            rc = 1
            try:
                rc = tick()
                return rc
            finally:
                log.info("scheduler tick finished rc=%d elapsed=%.3fs", rc, time.monotonic() - started)
    except HubSyncBusy:
        print("SysApps scheduler: tick skipped reason=busy.", file=sys.stderr)
        return 0
    except Exception:
        # Never put raw subprocess/DB/config errors into systemd history.
        print("SysApps scheduler: state or runtime verification failed.", file=sys.stderr)
        return 1
