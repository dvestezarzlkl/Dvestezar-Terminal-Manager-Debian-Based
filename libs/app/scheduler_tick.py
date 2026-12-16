"""Headless scheduler: one tick, independent update-check and Hub cadence.

No terminal recovery, forced logout, database migration or guarded policy
Apply. An interrupted install is quarantined for explicit manual Update.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import time

from libs.app import cfg
from libs.app.hub.sync_lock import HubSyncBusy, hub_sync_lock
from libs.app.hub.sync_policy import effective_sync_mode
from libs.app.runtime_lock import RuntimeLockError, try_acquire_interactive_lock
from libs.app.scheduler_state import (
    HUB_INTERVALS, UPDATE_CHECK_INTERVALS, History, SchedulerStateError,
    due, finish_install, load_history, load_pending, save_history,
)
from libs.app.process_utils import run_bounded
from libs.app.self_updater import (
    ApplicationUpdater, ReleaseTarget, normalize_update_channel,
)

APP_ROOT = Path(__file__).resolve().parents[2]
TICK_LOCK = Path("/run/lock/jb_sys_apps_scheduler.lock")
_SHA = re.compile(r"[0-9a-f]{40}")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?")


def _child(root: Path, args: list[str], timeout: int) -> int:
    try:
        return run_bounded(
            [str(root / "run.sh"), *args], cwd=root,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=timeout,
            env=dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1"),
        )
    except (OSError, subprocess.SubprocessError):
        return 1


def verify_installed_subprocess(root: Path, sha: str, version: str) -> bool:
    if not _SHA.fullmatch(sha) or not _VERSION.fullmatch(version):
        return False
    return _child(root, ["--scheduler-verify", sha, version], 120) == 0


def verify_installed(root: Path, sha: str, version: str) -> bool:
    """Fresh process: exact installed commit, mandatory gitlink, imports, Hub readiness."""
    if not _SHA.fullmatch(sha) or not _VERSION.fullmatch(version):
        return False
    try:
        cfg.load()
        from libs.JBLibs.helper import setLng
        from libs.JBLibs import __version__ as library_version
        setLng(cfg.LANGUAGE)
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
        if cfg.HUB_ENABLED and not hub_runtime.refresh_status().ready:
            return False
        return True
    except Exception:
        return False


def _attempt_update(root: Path, target: ReleaseTarget, history: History) -> bool:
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
            return False
        with lock.operation_scope("sysapps.scheduled-update"), hub_sync_lock():
            if load_pending() is not None:
                history.update.finish(int(time.time()), "repair-required")
                return False
            updater = ApplicationUpdater(
                root,
                scheduled_target=target,
                channel=normalize_update_channel(
                    getattr(cfg, "SCHEDULER_UPDATE_CHANNEL", "main")
                ),
            )
            report = updater.run()
            if not report.success:
                history.update.finish(
                    int(time.time()), "repair-required" if load_pending() is not None else report.scheduled_status
                )
                return False
            pending = load_pending()
            if pending is None or pending.target_sha != target.sha or pending.version != target.version:
                history.update.finish(int(time.time()), "repair-required")
                return False
            if not verify_installed_subprocess(root, target.sha, target.version):
                history.update.finish(int(time.time()), "repair-required")
                return False
            finish_install(pending)
            history.update.finish(
                int(time.time()), "warning" if report.warnings else "installed", ok=True,
            )
            installed = True
    except HubSyncBusy:
        history.update.finish(int(time.time()), "busy")
    except (OSError, RuntimeLockError, SchedulerStateError):
        history.update.finish(int(time.time()), "repair-required" if load_pending() is not None else "failed")
    finally:
        if lock is not None:
            lock.close()
        save_history(history)
    return installed


def tick(root: Path = APP_ROOT) -> int:
    """Run due jobs once; history uses only finite codes and UTC timestamps."""
    cfg.load()
    history = load_history()
    now = int(time.time())
    pending = load_pending()
    if pending is not None:
        history.update.finish(now, "repair-required")
        save_history(history)
        # An interrupted install may have mixed code/dependencies. Do not
        # run the Hub against it until a manual Update verifies the runtime.
        return 1

    check_enabled = cfg.SCHEDULER_UPDATE_CHECK is True
    auto_install = cfg.SCHEDULER_AUTO_INSTALL is True
    scheduler_rc = 0
    check_interval = cfg.SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES
    check_interval_valid = (
        type(check_interval) is int and check_interval in UPDATE_CHECK_INTERVALS
    )
    if check_enabled and check_interval_valid and due(history.check, now, check_interval * 60):
        history.check.start(now, "checking")
        save_history(history)
        try:
            channel = normalize_update_channel(
                getattr(cfg, "SCHEDULER_UPDATE_CHANNEL", "main")
            )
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
            save_history(history)
            if code == "available" and auto_install:
                if (
                    _SHA.fullmatch(available.target_sha)
                    and _VERSION.fullmatch(available.remote_version)
                    and available.remote_tag == "sys-apps-v" + available.remote_version
                ):
                    target = ReleaseTarget(available.remote_version, available.target_sha, available.remote_tag)
                    try:
                        _attempt_update(root, target, history)
                    except Exception:
                        history.update.finish(int(time.time()), "failed")
                        save_history(history)
                else:
                    history.update.finish(int(time.time()), "blocked")
            elif code == "available":
                history.update.finish(int(time.time()), "disabled")
        except Exception:
            # Git/lookup failures do not suppress a due independent Hub job.
            history.check.finish(int(time.time()), "unknown")
    elif check_enabled and not check_interval_valid:
        history.check.finish(now, "blocked")
        scheduler_rc = 1
    elif not check_enabled:
        history.check.finish(now, "disabled")
    save_history(history)

    if load_pending() is not None:
        history.update.finish(int(time.time()), "repair-required")
        save_history(history)
        return 1

    interval = cfg.HUB_SYNC_INTERVAL_MINUTES
    hub_active = cfg.HUB_ENABLED and effective_sync_mode() == "timer"
    if hub_active and (type(interval) is not int or interval not in HUB_INTERVALS):
        history.hub.finish(int(time.time()), "blocked")
        save_history(history)
        return 1
    if hub_active:
        now = int(time.time())
        if due(history.hub, now, interval * 60):
            history.hub.start(now)
            save_history(history)
            rc = _child(root, ["--hub-sync"], 600)
            history.hub.finish(int(time.time()), "ok" if rc == 0 else ("warning" if rc == 2 else "failed"), ok=rc == 0)
            save_history(history)
            if rc:
                return 2 if rc == 2 else 1
    else:
        history.hub.finish(int(time.time()), "disabled")
        save_history(history)
    return scheduler_rc


def main(args: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if args is None else args)
    if os.geteuid() != 0:
        return 77
    if len(args) == 3 and args[0] == "--scheduler-verify":
        return 0 if verify_installed(APP_ROOT, args[1], args[2]) else 1
    if args != ["--scheduler-tick"]:
        return 2
    try:
        with hub_sync_lock(path=TICK_LOCK):
            return tick()
    except HubSyncBusy:
        return 0
    except Exception:
        # Never put raw subprocess/DB/config errors into systemd history.
        print("SysApps scheduler: state or runtime verification failed.", file=sys.stderr)
        return 1
