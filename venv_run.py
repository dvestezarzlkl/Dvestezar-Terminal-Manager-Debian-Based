#!/usr/bin/env python3.10
from datetime import datetime
import os
from pathlib import Path
import sys

from libs.app.cli import CliAction, parse_cli_action, print_cli_help, print_cli_version


_cli_action = parse_cli_action(sys.argv[1:])
if _cli_action is CliAction.VERSION:
    from libs.app import cfg as _cli_cfg

    print_cli_version(_cli_cfg.VERSION)
    sys.exit(0)
if _cli_action is CliAction.HELP:
    print_cli_help()
    sys.exit(0)

if os.geteuid() != 0:
    print("SysApps vyžaduje oprávnění root. Spusťte: sudo sys_apps", file=sys.stderr)
    sys.exit(1)

# Break-glass TTL cleanup is fully local and must bypass interactive/menu locks.
if "--break-glass-expire" in sys.argv[1:]:
    if sys.argv[1:] != ["--break-glass-expire"]:
        print("Usage: sys_apps --break-glass-expire", file=sys.stderr)
        sys.exit(2)
    from libs.app.break_glass_headless import main as break_glass_headless_main
    sys.exit(break_glass_headless_main())

# Scheduler selects headless execution before terminal imports. Its update path
# takes the same nonblocking interactive lock; Hub jobs keep their own lock.
if sys.argv[1:2] and sys.argv[1] in ("--scheduler-tick", "--scheduler-verify"):
    from libs.app.scheduler_tick import main as scheduler_main
    sys.exit(scheduler_main(sys.argv[1:]))

# Headless collector must be selected before terminal imports and the menu lock.
if "--hub-sync" in sys.argv[1:]:
    if sys.argv[1:] != ["--hub-sync"]:
        print("Usage: sys_apps --hub-sync", file=sys.stderr)
        sys.exit(2)
    from libs.app.hub.headless import main as hub_headless_main
    sys.exit(hub_headless_main())

# Post-boot SFTP/CIFS availability recovery must bypass terminal/menu imports
# and the interactive session lock, just like Hub headless synchronization.
if "--sftp-cifs-reconcile" in sys.argv[1:]:
    if sys.argv[1:] != ["--sftp-cifs-reconcile"]:
        print("Usage: sys_apps --sftp-cifs-reconcile", file=sys.stderr)
        sys.exit(2)
    from libs.app.menus.app_33_sftpmanagr.cifs_reconcile import main as cifs_reconcile_main
    sys.exit(cifs_reconcile_main())

# Desired-State validation/inspection/planning is headless and must not
# initialize the interactive terminal/menu stack. Apply is intentionally
# not exposed here until concrete capability handlers own guarded mutation.
if sys.argv[1:2] == ["desired-state"]:
    from libs.app.desired_state_headless import main as desired_state_headless_main
    sys.exit(desired_state_headless_main(sys.argv[2:]))

from time import perf_counter

from libs.app.runtime_flags import (
    configure_runtime_args,
    local_settings_override_enabled,
)

_bootstrap_started = perf_counter()
_runtime_args_started = perf_counter()
sys.argv[1:] = list(configure_runtime_args(sys.argv[1:]))
_runtime_args_elapsed = perf_counter() - _runtime_args_started

# Acquire before loading application modules. A scheduler must not replace
# Python source while an interactive bootstrap is importing it.
_interactive_lock = None
if sys.argv[1:2] not in (["ufw"], ["ssh-ack"]):
    from libs.app.runtime_lock import try_acquire_interactive_lock, acquire_interactive_lock_with_recovery
    _interactive_lock, _owner = try_acquire_interactive_lock()
    if _interactive_lock is None:
        from libs.app.runtime_lock import _scheduled_owner
        if _owner is not None and _scheduled_owner(_owner):
            print("SysApps automatic update is running; retry after completion.", file=sys.stderr)
            sys.exit(1)
        _interactive_lock = acquire_interactive_lock_with_recovery()
    if _interactive_lock is None:
        sys.exit(1)

_cfg_import_started = perf_counter()
import libs.app.cfg as cfg
_cfg_import_elapsed = perf_counter() - _cfg_import_started

_cfg_load_started = perf_counter()
cfg.load()
_cfg_load_elapsed = perf_counter() - _cfg_load_started

# Direct CLI update intentionally reuses the complete updater but skips the
# interactive menu, startup Hub work and availability-only bootstrap checks.
if _cli_action is CliAction.UPDATE:
    if sys.prefix == sys.base_prefix:
        print("SysApps update requires the active venv310 runtime.", file=sys.stderr)
        if _interactive_lock is not None:
            _interactive_lock.close()
        sys.exit(1)
    from libs.app.self_updater import update_application

    try:
        _update_report = update_application(Path(__file__).resolve().parent)
        _update_report.print_summary()
        _update_exit_code = _update_report.exit_code
    finally:
        if _interactive_lock is not None:
            _interactive_lock.close()
    sys.exit(_update_exit_code)

_helper_import_started = perf_counter()
from libs.JBLibs.helper import setLng, check_root_user, getLogger
_helper_import_elapsed = perf_counter() - _helper_import_started

_logger_started = perf_counter()
log = getLogger(__name__)
_logger_elapsed = perf_counter() - _logger_started

log.info("")
log.info("")
log.info("***** Start version: %s at %s *****", cfg.VERSION, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
log.info(
    "Startup bootstrap runtime arguments: done in %.3fs (local_settings_override=%s)",
    _runtime_args_elapsed,
    local_settings_override_enabled(),
)
log.info("Startup bootstrap cfg module import: done in %.3fs", _cfg_import_elapsed)
log.info("Startup bootstrap cfg load: done in %.3fs", _cfg_load_elapsed)
log.info("Startup bootstrap helper import: done in %.3fs", _helper_import_elapsed)
log.info("Startup bootstrap logger initialization: done in %.3fs", _logger_elapsed)

_language_started = perf_counter()
setLng(cfg.LANGUAGE)
log.info("Startup bootstrap language setup: done in %.3fs", perf_counter() - _language_started)

# Firewall acknowledgement must bypass the interactive menu/session lock so it
# can be executed from the newly opened SSH connection while Apply is waiting.
if sys.argv[1:2] == ["ufw"]:
    from libs.app.menus.app_40_firewall.headless import main as firewall_headless_main
    sys.exit(firewall_headless_main(sys.argv[2:]))

# SSH-policy acknowledgement uses the same fresh-session guard, but additionally
# verifies that the new transport authenticated directly as the expected user.
if sys.argv[1:2] == ["ssh-ack"]:
    from libs.app.menus.app_30_ssh.headless import main as ssh_headless_main
    sys.exit(ssh_headless_main(sys.argv[2:]))

_term_import_started = perf_counter()
from libs.JBLibs.term import reset, cls
log.info("Startup bootstrap terminal import: done in %.3fs", perf_counter() - _term_import_started)

_menu_import_started = perf_counter()
import libs.app.menus.menuBoss as menuBoss
log.info("Startup bootstrap menuBoss import: done in %.3fs", perf_counter() - _menu_import_started)


def is_venv():
    return (
        hasattr(sys, 'real_prefix') or
        (hasattr(sys, 'base_prefix') and sys.base_prefix != sys.prefix)
    )


_preflight_started = perf_counter()
if not is_venv():
    print("Nejsi ve virtuálním prostředí")
    sys.exit(1)

# Zajištění spuštění jako root
check_root_user()

# Zajištění jediného interaktivního běhu aplikace. flock zůstává autorita;
# metadata slouží pouze pro diagnostiku a explicitní guarded recovery.
if _interactive_lock is None:
    sys.exit(1)
log.info("Startup bootstrap runtime preflight: done in %.3fs", perf_counter() - _preflight_started)

ok = False
try:
    reset()
    cls()
    print(cfg.MAIN_TITLE + " ... Starting ...")
    log.info("Startup bootstrap: ready for menu initialization in %.3fs", perf_counter() - _bootstrap_started)

    _menu_init_started = perf_counter()
    log.info("Startup menuBoss init/run call: start")
    try:
        ok = menuBoss.init()
    except Exception:
        log.exception(
            "Startup menuBoss init/run call: failed after %.3fs",
            perf_counter() - _menu_init_started,
        )
        raise
    else:
        log.info(
            "Application menuBoss init/run call: returned after %.3fs (result=%s)",
            perf_counter() - _menu_init_started,
            ok,
        )
finally:
    try:
        reset()
        log.info("***** End *****\n\n")
        if ok:
            cls()
        print("End")
    finally:
        _interactive_lock.close()
