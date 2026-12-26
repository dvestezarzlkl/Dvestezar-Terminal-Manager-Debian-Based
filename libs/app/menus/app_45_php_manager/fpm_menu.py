"""PHP-specific binding of shared systemd controls to an installation."""

import os
import subprocess

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import anyKey, confirm
from libs.JBLibs.systemdService import ServiceAction, available_service_actions, run_service_action
from libs.JBLibs.term import cls, en_color, text_color
from libs.app.menu_service_controls import (
    reload_service, service_items, service_journal, view_live_service_log, view_service_status,
)
from libs.app.php_manager.fpm_service import VerifiedFpm, verify_fpm
from libs.app.php_manager.installation_usage import InstallationUsage
from libs.app.runtime_lock import runtime_operation
from .lng.default import *

loadLng()


def fpm_state(value: str) -> str:
    """Render a localized service state that stays meaningful without color."""
    if value == "active":
        return text_color(TXT_PHP_RUNNING, en_color.BRIGHT_GREEN)
    if value == "failed":
        return text_color(TXT_PHP_FAILED, en_color.BRIGHT_RED)
    if value == "inactive":
        return TXT_PHP_STOPPED
    return TXT_PHP_NOT_VERIFIED if value == "unknown" else value


class FpmServiceMenu(c_menu):
    """Offer the same service management for verified APT and managed PHP."""

    idleExitSafe = True

    ESC_is_quit = True

    def onEnterMenu(self) -> None:
        self.usage, self.unit = self._runSelItem.data

    def _verified(self) -> VerifiedFpm | None:
        return verify_fpm(self.usage.installation, self.unit)

    def onShowMenu(self) -> None:
        target = self._verified()
        title = c_menu_block_items([
            (TXT_PHP_MANAGE_SERVICE, "c"),
            (TXT_PHP_FPM_SERVICE, self.unit),
            (TXT_PHP_STATUS, fpm_state(target.status.ActiveState if target else "unknown")),
        ])
        self.title = title
        self.menu = []
        if target is None:
            self.menu.append(c_menu_item(TXT_PHP_SERVICE_OWNERSHIP))
            return
        title.append((TXT_PHP_ORIGIN, self._origin(target)))
        title.append((TXT_PHP_START_AT_BOOT,
                      TXT_PHP_ENABLED if target.service.enabled(target.status) else TXT_PHP_DISABLED))
        self.menu = [
            c_menu_item(TXT_PHP_FULL_SERVICE_STATUS, "x", self._show_status),
            c_menu_item(TXT_PHP_SERVICE_CHECK_CONFIG, "k", self._check_config),
            c_menu_item(TXT_PHP_SERVICE_LOG, "l", self._show_log),
            c_menu_item(TXT_PHP_SERVICE_LIVE_LOG, "j", self._live_log),
        ]
        if os.geteuid() != 0:
            return
        self.menu.extend(service_items(target.service, target.status, {
            ServiceAction.START: (text_color(TXT_PHP_SVC_START, en_color.BRIGHT_YELLOW, bold=True), "o", self._apply),
            ServiceAction.STOP: (text_color(TXT_PHP_SVC_STOP, en_color.BRIGHT_YELLOW, bold=True), "o", self._apply),
            ServiceAction.RESTART: (text_color(TXT_PHP_SVC_RESTART, en_color.YELLOW), "r", self._apply),
            ServiceAction.ENABLE: (text_color(TXT_PHP_SVC_ENABLE, en_color.BRIGHT_GREEN), "ena", self._apply),
            ServiceAction.DISABLE: (text_color(TXT_PHP_SVC_DISABLE, en_color.BRIGHT_RED), "dis", self._apply),
        }, reload_entry=c_menu_item(
            text_color(TXT_PHP_SVC_RELOAD, en_color.YELLOW), "rl", self._reload,
        )))

    @staticmethod
    def _origin(target: VerifiedFpm) -> str:
        if target.origin == "apt-transition":
            return TXT_PHP_APT_ACTIVE
        return TXT_PHP_MANAGED if target.origin == "managed" else TXT_PHP_APT_PACKAGES

    def _show_status(self, item: c_menu_item) -> onSelReturn:
        target = self._verified()
        if target is None:
            return onSelReturn(err=TXT_PHP_SERVICE_OWNERSHIP)
        return view_service_status(target.service, error=TXT_PHP_SERVICE_UNAVAILABLE)

    def _check_config(self, item: c_menu_item) -> onSelReturn:
        target = self._verified()
        if target is None:
            return onSelReturn(err=TXT_PHP_SERVICE_OWNERSHIP)
        try:
            if target.validate_config():
                return onSelReturn(ok=TXT_PHP_SERVICE_CONFIG_OK)
        except (OSError, subprocess.SubprocessError):
            pass
        return onSelReturn(err=TXT_PHP_SERVICE_CONFIG_FAILED)

    def _live_log(self, item: c_menu_item) -> onSelReturn:
        target = self._verified()
        if target is None:
            return onSelReturn(err=TXT_PHP_SERVICE_OWNERSHIP)
        return view_live_service_log(
            target.service, exit_hint=TXT_PHP_SERVICE_LOG_EXIT, error=TXT_PHP_SERVICE_LOG_ERROR,
        )

    def _show_log(self, item: c_menu_item) -> onSelReturn:
        target = self._verified()
        if target is None:
            return onSelReturn(err=TXT_PHP_SERVICE_OWNERSHIP)
        try:
            lines = service_journal(target.service)
        except (OSError, subprocess.SubprocessError):
            return onSelReturn(err=TXT_PHP_SERVICE_LOG_ERROR)
        cls()
        print("\n".join(lines or (TXT_PHP_NONE,)), flush=True)
        anyKey()
        return onSelReturn()

    def _apply(self, item: c_menu_item) -> onSelReturn:
        action = item.data
        if not isinstance(action, ServiceAction):
            return onSelReturn(err=TXT_PHP_SERVICE_INVALID)
        return self._change(action)

    def _reload(self, item: c_menu_item) -> onSelReturn:
        return self._change(None)

    def _change(self, action: ServiceAction | None) -> onSelReturn:
        if os.geteuid() != 0:
            return onSelReturn(err=TXT_PHP_ROOT_REQUIRED)
        target = self._verified()
        if target is None or not self._available(target, action):
            return onSelReturn(err=TXT_PHP_SERVICE_OWNERSHIP)
        label = {
            ServiceAction.START: TXT_PHP_SVC_START, ServiceAction.STOP: TXT_PHP_SVC_STOP,
            ServiceAction.RESTART: TXT_PHP_SVC_RESTART, ServiceAction.ENABLE: TXT_PHP_SVC_ENABLE,
            ServiceAction.DISABLE: TXT_PHP_SVC_DISABLE, None: TXT_PHP_SVC_RELOAD,
        }[action]
        notes = [f"{TXT_PHP_FPM_SERVICE}  {self.unit}", f"{TXT_PHP_ORIGIN}  {self._origin(target)}"]
        if action in (None, ServiceAction.START, ServiceAction.STOP, ServiceAction.RESTART):
            notes.extend((
                f"{TXT_PHP_SAPI_ISPCONFIG_WEBS}  {self._count(self.usage.fpm_ispconfig_webs)}",
                f"{TXT_PHP_APACHE_VHOST_COUNT}  {self._count(self.usage.apache_vhosts)}",
                TXT_PHP_SERVICE_IMPACT,
            ))
        cls()
        print("\n".join(notes), flush=True)
        if not confirm(f"{label} {self.unit}?"):
            return onSelReturn(ok=TXT_PHP_SERVICE_CANCEL)
        try:
            with runtime_operation(f"PHP-FPM {action.name if action else 'reload'}"):
                current = self._verified()
                if current is None or current.identity != target.identity or not self._available(current, action):
                    return onSelReturn(err=TXT_PHP_SERVICE_OWNERSHIP)
                if action in (None, ServiceAction.START, ServiceAction.RESTART) and not current.validate_config():
                    return onSelReturn(err=TXT_PHP_SERVICE_CONFIG_FAILED)
                verified = (reload_service(current.service) if action is None
                            else run_service_action(current.service, action))
        except (OSError, subprocess.SubprocessError):
            verified = False
        return (onSelReturn(ok=f"{label}  {TXT_PHP_SVC_OK}") if verified
                else onSelReturn(err=f"{TXT_PHP_SVC_ERROR}  {label}"))

    @staticmethod
    def _available(target: VerifiedFpm, action: ServiceAction | None) -> bool:
        if action is None:
            return target.status.CanReload is True and target.service.running(target.status)
        return action in available_service_actions(target.service, target.status)

    @staticmethod
    def _count(value: int | None) -> str:
        return TXT_PHP_NOT_VERIFIED if value is None else str(value)
