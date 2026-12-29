"""Local ISPConfig Remote API setup and connection check in the PHP Manager."""

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import confirm, get_input, get_pwd, select, select_item
import subprocess

from libs.JBLibs.managed_fs import ManagedFsError
from libs.app.runtime_lock import runtime_operation
from libs.app.php_manager.ispconfig_addon import extension_installed, review_extension, install_extension
from libs.app.php_manager.ispconfig_api import (
    ApiSettings, ISPConfigApiError, read_api_settings, remove_api_settings, save_api_settings, test_api_connection,
)
from libs.app.php_manager.ispconfig_registration import _local_server_id
from .lng.default import *


loadLng()


def api_message(code: str) -> str:
    """Translate fixed API result codes without surfacing remote response bodies."""
    if code.startswith("api_http_"):
        return TXT_PHP_API_HTTP.format(code=code.removeprefix("api_http_"))
    return TXT_PHP_API_MESSAGES.get(code, code)


def api_configuration_status() -> str:
    try:
        return TXT_PHP_API_CONFIGURED if read_api_settings() is not None else TXT_PHP_API_NOT_CONFIGURED
    except ISPConfigApiError as error:
        return api_message(str(error))


class ISPConfigApiMenu(c_menu):
    """Edit only the current server's connection settings."""

    idleExitSafe = True
    ESC_is_quit = True

    def onShowMenu(self) -> None:
        self.settings: ApiSettings | None = None
        try:
            self.settings = read_api_settings()
            state = TXT_PHP_API_CONFIGURED if self.settings is not None else TXT_PHP_API_NOT_CONFIGURED
        except ISPConfigApiError as error:
            state = api_message(str(error))
        rows = [(TXT_PHP_API_SETTINGS, "c"), (TXT_PHP_API_STATUS, state)]
        if self.settings is not None:
            rows.extend((
                (TXT_PHP_API_ENDPOINT, self.settings.endpoint),
                (TXT_PHP_API_USER, self.settings.username),
                (TXT_PHP_API_CA, self.settings.ca_file or TXT_PHP_API_SYSTEM_CA),
            ))
        installed = extension_installed()
        rows.append(("SysApps PHP API", "OK" if installed else TXT_PHP_API_MISSING))
        self.title = c_menu_block_items(rows)
        self.menu = [
            c_menu_item(TXT_PHP_API_EDIT, "e", self._edit),
            c_menu_item(TXT_PHP_API_TEST, "t", self._test),
        ]
        if not installed:
            self.menu.append(c_menu_item(TXT_PHP_API_INSTALL, "i", self._install))
        if self.settings is not None:
            self.menu.append(c_menu_item(TXT_PHP_API_REMOVE, "r", self._remove))

    def _install(self, item: c_menu_item) -> onSelReturn:
        try:
            plan = review_extension()
            if not confirm(TXT_PHP_API_INSTALL_CONFIRM):
                return onSelReturn()
            with runtime_operation("php_install_ispconfig_extension"):
                install_extension(plan)
            return onSelReturn(ok=TXT_PHP_API_INSTALLED)
        except (OSError, ManagedFsError, KeyError, ValueError, subprocess.SubprocessError) as error:
            return onSelReturn(err=TXT_PHP_API_MESSAGES.get(str(error), api_message("api_extension_invalid")))

    def _edit(self, item: c_menu_item) -> onSelReturn:
        current = self.settings
        endpoint = get_input(TXT_PHP_API_ENDPOINT, accept_empty=current is not None, maxLen=2048,
                             titleNote=current.endpoint if current else "https://ispconfig.example:8080/remote/json.php")
        if endpoint is None:
            return onSelReturn()
        user = get_input(TXT_PHP_API_USER, accept_empty=current is not None, maxLen=256,
                         titleNote=current.username if current else "")
        if user is None:
            return onSelReturn()
        password = current.password if current else ""
        if current is not None:
            selected = select(TXT_PHP_API_PASSWORD, [
                select_item(TXT_PHP_API_KEEP_PASSWORD, "k", False),
                select_item(TXT_PHP_API_CHANGE_PASSWORD, "n", True),
            ])
            if selected is None or selected.item is None:
                return onSelReturn()
            change_password = selected.item.data
        else:
            change_password = True
        if change_password:
            entered = get_pwd(TXT_PHP_API_PASSWORD, regExpStr=r"^[^\x00\r\n]+$", minLen=4, maxLen=4096)
            if entered is None:
                return onSelReturn()
            password = entered
        ca_path = get_input(TXT_PHP_API_CA, accept_empty=True, maxLen=2048, titleNote=TXT_PHP_API_CA_NOTE)
        if ca_path is None:
            return onSelReturn()
        ca_path = ca_path.strip()
        ca = (ca_path or (current.ca_file if current else None)) if ca_path != "-" else None
        settings = ApiSettings(endpoint.strip() or (current.endpoint if current else ""),
                               user.strip() or (current.username if current else ""), password, ca)
        try:
            settings.validate()
            if confirm(TXT_PHP_API_SAVE_CONFIRM):
                save_api_settings(settings, current)
                return onSelReturn(ok=TXT_PHP_API_SAVED)
        except ISPConfigApiError as error:
            return onSelReturn(err=api_message(str(error)))
        return onSelReturn()

    def _test(self, item: c_menu_item) -> onSelReturn:
        if self.settings is None:
            return onSelReturn(err=api_message("api_not_configured"))
        try:
            server_id = _local_server_id()
        except (OSError, ValueError):
            server_id = 1
        number = get_input(TXT_PHP_API_SERVER_ID, accept_empty=True, rgx=r"[1-9][0-9]{0,8}\Z",
                           titleNote=str(server_id))
        if number is None:
            return onSelReturn()
        try:
            count = test_api_connection(int(number) if number else server_id)
        except ISPConfigApiError as error:
            return onSelReturn(err=api_message(str(error)))
        return onSelReturn(ok=TXT_PHP_API_TEST_OK.format(count=count))

    def _remove(self, item: c_menu_item) -> onSelReturn:
        if self.settings is None or not confirm(TXT_PHP_API_REMOVE_CONFIRM):
            return onSelReturn()
        try:
            remove_api_settings(self.settings)
        except ISPConfigApiError as error:
            return onSelReturn(err=api_message(str(error)))
        return onSelReturn(ok=TXT_PHP_API_REMOVED)
