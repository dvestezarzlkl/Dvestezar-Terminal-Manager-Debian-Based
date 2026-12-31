from __future__ import annotations

from subprocess import SubprocessError

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, c_menu_title_label, onSelReturn
from libs.JBLibs.input import anyKey, confirm, get_input, get_pwd, select, select_item
from libs.JBLibs.term import cls, en_color, get_terminal_size, text_color
from libs.app import cfg
from libs.app.runtime_flags import local_settings_override_enabled
from libs.app.settings_package import (
    centrally_managed_config_keys,
    invalidate_central_settings_after_local_override,
)

from .config_package import export_encrypted_settings, import_encrypted_settings
from .models import OPENVPN_HUB_SCHEMA_VERSION, PHP_HUB_SCHEMA_VERSION, HubPhpHostInventory, HubState
from .menu_openvpn import show_openvpn_inventory
from .runtime import hub_runtime
from .sync_policy import effective_sync_mode
from .scheduler import set_schedule, timer_status
from .systemd_diagnostics import inspect_timer_sync, last_service_run, run_systemd_sync
from .settings import (
    HUB_DB_ROUTE_AUTO, HUB_DB_ROUTE_LOCAL, HUB_DB_ROUTE_MAIN,
    HubSettings, apply_settings,
)
from .menu_ssh_security import HubSshSecurityInventoryMenu
from .menu_managed_user_profiles import HubManagedUserProfilesMenu
from libs.app.menu_network_lists import network_lists_menu_item


class HubSettingsMenu(c_menu):

    idleExitSafe = True
    choiceBack = None
    ESC_is_quit = True

    def _save(self, *changed_keys: str) -> None:
        invalidate_central_settings_after_local_override(*changed_keys)
        cfg.save()
        hub_runtime.refresh_status()

    def _status_color(self) -> en_color:
        if hub_runtime.status.state is HubState.READY:
            if hub_runtime.optional_schema_upgrade_available():
                return en_color.BRIGHT_YELLOW
            return en_color.BRIGHT_GREEN
        if hub_runtime.status.state in {HubState.DISABLED, HubState.NOT_CONFIGURED}:
            return en_color.BRIGHT_BLACK
        return en_color.BRIGHT_RED

    def _schema_status_text(self) -> str:
        status = hub_runtime.status
        if status.schema_version <= 0:
            if status.latest_schema_version > 0:
                return TXT_HUB_SCHEMA_NOT_INITIALIZED.format(
                    latest=status.latest_schema_version
                )
            return TXT_HUB_SCHEMA_UNKNOWN
        if hub_runtime.optional_schema_upgrade_available():
            return text_color(
                TXT_HUB_SCHEMA_OPTIONAL.format(
                    current=status.schema_version,
                    latest=status.latest_schema_version,
                ),
                en_color.BRIGHT_YELLOW,
            )
        return str(status.schema_version)

    def onShowMenu(self) -> None:
        settings = HubSettings.from_cfg()
        route_labels = {
            HUB_DB_ROUTE_AUTO: TXT_HUB_DB_ROUTE_AUTO,
            HUB_DB_ROUTE_MAIN: TXT_HUB_DB_ROUTE_MAIN,
            HUB_DB_ROUTE_LOCAL: TXT_HUB_DB_ROUTE_LOCAL,
        }
        managed_keys = centrally_managed_config_keys()
        hide_managed = not local_settings_override_enabled()

        def managed_lock(config_key: str) -> bool:
            return hide_managed and config_key in managed_keys

        def setting_value(value: object, config_key: str) -> str:
            text = str(value or TXT_HUB_NOT_SET)
            if managed_lock(config_key):
                return f"{text} ({TXT_HUB_CENTRAL_MANAGED})"
            return text

        self.title = c_menu_block_items(blockColor=en_color.BRIGHT_CYAN)
        self.title.append(TXT_HUB_TITLE)
        self.subTitle = c_menu_block_items()
        self.subTitle.append((TXT_HUB_STATUS, text_color(hub_runtime.status_text(), self._status_color())))
        self.subTitle.append((TXT_HUB_SOURCE, settings.source))
        self.subTitle.append((TXT_HUB_DB_ROUTE, route_labels[settings.route]))
        self.subTitle.append((TXT_HUB_TARGET, f"{settings.host}:{settings.port}/{settings.database}"))
        self.subTitle.append((TXT_HUB_PREFIX, settings.prefix))
        self.subTitle.append((TXT_HUB_SCHEMA_VERSION, self._schema_status_text()))
        mode = effective_sync_mode(settings.auto_sync)
        if mode == "timer":
            self.subTitle.append((TXT_HUB_TIMER_STATUS, timer_status()))
            try:
                started, state, result, code = last_service_run()
                if started is None:
                    last_run = TXT_HUB_LAST_RUN_NEVER
                elif state in ("active", "activating"):
                    last_run = f"{started} ({TXT_HUB_LAST_RUN_RUNNING})"
                elif result == "success" and code == "0":
                    last_run = f"{started} ({TXT_HUB_LAST_RUN_OK})"
                else:
                    last_run = f"{started} ({TXT_HUB_LAST_RUN_FAILED.format(code=code)})"
            except (OSError, RuntimeError, SubprocessError):
                # Status display must never block a functional menu.
                last_run = TXT_HUB_LAST_RUN_UNAVAILABLE
            self.subTitle.append((TXT_HUB_LAST_RUN, last_run))
        mode_labels = {
            "startup": TXT_HUB_MODE_STARTUP,
            "timer": TXT_HUB_MODE_TIMER,
            "off": TXT_HUB_MODE_OFF,
        }
        self.menu = [
            c_menu_title_label(text_color(TXT_HUB_TITLE, en_color.CYAN)),
            c_menu_item(
                TXT_HUB_ENABLED,
                "e",
                self.toggle_enabled,
                atRight=TXT_HUB_ON if settings.enabled else TXT_HUB_OFF,
                hidden=hide_managed and "HUB_ENABLED" in managed_keys,
            ),
            c_menu_item(
                TXT_HUB_SYNC_MODE,
                "a",
                self.choose_sync_mode,
                atRight=mode_labels[mode],
            ),
            c_menu_item(
                TXT_HUB_DB_ROUTE,
                "r",
                self.choose_db_route,
                atRight=route_labels[settings.route],
            ),
            *(
                [c_menu_item(
                    text_color(TXT_HUB_SYSTEMD_TEST, en_color.BRIGHT_CYAN),
                    "z",
                    self.test_systemd_sync,
                )]
                if mode == "timer" else []
            ),
            None,
            c_menu_item(
                TXT_HUB_DB_HOST,
                "h",
                self.edit_host,
                enabled=not managed_lock("HUB_DB_HOST"),
                atRight=setting_value(settings.main_host, "HUB_DB_HOST"),
            ),
            c_menu_item(
                TXT_HUB_DB_PORT,
                "p",
                self.edit_port,
                enabled=not managed_lock("HUB_DB_PORT"),
                atRight=setting_value(settings.main_port or 3306, "HUB_DB_PORT"),
            ),
            c_menu_item(
                TXT_HUB_DB_LOCAL_HOST,
                "l",
                self.edit_local_host,
                atRight=settings.local_host or TXT_HUB_NOT_SET,
            ),
            c_menu_item(
                TXT_HUB_DB_LOCAL_PORT,
                "n",
                self.edit_local_port,
                atRight=str(settings.local_port),
            ),
            c_menu_item(
                TXT_HUB_DB_USER,
                "u",
                self.edit_user,
                enabled=not managed_lock("HUB_DB_USER"),
                atRight=setting_value(settings.user, "HUB_DB_USER"),
            ),
            c_menu_item(
                TXT_HUB_DB_PASSWORD,
                "w",
                self.edit_password,
                enabled=not managed_lock("HUB_DB_PASSWORD"),
                atRight=setting_value(
                    TXT_HUB_SET if settings.password else TXT_HUB_NOT_SET,
                    "HUB_DB_PASSWORD",
                ),
            ),
            c_menu_item(
                TXT_HUB_DB_NAME,
                "d",
                self.edit_database,
                enabled=not managed_lock("HUB_DB_NAME"),
                atRight=setting_value(settings.database, "HUB_DB_NAME"),
            ),
            c_menu_item(
                TXT_HUB_DB_PREFIX,
                "x",
                self.edit_prefix,
                enabled=not managed_lock("HUB_DB_PREFIX"),
                atRight=setting_value(settings.prefix, "HUB_DB_PREFIX"),
            ),
            c_menu_item(
                TXT_HUB_TIMEOUT,
                "o",
                self.edit_timeout,
                enabled=not managed_lock("HUB_CONNECT_TIMEOUT"),
                atRight=setting_value(
                    f"{settings.connect_timeout}s", "HUB_CONNECT_TIMEOUT"
                ),
            ),
            None,
            c_menu_item(text_color(TXT_HUB_TEST, en_color.BRIGHT_CYAN), "t", self.test_connection),
            c_menu_item(
                text_color(
                    TXT_HUB_SCHEMA,
                    en_color.BRIGHT_YELLOW
                    if hub_runtime.optional_schema_upgrade_available()
                    else en_color.BRIGHT_CYAN,
                ),
                "i",
                self.initialize_schema,
                atRight=self._schema_status_text(),
            ),
            c_menu_item(
                text_color(TXT_HUB_SYNC, en_color.BRIGHT_GREEN),
                "s",
                self.sync_all,
                enabled=hub_runtime.status.state is HubState.READY,
                atRight=hub_runtime.status_text(),
            ),
            network_lists_menu_item(),
            c_menu_item(
                text_color(TXT_HUB_VPN_TITLE, en_color.BRIGHT_CYAN), "vpn", show_openvpn_inventory,
                enabled=hub_runtime.status.ready and hub_runtime.status.schema_version >= OPENVPN_HUB_SCHEMA_VERSION,
                atRight=TXT_HUB_VPN_REQUIRES if hub_runtime.status.schema_version < OPENVPN_HUB_SCHEMA_VERSION else "",
            ),
            c_menu_item(
                TXT_HUB_PHP_INVENTORY, "php", self.show_php_inventory,
                enabled=hub_runtime.status.ready and hub_runtime.status.schema_version >= PHP_HUB_SCHEMA_VERSION,
                atRight=TXT_HUB_PHP_SCHEMA if hub_runtime.status.schema_version < PHP_HUB_SCHEMA_VERSION else "",
            ),
            c_menu_item(
                text_color(TXT_HUB_MANAGED_PROFILE_MENU, en_color.BRIGHT_CYAN),
                "m",
                HubManagedUserProfilesMenu(),
                enabled=(
                    hub_runtime.status.state is HubState.READY
                    and hub_runtime.status.schema_version >= 14
                ),
                atRight=(
                    f"schema {hub_runtime.status.schema_version}"
                    if hub_runtime.status.schema_version >= 14
                    else TXT_HUB_MANAGED_PROFILE_REQUIRES_SCHEMA
                ),
            ),
            c_menu_item(
                text_color(TXT_HUB_SSH_SECURITY_MENU, en_color.BRIGHT_CYAN),
                "v",
                HubSshSecurityInventoryMenu(),
                enabled=(
                    hub_runtime.status.state is HubState.READY
                    and hub_runtime.status.schema_version >= 11
                ),
                atRight=(
                    f"schema {hub_runtime.status.schema_version}"
                    if hub_runtime.status.schema_version >= 11
                    else TXT_HUB_SSH_SECURITY_REQUIRES_SCHEMA
                ),
            ),
        ]

    def show_php_inventory(self, selItem: c_menu_item) -> onSelReturn:
        try:
            hosts = hub_runtime.list_php_inventory()
        except (OSError, RuntimeError, ValueError) as error:
            return onSelReturn(err=str(error))
        if not hosts:
            return onSelReturn(ok=TXT_HUB_PHP_NO_INVENTORY)
        entry = select(
            TXT_HUB_PHP_INVENTORY,
            [select_item(f"{row.host}  ({row.observed_at.astimezone():%Y-%m-%d %H:%M})", data=row) for row in hosts],
            itemsOnPage=20,
        ).item
        if entry is None:
            return onSelReturn()
        row: HubPhpHostInventory = entry.data
        cls()
        print(f"{row.host}  ({row.observed_at.astimezone():%Y-%m-%d %H:%M})\n")
        for runtime in row.inventory.runtimes:
            build = f" ({TXT_HUB_PHP_MANAGED})" if runtime.managed else ""
            print(f"PHP {runtime.version} / {runtime.sapi.upper()}{build}")
            if runtime.modules is not None:
                print("  " + ", ".join(runtime.modules))
        if row.inventory.packages is None:
            print(TXT_HUB_PHP_APT_UNKNOWN)
        else:
            for package in row.inventory.packages:
                print(f"{package.name}  {package.installed or '–'} → {package.repository_candidate or '–'}")
        anyKey()
        return onSelReturn()

    def toggle_enabled(self, selItem: c_menu_item) -> onSelReturn:
        cfg.HUB_ENABLED = not bool(cfg.HUB_ENABLED)
        self._save("HUB_ENABLED")
        return onSelReturn(ok=TXT_HUB_SAVED)

    def choose_sync_mode(self, selItem: c_menu_item) -> onSelReturn:
        current = effective_sync_mode()
        mode_labels = {
            "startup": TXT_HUB_MODE_STARTUP,
            "timer": TXT_HUB_MODE_TIMER,
            "off": TXT_HUB_MODE_OFF,
        }
        choice = select(
            TXT_HUB_MODE_PROMPT.format(current=mode_labels[current]),
            [
                select_item(TXT_HUB_MODE_STARTUP, "S", "startup"),
                select_item(TXT_HUB_MODE_TIMER, "T", "timer"),
                select_item(TXT_HUB_MODE_OFF, "O", "off"),
            ],
            title=TXT_HUB_SYNC_MODE,
        )
        if choice is None or choice.item is None:
            # ESC is a normal cancellation; do not touch systemd or config.
            return onSelReturn()
        selected = choice.item.data
        if selected not in ("startup", "timer", "off"):
            return onSelReturn().errRet(TXT_HUB_MODE_INVALID)
        if selected == "timer" and not bool(cfg.HUB_ENABLED):
            return onSelReturn().errRet(TXT_HUB_TIMER_REQUIRED)
        old_raw = str(getattr(cfg, "HUB_SYNC_MODE", "") or "")
        try:
            # Apply OS state first. Never report success on an uninstalled timer.
            set_schedule(selected)
            cfg.HUB_SYNC_MODE = selected
            cfg.save()
        except Exception as exc:
            cfg.HUB_SYNC_MODE = old_raw
            try:
                set_schedule(current)
            except Exception:
                pass
            return onSelReturn().errRet(str(exc))
        hub_runtime.refresh_status()
        if selected != current:
            hub_runtime.sync_core_best_effort()
        return onSelReturn(ok=TXT_HUB_SAVED)

    def choose_db_route(self, selItem: c_menu_item) -> onSelReturn:
        current = str(getattr(cfg, "HUB_DB_ROUTE", HUB_DB_ROUTE_AUTO) or "").lower()
        if current not in (HUB_DB_ROUTE_AUTO, HUB_DB_ROUTE_MAIN, HUB_DB_ROUTE_LOCAL):
            current = HUB_DB_ROUTE_AUTO
        labels = {
            HUB_DB_ROUTE_AUTO: TXT_HUB_DB_ROUTE_AUTO,
            HUB_DB_ROUTE_MAIN: TXT_HUB_DB_ROUTE_MAIN,
            HUB_DB_ROUTE_LOCAL: TXT_HUB_DB_ROUTE_LOCAL,
        }
        choice = select(
            TXT_HUB_DB_ROUTE_PROMPT.format(current=labels[current]),
            [
                select_item(TXT_HUB_DB_ROUTE_AUTO, "A", HUB_DB_ROUTE_AUTO),
                select_item(TXT_HUB_DB_ROUTE_MAIN, "M", HUB_DB_ROUTE_MAIN),
                select_item(TXT_HUB_DB_ROUTE_LOCAL, "L", HUB_DB_ROUTE_LOCAL),
            ],
            title=TXT_HUB_DB_ROUTE,
        )
        if choice is None or choice.item is None:
            return onSelReturn()
        selected = choice.item.data
        if selected not in (HUB_DB_ROUTE_AUTO, HUB_DB_ROUTE_MAIN, HUB_DB_ROUTE_LOCAL):
            return onSelReturn().errRet(TXT_HUB_DB_ROUTE_INVALID)
        old = current
        cfg.HUB_DB_ROUTE = selected
        try:
            self._save("HUB_DB_ROUTE")
        except Exception:
            cfg.HUB_DB_ROUTE = old
            return onSelReturn().errRet(TXT_HUB_SAVE_FAILED)
        return onSelReturn(ok=TXT_HUB_SAVED)

    def test_systemd_sync(self, selItem: c_menu_item) -> onSelReturn:
        if effective_sync_mode() != "timer":
            return onSelReturn().errRet(TXT_HUB_SYSTEMD_MODE_REQUIRED)
        try:
            check = inspect_timer_sync()
        except (OSError, RuntimeError) as exc:
            return onSelReturn().errRet(str(exc))

        def age(value: float | None) -> str:
            return TXT_HUB_SYSTEMD_UNKNOWN if value is None else str(int(value // 60))

        print(TXT_HUB_SYSTEMD_REPORT.format(
            installed=TXT_HUB_ON if check.managed else TXT_HUB_OFF,
            enabled=TXT_HUB_ON if check.timer_enabled else TXT_HUB_OFF,
            active=TXT_HUB_ON if check.timer_active else TXT_HUB_OFF,
            trigger=check.last_trigger,
            trigger_age=age(check.trigger_age_seconds),
            start=check.last_start,
            start_age=age(check.start_age_seconds),
            completion=check.last_completion,
            completion_age=age(check.completion_age_seconds),
            result=check.result,
            code=check.exit_status,
            next_run=check.next_run,
        ))
        if not cfg.HUB_ENABLED:
            return onSelReturn().errRet(TXT_HUB_SYSTEMD_HUB_DISABLED)
        if not check.can_test:
            return onSelReturn().errRet(TXT_HUB_SYSTEMD_NOT_READY)
        summary = TXT_HUB_SYSTEMD_HEALTHY if check.healthy else TXT_HUB_SYSTEMD_WARNING
        if not confirm(f"{summary}\n{TXT_HUB_SYSTEMD_CONFIRM}"):
            return onSelReturn()

        print(TXT_HUB_SYSTEMD_RUNNING)
        try:
            ok, message = run_systemd_sync()
        except (OSError, RuntimeError) as exc:
            return onSelReturn().errRet(str(exc))
        if ok:
            return onSelReturn(ok=TXT_HUB_SYSTEMD_SUCCESS)
        return onSelReturn().errRet(f"{TXT_HUB_SYSTEMD_FAILED}: {message}")

    def _edit_text(self, prompt: str, attr_name: str, max_len: int = 255) -> onSelReturn:
        current = str(getattr(cfg, attr_name, "") or "")
        value = get_input(f"{prompt} [{current}]:", accept_empty=True, maxLen=max_len)
        if value is None:
            return onSelReturn().errRet(TXT_HUB_CANCELLED)
        setattr(cfg, attr_name, value.strip())
        self._save(attr_name)
        return onSelReturn(ok=TXT_HUB_SAVED)

    def edit_host(self, selItem: c_menu_item) -> onSelReturn:
        return self._edit_text(TXT_HUB_DB_HOST, "HUB_DB_HOST")

    def edit_local_host(self, selItem: c_menu_item) -> onSelReturn:
        return self._edit_text(TXT_HUB_DB_LOCAL_HOST, "HUB_DB_LOCAL_HOST")

    def edit_user(self, selItem: c_menu_item) -> onSelReturn:
        return self._edit_text(TXT_HUB_DB_USER, "HUB_DB_USER")

    def edit_database(self, selItem: c_menu_item) -> onSelReturn:
        value = get_input(
            f"{TXT_HUB_DB_NAME} [{cfg.HUB_DB_NAME}]:",
            accept_empty=False,
            maxLen=64,
            rgx=r"^[A-Za-z0-9_]+$",
            errTx="Invalid database name.",
        )
        if value is None:
            return onSelReturn().errRet(TXT_HUB_CANCELLED)
        cfg.HUB_DB_NAME = value.strip()
        self._save("HUB_DB_NAME")
        return onSelReturn(ok=TXT_HUB_SAVED)

    def edit_prefix(self, selItem: c_menu_item) -> onSelReturn:
        value = get_input(
            f"{TXT_HUB_DB_PREFIX} [{cfg.HUB_DB_PREFIX}]:",
            accept_empty=False,
            maxLen=32,
            rgx=r"^[a-z][a-z0-9_]{0,31}$",
            errTx="Invalid table prefix.",
        )
        if value is None:
            return onSelReturn().errRet(TXT_HUB_CANCELLED)
        cfg.HUB_DB_PREFIX = value.strip()
        self._save("HUB_DB_PREFIX")
        return onSelReturn(ok=TXT_HUB_SAVED)

    def edit_password(self, selItem: c_menu_item) -> onSelReturn:
        value = get_pwd(TXT_HUB_DB_PASSWORD, make_cls=False, minMessageWidth=0)
        if value is None:
            return onSelReturn().errRet(TXT_HUB_CANCELLED)
        cfg.HUB_DB_PASSWORD = value
        self._save("HUB_DB_PASSWORD")
        return onSelReturn(ok=TXT_HUB_SAVED)

    def _edit_number(self, prompt: str, attr_name: str, minimum: int, maximum: int) -> onSelReturn:
        current = int(getattr(cfg, attr_name))
        value = get_input(
            f"{prompt} [{current}]:",
            accept_empty=False,
            maxLen=5,
            rgx=r"^\d+$",
            errTx="Invalid number.",
        )
        if value is None:
            return onSelReturn().errRet(TXT_HUB_CANCELLED)
        number = int(value)
        if not minimum <= number <= maximum:
            return onSelReturn().errRet(f"Value must be between {minimum} and {maximum}.")
        setattr(cfg, attr_name, number)
        self._save(attr_name)
        return onSelReturn(ok=TXT_HUB_SAVED)

    def edit_port(self, selItem: c_menu_item) -> onSelReturn:
        return self._edit_number(TXT_HUB_DB_PORT, "HUB_DB_PORT", 1, 65535)

    def edit_local_port(self, selItem: c_menu_item) -> onSelReturn:
        return self._edit_number(
            TXT_HUB_DB_LOCAL_PORT, "HUB_DB_LOCAL_PORT", 1, 65535
        )

    def edit_timeout(self, selItem: c_menu_item) -> onSelReturn:
        return self._edit_number(TXT_HUB_TIMEOUT, "HUB_CONNECT_TIMEOUT", 1, 30)

    def test_connection(self, selItem: c_menu_item) -> onSelReturn:
        status = hub_runtime.refresh_status()
        if status.ready:
            return onSelReturn(ok=hub_runtime.status_text())
        return onSelReturn().errRet(hub_runtime.status_text())

    def initialize_schema(self, selItem: c_menu_item) -> onSelReturn:
        # A positive width overrides the previous menu's (possibly much wider) frame.
        full_width = 78
        width = max(1, min(full_width, get_terminal_size().columns - 1))
        if not confirm(TXT_HUB_SCHEMA_CONFIRM, minMessageWidth=width):
            return onSelReturn().errRet(TXT_HUB_CANCELLED)
        # Any pending migration on an existing shared DB requires explicit
        # fleet/backup confirmation. Never hard-code a historical schema cutoff.
        status = hub_runtime.refresh_status()
        if (
            status.schema_version > 0
            and status.latest_schema_version > status.schema_version
        ):
            warning = TXT_HUB_SCHEMA_FLEET_CONFIRM.format(
                current=status.schema_version,
                latest=status.latest_schema_version,
                gap=" " if width == full_width else "\n",
            )
            if not confirm(warning, minMessageWidth=width):
                return onSelReturn().errRet(TXT_HUB_CANCELLED)
        print("SysApps Hub: applying database migrations...")
        ok, message = hub_runtime.initialize_schema()
        if not ok:
            return onSelReturn().errRet(message)
        return onSelReturn(ok=message)

    def sync_all(self, selItem: c_menu_item) -> onSelReturn:
        if not confirm(TXT_HUB_SYNC_CONFIRM):
            return onSelReturn().errRet(TXT_HUB_CANCELLED)
        print("SysApps Hub: collecting and synchronizing inventory...")
        report = hub_runtime.sync_all_locked()
        if report.error:
            return onSelReturn().errRet(report.error)
        for warning in report.warnings:
            print(f"{TXT_HUB_WARNING}: {warning}")
        if report.warnings:
            anyKey()
        total = sum(report.provider_counts.values())
        return onSelReturn(ok=f"{TXT_HUB_SYNC_CORE} Provider items: {total}.")

    def export_settings(self, selItem: c_menu_item) -> onSelReturn:
        password = get_pwd(TXT_HUB_PACKAGE_PASSWORD, make_cls=False, minMessageWidth=0)
        if not password:
            return onSelReturn().errRet(TXT_HUB_CANCELLED)
        confirmation = get_pwd(TXT_HUB_PACKAGE_PASSWORD_CONFIRM, make_cls=False, minMessageWidth=0)
        if confirmation != password:
            return onSelReturn().errRet(TXT_HUB_PACKAGE_PASSWORD_MISMATCH)
        try:
            package = export_encrypted_settings(HubSettings.from_cfg(), password)
        except ValueError as exc:
            return onSelReturn().errRet(str(exc))
        print(TXT_HUB_PACKAGE_OUTPUT)
        print(package)
        anyKey()
        return onSelReturn(ok="Package generated.")

    def import_settings(self, selItem: c_menu_item) -> onSelReturn:
        package = get_input(TXT_HUB_PACKAGE_INPUT, accept_empty=False, maxLen=32768)
        if package is None:
            return onSelReturn().errRet(TXT_HUB_CANCELLED)
        password = get_pwd(TXT_HUB_PACKAGE_PASSWORD, make_cls=False, minMessageWidth=0)
        if not password:
            return onSelReturn().errRet(TXT_HUB_CANCELLED)
        try:
            values = import_encrypted_settings(package, password)
            if not confirm(TXT_HUB_IMPORT_CONFIRM):
                return onSelReturn().errRet(TXT_HUB_CANCELLED)
            apply_settings(values)
            hub_runtime.refresh_status()
        except (TypeError, ValueError) as exc:
            return onSelReturn().errRet(str(exc))
        return onSelReturn(ok=TXT_HUB_SAVED)
