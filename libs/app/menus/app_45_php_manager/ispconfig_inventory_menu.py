"""Display the authoritative local ISPConfig inventory in the PHP Manager."""

from collections.abc import Callable, Iterable, Sequence
from typing import TypeVar

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn, printBlock
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import confirm, select, select_item
from libs.JBLibs.managed_fs import ManagedFsError
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import en_color, text_color
from libs.app.php_manager.ispconfig_inventory import ISPConfigInventory, Website, read_ispconfig_inventory
from libs.app.php_manager.ispconfig_registration import Registration

from libs.app.php_manager.ispconfig_api import ISPConfigApiError
from libs.app.php_manager.ispconfig_site import (
    PackagedFpm, SiteChange, SiteRuntime, apply_site, review_site, supports_site,
)
from libs.app.php_manager.managed_install import ManagedInstallError
from libs.app.runtime_lock import runtime_operation

from .ispconfig_api_menu import api_message
from .lng.default import *


loadLng()
T = TypeVar("T")


def _choose(title: str | c_menu_block_items, fields: dict[str, TableField], rows: Sequence[tuple[str, ...]],
            values: Sequence[T], *, undo: T | None = None) -> T | None:
    rendered, _ = render_table_rows(rows, fields)
    heading, *body = rendered
    items: list[c_menu_item | select_item | None] = [c_menu_item(text_color(heading, en_color.BRIGHT_CYAN), still=True)]
    number = 1
    for label, value in zip(body, values, strict=True):
        if undo is not None and value is undo:
            items.append(select_item(label, "r", value))
        else:
            items.append(select_item(label, str(number), value))
            number += 1
    if isinstance(title, str):
        result = select(title, items, itemsOnPage=20, processingText="")
    else:
        result = select(None, items, title=title, itemsOnPage=14, processingText="")
    return result.item.data if result is not None and result.item is not None else None


def _active(enabled: bool) -> str:
    return TXT_PHP_SITE_ACTIVE if enabled else TXT_PHP_DISABLED


def _client(record: Registration) -> str:
    if record.client_id is None:
        return TXT_PHP_NOT_VERIFIED
    return TXT_PHP_ISP_ALL_CLIENTS if record.client_id == 0 else str(record.client_id)


def _origin(runtime: SiteRuntime) -> str:
    build = runtime.build
    if isinstance(build, PackagedFpm):
        return "APT / Surý" if build.origin == "sury" else TXT_PHP_SITE_APT
    return TXT_PHP_SITE_MANAGED


def _runtime_label(runtime: SiteRuntime) -> str:
    return f"{_origin(runtime)}  ·  PHP {runtime.build.version}  ·  #{runtime.record_id}"


def _site_title(plan: SiteChange) -> c_menu_block_items:
    site = plan.state.site
    return c_menu_block_items([
        (TXT_PHP_SITE_SWITCH, "c"),
        (TXT_PHP_PANEL_DOMAIN, f"{site.domain}  ·  #{site.id}"),
        (TXT_PHP_PANEL_SERVER, f"{plan.source.host}  ·  #{plan.state.server}"),
        (TXT_PHP_SITE_CURRENT, _runtime_label(plan.source)),
    ])


def _choose_runtime(plans: tuple[SiteChange, ...]) -> SiteChange | None:
    fields = {
        "action": TableField(TXT_PHP_SITE_ACTION),
        "origin": TableField(TXT_PHP_PANEL_SOURCE),
        "version": TableField("PHP"),
        "registration": TableField("ID"),
        "unit": TableField(TXT_PHP_PANEL_SERVICE),
    }
    rows = [(TXT_PHP_SITE_UNDO if plan.rollback else TXT_PHP_SITE_SWITCH,
             _origin(plan.target), plan.target.build.version, f"#{plan.target.record_id}", plan.target.build.unit)
            for plan in plans]
    undo = next((p for p in plans if p.rollback), None)
    return _choose(_site_title(plans[0]), fields, rows, plans, undo=undo)


def _confirm_site(plan: SiteChange) -> bool:
    header = _site_title(plan)
    header.append((TXT_PHP_SITE_TARGET, text_color(
        _runtime_label(plan.target), en_color.BRIGHT_GREEN)))
    header.append((TXT_PHP_PANEL_SERVICE, plan.target.build.unit))
    printBlock(header, c_menu_block_items([TXT_PHP_SITE_SCOPE, TXT_PHP_SITE_PROBE, TXT_PHP_SITE_RECOVERY]),
               charObal="|")
    action = TXT_PHP_SITE_UNDO if plan.rollback else TXT_PHP_SITE_SWITCH
    return confirm(TXT_PHP_SITE_CONFIRM.format(action=action, domain=plan.state.site.domain,
                                               version=plan.target.build.version),
                   processingText=TXT_PHP_SITE_WAIT)


class ISPConfigInventoryMenu(c_menu):
    """Review registrations, virtual hosts and their database assignments."""

    idleExitSafe = True
    ESC_is_quit = True

    def __init__(self, changed: Callable[[], None], report: Callable[[Iterable[str]], onSelReturn]):
        super().__init__()
        self._changed = changed
        self._report = report
        self._panel: ISPConfigInventory | None = None

    def onEnterMenu(self) -> None:
        self._panel = self._runSelItem.data

    def onShowMenu(self) -> None:
        panel = self._panel
        rows = [(TXT_PHP_PANEL_INVENTORY, "c"), (TXT_PHP_PANEL_SOURCE, TXT_PHP_PANEL_LOCAL)]
        self.menu = []
        if panel is not None:
            rows.append((TXT_PHP_PANEL_SERVER, f"#{panel.server_id}"))
            self.menu.extend((
                c_menu_item(TXT_PHP_PANEL_REGISTRATIONS, "r", self._registrations,
                            atRight=str(len(panel.registrations)), processingText=""),
                c_menu_item(TXT_PHP_PANEL_WEBS, "w", self._websites,
                            atRight=str(len(panel.websites)), processingText=""),
                c_menu_item(TXT_PHP_PANEL_DATABASES, "d", self._databases,
                            atRight=str(len(panel.databases)) if panel.databases is not None else TXT_PHP_NOT_VERIFIED,
                            processingText=""),
            ))
        else:
            rows.append((TXT_PHP_INVENTORY, TXT_PHP_NOT_VERIFIED))
            self.menu.append(c_menu_item(TXT_PHP_PANEL_UNAVAILABLE))
        self.title = c_menu_block_items(rows)
        self.menu.append(c_menu_item(TXT_PHP_REFRESH, "o", self._refresh))

    def _refresh(self, item: c_menu_item) -> onSelReturn:
        self._panel = read_ispconfig_inventory()
        self._changed()
        return onSelReturn(ok=TXT_PHP_REFRESHED) if self._panel is not None else onSelReturn(err=TXT_PHP_PANEL_UNAVAILABLE)

    def _registrations(self, item: c_menu_item) -> onSelReturn:
        panel = self._panel
        if panel is None or not panel.registrations:
            return onSelReturn(ok=TXT_PHP_PANEL_NO_REGISTRATIONS)
        fields = {
            "id": TableField("ID"),
            "name": TableField(TXT_PHP_TABLE_NAME, max_width=31),
            "client": TableField(TXT_PHP_PANEL_CLIENT, max_width=16),
            "websites": TableField(TXT_PHP_PANEL_WEBS),
            "state": TableField(TXT_PHP_PANEL_STATUS),
        }
        records = panel.registrations
        rows = [(f"#{row.record_id}", row.name or "—", _client(row),
                 str(row.web_count), _active(row.active)) for row in records]
        record = _choose(TXT_PHP_PANEL_REGISTRATIONS, fields, rows, records)
        if record is None:
            return onSelReturn()
        sites = panel.websites_for(record.record_id)
        keys = (
            (TXT_PHP_PANEL_SERVICE, "php_fpm_init_script"),
            ("FPM php.ini", "php_fpm_ini_dir"),
            ("FPM pools", "php_fpm_pool_dir"),
            ("FPM sockets", "php_fpm_socket_dir"),
            ("FastCGI", "php_fastcgi_binary"),
            ("FastCGI php.ini", "php_fastcgi_ini_dir"),
            ("CLI", "php_cli_binary"),
        )
        return self._report((
            f"#{record.record_id}  {record.name or '—'}",
            f"{TXT_PHP_PANEL_STATUS}  {_active(record.active)}",
            f"{TXT_PHP_PANEL_SERVER}  #{panel.server_id}",
            f"{TXT_PHP_PANEL_CLIENT}  {_client(record)}",
            f"{TXT_PHP_ISP_CURRENT_PRIORITY}  {record.sort_priority if record.sort_priority is not None else '—'}",
            *(f"{label}  {record.values.get(key) or '—'}" for label, key in keys),
            f"Jailkit  {record.jailkit_section or '—'}",
            "",
            f"{TXT_PHP_ASSIGNED_WEBS}  {len(sites)}",
            *(f"{site.domain}  ·  {site.php}  ·  {_active(site.active)}" for site in sites),
        ))

    @staticmethod
    def _site_registration(site: Website) -> str:
        if site.registration_id:
            return f"#{site.registration_id}"
        return "—" if site.php == "no" else TXT_PHP_PANEL_DEFAULT

    def _websites(self, item: c_menu_item) -> onSelReturn:
        panel = self._panel
        if panel is None or not panel.websites:
            return onSelReturn(ok=TXT_PHP_PANEL_NO_WEBS)
        db_counts: dict[int, int] = {}
        if panel.databases is not None:
            for database in panel.databases:
                db_counts[database.website_id] = db_counts.get(database.website_id, 0) + 1
        fields = {
            "domain": TableField(TXT_PHP_PANEL_DOMAIN, max_width=34),
            "php": TableField("PHP", max_width=15),
            "registration": TableField(TXT_PHP_PANEL_REGISTRATION, max_width=17),
            "database": TableField("DB"),
            "state": TableField(TXT_PHP_PANEL_STATUS),
        }
        sites = panel.websites
        rows = [(site.domain, site.php if site.php != "no" else TXT_PHP_DISABLED, self._site_registration(site),
                 "?" if panel.databases is None else str(db_counts.get(site.id, 0)),
                 _active(site.active)) for site in sites]
        site = _choose(TXT_PHP_PANEL_WEBS, fields, rows, sites)
        return self._show_website(panel, site) if site is not None else onSelReturn()

    def _show_website(self, panel: ISPConfigInventory, site: Website) -> onSelReturn:
        registration = next((record for record in panel.registrations if record.record_id == site.registration_id), None)
        label = self._site_registration(site)
        if registration is not None and registration.name:
            label += f"  {registration.name}"
        elif site.registration_id:
            label += f"  {TXT_PHP_NOT_VERIFIED}"
        databases = panel.databases_for(site.id)
        lines = (
            f"{site.domain}  ·  #{site.id}",
            f"{TXT_PHP_PANEL_STATUS}  {_active(site.active)}",
            f"{TXT_PHP_PANEL_SERVER}  #{panel.server_id}",
            f"{TXT_PHP_PANEL_KIND}  {site.kind}",
            f"PHP  {site.php if site.php != 'no' else TXT_PHP_DISABLED}",
            f"{TXT_PHP_PANEL_REGISTRATION}  {label}",
            "",
            f"{TXT_PHP_PANEL_DATABASES}  {len(databases) if databases is not None else TXT_PHP_NOT_VERIFIED}",
            *(f"{database.name}  ·  #{database.id}  ·  {TXT_PHP_PANEL_SERVER} #{database.server_id}  ·  "
              f"{_active(database.active)}" for database in databases or ()),
        )
        if not supports_site(site):
            return self._report((*lines, "", TXT_PHP_API_MESSAGES["api_site_unsupported"]))
        items: list[c_menu_item | select_item | None] = [c_menu_item(line) for line in lines[1:]]
        items.extend([None, select_item(TXT_PHP_SITE_PLAN, "p", site, still=True)])
        choice = select(None, items, title=lines[0], itemsOnPage=14, processingText=TXT_PHP_SITE_REVIEW)
        if choice is None or choice.item is None:
            return onSelReturn()
        return self._switch_website(site)

    def _switch_website(self, site: Website) -> onSelReturn:
        try:
            with runtime_operation("php_review_website"):
                plans = review_site(site)
            plan = _choose_runtime(plans)
            if plan is None or not _confirm_site(plan):
                return onSelReturn(ok=TXT_PHP_CANCELLED)
            with runtime_operation("php_switch_website"):
                try:
                    state = apply_site(plan)
                finally:
                    self._panel = read_ispconfig_inventory()
                    self._changed()
            return onSelReturn(ok=TXT_PHP_SITE_VERIFIED.format(
                domain=site.domain, version=plan.target.build.version, record=state.site.registration_id,
                event=state.event))
        except ISPConfigApiError as error:
            message = api_message(str(error))
            if str(error) == "api_site_unchanged" and isinstance(error.__cause__, ISPConfigApiError):
                reason = str(error.__cause__)
                if reason in TXT_PHP_API_MESSAGES:
                    message += "\n" + api_message(reason)
            return onSelReturn(err=message)
        except ManagedInstallError as error:
            return onSelReturn(err=TXT_PHP_INSTALL_ERRORS.get(str(error), api_message("api_site_probe")))
        except (OSError, KeyError, ValueError, ManagedFsError):
            return onSelReturn(err=api_message("api_site_access"))

    def _databases(self, item: c_menu_item) -> onSelReturn:
        panel = self._panel
        if panel is None or panel.databases is None:
            return onSelReturn(err=TXT_PHP_PANEL_DATABASES_UNVERIFIED)
        if not panel.databases:
            return onSelReturn(ok=TXT_PHP_PANEL_NO_DATABASES)
        sites = {site.id: site for site in panel.websites}
        fields = {
            "name": TableField(TXT_PHP_TABLE_NAME, max_width=28),
            "domain": TableField(TXT_PHP_PANEL_DOMAIN, max_width=32),
            "server": TableField(TXT_PHP_PANEL_SERVER),
            "state": TableField(TXT_PHP_PANEL_STATUS),
        }
        rows = [(db.name, sites[db.website_id].domain, f"#{db.server_id}", _active(db.active))
                for db in panel.databases]
        database = _choose(TXT_PHP_PANEL_DATABASES, fields, rows, panel.databases)
        return self._show_website(panel, sites[database.website_id]) if database is not None else onSelReturn()
