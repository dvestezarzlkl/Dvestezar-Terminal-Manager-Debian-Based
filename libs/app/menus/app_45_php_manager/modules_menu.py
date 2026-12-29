"""Explicit module-only changes for one installed managed PHP series."""

from collections.abc import Callable
from contextlib import ExitStack
import subprocess
import tarfile
from textwrap import wrap

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn, printBlock
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import confirm
from libs.JBLibs.managed_fs import ManagedFsError
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import cls, en_color, print_processing_status, text_color
from libs.app.php_manager.extension_templates import EXTENSIONS, ExtensionTemplate, load_catalog
from libs.app.php_manager.managed_install import ManagedInstallError, target_managed
from libs.app.php_manager.managed_jailkit import JAILKIT, section_name
from libs.app.php_manager.module_packages import ModulePlan, download_modules, resolve_modules
from libs.app.php_manager.module_update import ModuleChange, apply_modules, current_modules, review_modules
from libs.app.runtime_lock import runtime_operation
from .template_menu import choose_template, module_warnings, review_template_choice
from .lng.default import *

loadLng()


def _changes(change: ModuleChange) -> list[str]:
    old, new = dict(change.original.versions), dict(change.target.versions)
    fields = {
        "module": TableField(TXT_PHP_MODULE_NAME, max_width=18),
        "old": TableField(TXT_PHP_MODULE_BEFORE, max_width=30),
        "new": TableField(TXT_PHP_MODULE_AFTER, max_width=30),
    }
    records = [{"module": name, "old": old.get(name, "–"), "new": new.get(name, "–")}
               for name in sorted(old.keys() | new.keys())]
    return render_table_rows(records, fields)[0]


def _confirm_change(change: ModuleChange) -> bool:
    cls()
    build = change.plan.build
    sites = TXT_PHP_NOT_VERIFIED if change.websites is None else ", ".join(change.websites) or "0"
    title = c_menu_block_items([
        (text_color(TXT_PHP_MODULE_ROLLBACK if change.bundle is None else TXT_PHP_MODULE_UPDATE,
                    en_color.BRIGHT_CYAN), "c"),
        (f"PHP {build.version}", change.plan.artifact.target),
        ("FPM", build.unit),
        *((("Jailkit", section_name(build.series)),) if JAILKIT.is_file() else ()),
        (TXT_PHP_MODULE_BEFORE, _source_label(change.original.source)),
        (TXT_PHP_MODULE_AFTER, _source_label(change.target.source)),
    ])
    printBlock(title, c_menu_block_items([
        *_changes(change),
        *module_warnings(change.target.versions),
        text_color(TXT_PHP_MODULE_TESTED, en_color.BRIGHT_GREEN),
        *wrap(f"{TXT_PHP_MODULE_SITES}  {sites}", width=76),
        TXT_PHP_MODULE_RESTART,
    ]), charObal="|")
    return confirm(TXT_PHP_MODULE_APPLY, processingText=TXT_PHP_MODULE_PROGRESS)


def _source_label(name: str) -> str:
    if name == "php-pecl":
        return TXT_PHP_MODULE_SOURCE_LABEL
    return "APT" if name == "apt" else TXT_PHP_TEMPLATE_DEFAULT


class PrivateModulesMenu(c_menu):
    """Update an installed module set, add a template, or switch back without a download."""

    idleExitSafe = True
    ESC_is_quit = True

    def __init__(self, changed: Callable[[], None]) -> None:
        super().__init__()
        self._changed = changed

    def onEnterMenu(self) -> onSelReturn | None:
        try:
            self.plan = target_managed(self._runSelItem.data)
            self.state, self.previous = current_modules(self.plan)
        except (ManagedInstallError, ManagedFsError, OSError, ValueError, KeyError, TypeError) as error:
            return onSelReturn(err=TXT_PHP_INSTALL_ERRORS.get(str(error), TXT_PHP_SWITCH_ERROR), endMenu=True)
        return None

    def onShowMenu(self) -> None:
        self.title = c_menu_block_items([
            (TXT_PHP_MODULE_MANAGE, "c"),
            (f"PHP {self.plan.build.version} · CLI / FPM", self.plan.artifact.target),
            (TXT_PHP_RELEASE_MODULES, ", ".join(self.plan.profile.extensions)),
            (TXT_PHP_SOURCE_NAME, _source_label(self.state.source)),
            *wrap(", ".join(self.state.modules) or TXT_PHP_MODULE_EMPTY, width=70),
        ])
        self.menu = [c_menu_item(TXT_PHP_TEMPLATE_LOAD, "t", self._change, data="template")]
        if self.state.modules:
            self.menu.append(c_menu_item(TXT_PHP_MODULE_UPDATE, "u", self._change, data="update"))
        if self.previous:
            self.menu.append(c_menu_item(TXT_PHP_MODULE_ROLLBACK, "r", self._change, data="rollback"))

    def _plan(self, mode: str) -> ModulePlan | onSelReturn:
        required = set(self.state.requested) | set(self.state.modules).intersection(EXTENSIONS)
        chosen: ExtensionTemplate | None = None
        if mode == "template":
            try:
                catalog = load_catalog()
            except (OSError, RuntimeError, ValueError):
                return onSelReturn(err=TXT_PHP_TEMPLATE_CACHE_ERROR)
            if not catalog.templates:
                return onSelReturn(err=TXT_PHP_TEMPLATE_EMPTY)
            chosen = choose_template(catalog, TXT_PHP_TEMPLATE_LOAD)
            if chosen is None:
                return onSelReturn()
            required.update(chosen.extensions)
        print_processing_status(TXT_PHP_MODULE_RESOLVE)
        with runtime_operation("php_module_plan"):
            selection = resolve_modules(self.plan, tuple(sorted(required)))
        if selection.missing:
            return onSelReturn(err=f"{TXT_PHP_RELEASE_PROFILE_UNAVAILABLE}  {', '.join(selection.missing)}")
        if not selection.packages:
            return onSelReturn(ok=TXT_PHP_MODULE_CURRENT)
        if chosen is not None:
            current = set(self.plan.profile.extensions) | set(self.state.modules)
            if review_template_choice(chosen, current, {}, package=f"PHP {self.plan.build.version}",
                                      selection=selection) is None:
                return onSelReturn()
        return selection

    def _change(self, item: c_menu_item) -> onSelReturn:
        try:
            if current_modules(self.plan) != (self.state, self.previous):
                raise ManagedInstallError("plan_changed")
            if item.data == "rollback":
                selection = None
            else:
                selection = self._plan(item.data)
                if isinstance(selection, onSelReturn):
                    return selection
            print_processing_status(TXT_PHP_MODULE_FETCH if selection else TXT_PHP_SWITCH_REVIEW)
            with ExitStack() as stack:
                with runtime_operation("php_review_modules"):
                    bundle = stack.enter_context(download_modules(selection)) if selection else None
                    change = review_modules(self.plan, bundle)
                if not _confirm_change(change):
                    return onSelReturn(ok=TXT_PHP_CANCELLED)
                try:
                    with runtime_operation("php_apply_modules"):
                        apply_modules(change)
                finally:
                    self._changed()
            return onSelReturn(ok=TXT_PHP_MODULE_OK, endMenu=True)
        except ManagedInstallError as error:
            if str(error) == "restored":
                return onSelReturn(err=TXT_PHP_MODULE_RESTORED, endMenu=True)
            if str(error) == "modules_current":
                return onSelReturn(ok=TXT_PHP_MODULE_CURRENT)
            message = TXT_PHP_SWITCH_ERRORS.get(str(error), TXT_PHP_INSTALL_ERRORS.get(str(error), TXT_PHP_SWITCH_ERROR))
            return onSelReturn(err=f"{message} {error.detail}".rstrip(), endMenu=True)
        except (ManagedFsError, OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.SubprocessError) as error:
            return onSelReturn(err=f"{TXT_PHP_SWITCH_ERROR} ({type(error).__name__})", endMenu=True)
        except KeyboardInterrupt:
            return onSelReturn(ok=TXT_PHP_CANCELLED)
