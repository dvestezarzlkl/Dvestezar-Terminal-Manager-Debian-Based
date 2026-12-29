"""PHP template catalog and a shared review before adding to a draft."""

from collections.abc import Mapping, Set
import re
from textwrap import wrap

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.term import en_color, text_color
from libs.JBLibs.input import anyKey, confirm, get_input, select, select_check, select_item
from libs.app.hub.runtime import PhpCatalogCacheError, hub_runtime
from libs.app.php_manager.extension_templates import (
    EXTENSIONS, ExtensionCatalog, ExtensionTemplate, TemplateAvailability,
    TemplatePreview, load_catalog, preview_template,
)
from libs.app.php_manager.module_packages import ModulePlan
from libs.app.runtime_lock import runtime_operation
from .lng.default import *

loadLng()


def choose_template(catalog: ExtensionCatalog, prompt: str) -> ExtensionTemplate | None:
    if not catalog.templates:
        return None
    result = select(
        prompt, [select_item(row.name, data=row) for row in catalog.templates],
        itemsOnPage=20, processingText="",
    )
    return result.item.data if result and result.item else None


def module_source(selection: ModulePlan) -> str:
    return TXT_PHP_MODULE_KIT if selection.source else TXT_PHP_MODULE_EXTRA


def module_warnings(versions: tuple[tuple[str, str], ...]) -> list[str]:
    """Expose any test releases before accepting a new kit or restoring the previous one."""
    names = [f"{name} {version}" for name, version in versions
             if re.search(r"alpha|beta|[.-]dev|rc[0-9]", version, re.IGNORECASE)]
    if not names:
        return []
    lines = [TXT_PHP_MODULE_PREVIEW_VERSIONS, *wrap(", ".join(names), 76, break_on_hyphens=False)]
    return [text_color(line, en_color.BRIGHT_YELLOW) for line in lines]


def review_template_choice(
    template: ExtensionTemplate, selected: Set[str],
    unavailable: Mapping[str, TemplateAvailability], *, package: str = "", selection: ModulePlan | None = None,
) -> TemplatePreview | None:
    """Display the effect and return it only when the operator accepts."""
    preview = preview_template(template, selected, unavailable)
    reasons = {
        TemplateAvailability.NO_REPOSITORY_CANDIDATE: TXT_PHP_TEMPLATE_NO_REPO,
        TemplateAvailability.NOT_IN_BUILD_PROFILE: TXT_PHP_TEMPLATE_NO_BUILD,
    }
    blocked = [f"  {name} ({reasons[reason]})" for name, reason in preview.unavailable]
    if package:
        missing = [*blocked]
        if selection is None:
            missing.extend(preview.added)
        else:
            missing.extend(f"  {name} ({TXT_PHP_TEMPLATE_NO_REPO})"
                           for name in selection.missing if name not in template.extensions)
        summary = "\n".join((
            text_color(package, en_color.BRIGHT_CYAN),
            TXT_PHP_TEMPLATE_PREVIEW.format(name=template.name),
            f"{TXT_PHP_PROFILE_PRESENT}  {', '.join(preview.selected) or TXT_PHP_NONE}",
        ))
        if selection and selection.packages:
            extra = sorted(set(selection.modules) - set(template.extensions))
            libraries = sorted({dep for row in selection.packages for dep in row.dependencies})
            summary += "\n" + text_color(module_source(selection), en_color.BRIGHT_YELLOW)
            summary += "\n" + "\n".join(wrap(", ".join(name for name in preview.added if name in selection.modules), 76))
            if extra:
                summary += f"\n{TXT_PHP_MODULE_REQUIRED}  {', '.join(extra)}"
            if libraries:
                summary += "\n" + "\n".join(wrap(f"{TXT_PHP_MODULE_LIBS}  {', '.join(libraries)}", 76))
            if warnings := module_warnings(tuple((p.modules[0], p.version) for p in selection.packages)):
                summary += "\n" + "\n".join(warnings)
            summary += "\n" + TXT_PHP_MODULE_SCOPE
        if missing:
            print(summary, text_color(TXT_PHP_PROFILE_MISSING, en_color.BRIGHT_RED), *missing, sep="\n")
            anyKey()
            return preview
        question = TXT_PHP_MODULE_CONFIRM if preview.added else TXT_PHP_PROFILE_MATCH
        return preview if confirm(f"{summary}\n\n{question}", make_cls=True) else None
    lines = (
        TXT_PHP_TEMPLATE_PREVIEW.format(name=template.name),
        TXT_PHP_TEMPLATE_ADD.format(names=", ".join(preview.added) or TXT_PHP_NONE),
        TXT_PHP_TEMPLATE_KEEP.format(names=", ".join(preview.selected) or TXT_PHP_NONE),
        TXT_PHP_TEMPLATE_UNAVAILABLE,
        *(blocked or [f"  {TXT_PHP_NONE}"]),
        "",
        TXT_PHP_TEMPLATE_ACCEPT,
    )
    return preview if confirm("\n".join(lines), make_cls=True) else None


class TemplatesMenu(c_menu):
    """Edit a named catalog entry or create an independent template."""

    idleExitSafe = True

    ESC_is_quit = True

    def onShowMenu(self) -> None:
        try:
            self.catalog = load_catalog()
        except (OSError, RuntimeError, ValueError):
            self.catalog = ExtensionCatalog()
            self.title = c_menu_block_items([
                (TXT_PHP_TEMPLATES, "c"), (TXT_PHP_STATUS, TXT_PHP_TEMPLATE_CACHE_ERROR),
            ])
            self.menu = [c_menu_item(TXT_PHP_TEMPLATE_SYNC, "s", self._sync)]
            return
        self.title = c_menu_block_items([
            (TXT_PHP_TEMPLATES, "c"), (TXT_PHP_TEMPLATE_REVISION, str(self.catalog.revision)),
        ])
        self.menu = [
            c_menu_item(row.name, str(index), self._edit, data=row,
                        atRight=str(len(row.extensions)))
            for index, row in enumerate(self.catalog.templates, 1)
        ]
        self.menu.extend((
            None,
            c_menu_item(TXT_PHP_TEMPLATE_CREATE, "a", self._create),
            c_menu_item(TXT_PHP_TEMPLATE_RENAME, "r", self._rename),
            c_menu_item(TXT_PHP_TEMPLATE_SYNC, "s", self._sync),
        ))

    def _select_extensions(self, selected: tuple[str, ...]) -> tuple[str, ...] | None:
        result = select_check(
            TXT_PHP_SELECT_EXT, [select_item(name, data=name) for name in EXTENSIONS],
            selected, title=TXT_PHP_TEMPLATES, save_label=TXT_PHP_KEEP, clear_label=TXT_PHP_CLEAR,
        )
        return tuple(sorted(result.selected)) if result and result.saved else None

    def _create(self, item: c_menu_item) -> onSelReturn:
        name = get_input(TXT_PHP_TEMPLATE_NAME, maxLen=80)
        if name is None:
            return onSelReturn()
        name = name.strip()
        if any(row.name == name for row in self.catalog.templates):
            return onSelReturn(err=TXT_PHP_TEMPLATE_COLLISION)
        extensions = self._select_extensions(())
        if extensions is None:
            return onSelReturn()
        return self._publish(name, extensions)

    def _edit(self, item: c_menu_item) -> onSelReturn:
        row: ExtensionTemplate = item.data
        extensions = self._select_extensions(row.extensions)
        if extensions is None or extensions == row.extensions:
            return onSelReturn()
        return self._publish(row.name, extensions, previous_name=row.name)

    def _rename(self, item: c_menu_item) -> onSelReturn:
        row = choose_template(self.catalog, TXT_PHP_TEMPLATE_RENAME)
        if row is None:
            return onSelReturn(ok=TXT_PHP_TEMPLATE_EMPTY) if not self.catalog.templates else onSelReturn()
        name = get_input(
            f"{TXT_PHP_TEMPLATE_NAME} [{row.name}]", accept_empty=True, maxLen=80,
            titleNote=TXT_PHP_TEMPLATE_USE_DEFAULT,
        )
        if name is None or not name.strip() or name.strip() == row.name:
            return onSelReturn()
        name = name.strip()
        if any(entry.name == name for entry in self.catalog.templates):
            return onSelReturn(err=TXT_PHP_TEMPLATE_COLLISION)
        return self._publish(name, row.extensions, previous_name=row.name)

    def _publish(
        self, name: str, extensions: tuple[str, ...], *, previous_name: str | None = None,
    ) -> onSelReturn:
        try:
            template = ExtensionTemplate(name, extensions)
            revision = self.catalog.revision
            prompt = (TXT_PHP_TEMPLATE_RENAME_CONFIRM.format(
                previous=previous_name, name=name, revision=revision,
            ) if previous_name and previous_name != name else
                TXT_PHP_TEMPLATE_CONFIRM.format(name=name, revision=revision))
            if not confirm(prompt):
                return onSelReturn()
            with runtime_operation("PHP Manager template publication"):
                updated = hub_runtime.publish_php_extension_template(
                    template, expected_revision=revision, previous_name=previous_name,
                    create_only=previous_name is None,
                )
        except PhpCatalogCacheError as error:
            with runtime_operation("PHP Manager template cache recovery"):
                ok, _ = hub_runtime.sync_php_templates()
            if ok:
                return onSelReturn(ok=TXT_PHP_TEMPLATE_PUBLISHED.format(name=name, revision=error.revision))
            return onSelReturn(ok=TXT_PHP_TEMPLATE_SAVED_CACHE.format(name=name, revision=error.revision))
        except (OSError, RuntimeError, ValueError) as error:
            return onSelReturn(err=str(error))
        return onSelReturn(ok=TXT_PHP_TEMPLATE_PUBLISHED.format(name=name, revision=updated.revision))

    def _sync(self, item: c_menu_item) -> onSelReturn:
        with runtime_operation("PHP Manager template synchronization"):
            ok, error = hub_runtime.sync_php_templates()
        return onSelReturn(ok=TXT_PHP_TEMPLATE_SYNCED) if ok else onSelReturn(err=error)
