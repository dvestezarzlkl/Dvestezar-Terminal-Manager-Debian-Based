"""Independent, reversible actions after a verified PHP 8.2 APT transfer."""

from collections.abc import Callable
from pathlib import Path
import subprocess

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import confirm, get_input
from libs.JBLibs.managed_fs import ManagedFsError
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import cls, print_processing_status
from libs.app.php_manager.apt_archive import ARCHIVES, REPACK
from libs.app.php_manager.apt_retirement import SERVICE, apply_retirement, retired, review_retirement
from libs.app.php_manager.apt_sources import PhpSource, SourceState, apply_source, php_sources, review_source
from libs.app.php_manager.apt_runtime import transition_plan
from libs.app.php_manager.apt_transition import CLI, UNIT, transition_present
from libs.app.php_manager.apt_update import apply_build_switch, migration_builds, review_build_switch
from libs.app.php_manager.managed_health import WebProbe
from libs.app.php_manager.managed_install import ManagedInstallError, ManagedInstallPlan
from libs.app.runtime_lock import runtime_operation
from .lng.default import *

loadLng()


def apt_probe() -> WebProbe | None:
    endpoint = get_input(TXT_PHP_SWITCH_WEB, accept_empty=False, clearScreen=True,
                         titleNote=TXT_PHP_APT_WEB)
    if endpoint is None:
        return None
    probe = WebProbe.parse(endpoint.strip())
    if not probe:
        raise ManagedInstallError("probe_input")
    return probe


def apt_failure(error: ManagedInstallError) -> onSelReturn:
    message = TXT_PHP_APT_ERRORS.get(str(error)) or TXT_PHP_SWITCH_ERRORS.get(str(error))
    message = message or TXT_PHP_INSTALL_ERRORS.get(str(error), TXT_PHP_SWITCH_ERROR)
    return onSelReturn(err=f"{message} {error.detail}".rstrip())


class RetirementMenu(c_menu):
    """Remain reachable even if apt no longer supplies an entry in the series list."""

    idleExitSafe = True

    ESC_is_quit = True

    def __init__(
        self, changed: Callable[[], None], choose_archive: Callable[[ManagedInstallPlan], Path | None],
    ) -> None:
        super().__init__()
        self.changed = changed
        self.choose_archive = choose_archive

    def onShowMenu(self) -> None:
        active, detached = transition_present(), retired()
        self.title = c_menu_block_items([(TXT_PHP_RETIRE, "c")])
        self.menu = []
        if detached or active:
            self.title.append(("FPM", SERVICE if detached else UNIT))
            self.title.append(("CLI", str(CLI)))
            self._show_build_actions()
            self.menu.append(None)
            if detached:
                self.menu.append(c_menu_item(TXT_PHP_RESTORE, "b", self._apply))
            elif not REPACK.exists():
                self.menu.append(c_menu_item(TXT_PHP_REPACK, "i", self._apply))
            else:
                self.menu.append(c_menu_item(TXT_PHP_REMOVE, "d", self._apply))
        for index, source in enumerate(php_sources(), 1):
            if source.restore or active or detached:
                label = TXT_PHP_SOURCE_UNDO if source.restore else TXT_PHP_SOURCE_CHECK
                self.menu.append(c_menu_item(label, f"s{index}", self._apply, data=source,
                                             atRight=f"{source.path.name} · {source.suite}"))

    def _show_build_actions(self) -> None:
        try:
            current, previous = migration_builds()
        except (ManagedInstallError, ManagedFsError, OSError, ValueError):
            self.menu.append(c_menu_item(TXT_PHP_INSTALL_ERRORS["receipt_check"]))
            return
        self.title.append((TXT_PHP_SWITCH_CURRENT, current.label))
        try:
            plan = transition_plan()
        except ManagedInstallError:
            self.menu.append(c_menu_item(TXT_PHP_NO_MANAGED_CANDIDATE))
        else:
            if current.artifact == plan.artifact.sha256:
                self.menu.append(c_menu_item(TXT_PHP_SWITCH_ERRORS["same_build"]))
            else:
                self.menu.append(c_menu_item(
                    TXT_PHP_SWITCH_UPDATE, "u", self._apply,
                    atRight=f"{plan.build.version} · CI #{plan.artifact.artifact_id}",
                ))
        if previous is not None:
            self.menu.append(c_menu_item(TXT_PHP_APT_BUILD_RETURN, "r", self._apply, atRight=previous.label))

    def _change_build(self, choice: str) -> onSelReturn:
        archive = None
        if choice == "u":
            archive = self.choose_archive(transition_plan())
            if archive is None:
                return onSelReturn()
        probe = apt_probe()
        if probe is None:
            return onSelReturn()
        print_processing_status(TXT_PHP_SWITCH_REVIEW)
        with runtime_operation("php_review_migrated_build"):
            change = review_build_switch(archive, probe)
        origin, target = change.origin, change.target
        sites = None if origin.backup else origin.baseline.websites
        cls()
        print("\n".join((
            TXT_PHP_SWITCH_UPDATE if archive is not None else TXT_PHP_APT_BUILD_RETURN,
            f"PHP {origin.managed.version} · {origin.build.name[:12]} → {target.label}",
            f"FPM  {SERVICE if origin.backup else UNIT}  |  PID {origin.pid}",
            f"FPM  {', '.join(origin.baseline.sockets)}",
            f"CLI  {CLI}",
            f"{TXT_PHP_EXTENSIONS}  CLI {len(origin.managed.cli)} → {len(target.runtime.cli)}"
            f"  |  FPM {len(origin.managed.fpm)} → {len(target.runtime.fpm)}",
            f"{TXT_PHP_SAPI_ISPCONFIG_WEBS}  {TXT_PHP_NOT_VERIFIED if sites is None else ', '.join(sites) or '0'}",
            f"HTTP  {probe.host}{probe.path}",
            TXT_PHP_SWITCH_SCOPE,
        )), flush=True)
        if not confirm(TXT_PHP_SWITCH_CONFIRM, processingText=TXT_PHP_SWITCH_PROGRESS):
            return onSelReturn()
        with runtime_operation("php_apply_migrated_build"):
            try:
                apply_build_switch(change)
            finally:
                self.changed()
        return onSelReturn(ok=TXT_PHP_SWITCH_OK.format(build=target.label))

    def _apply(self, item: c_menu_item) -> onSelReturn:
        try:
            if item.choice in ("u", "r"):
                return self._change_build(item.choice)
            if item.choice == "i" and transition_present() and not retired() and not REPACK.exists():
                if not confirm(TXT_PHP_REPACK_CONFIRM):
                    return onSelReturn()
                with runtime_operation("php_install_repack"):
                    subprocess.run([
                        "/usr/bin/apt-get", "--no-install-recommends", "--no-remove",
                        "--no-upgrade", "install", "dpkg-repack",
                    ], check=True)
                if not REPACK.is_file():
                    raise ManagedInstallError("apt_repack")
                return onSelReturn(ok="dpkg-repack")
            if isinstance(item.data, PhpSource):
                return self._source(item.data)
            if item.choice not in ("d", "b"):
                raise ManagedInstallError("plan_changed")
            restore = item.choice == "b"
            probe = apt_probe()
            if probe is None:
                return onSelReturn()
            print_processing_status(TXT_PHP_SWITCH_REVIEW)
            with runtime_operation("php_review_retirement"):
                plan = review_retirement(probe, restore)
            cls()
            print(f"{probe.host}{probe.path}  |  PHP {plan.managed.version}  |  PID {plan.pid}")
            print(f"FPM  {SERVICE if restore else UNIT} → {UNIT if restore else SERVICE}")
            rows, _ = render_table_rows(
                list(plan.packages), {"name": TableField(TXT_PHP_APT_PACKAGES), "version": TableField(TXT_PHP_VERSION)},
            )
            print("\n".join(rows))
            print(plan.backup.path / "packages.tsv" if plan.backup else ARCHIVES / "<SHA256>/packages.tsv")
            print(TXT_PHP_RESTORE_NOTE if restore else TXT_PHP_REMOVE_NOTE, flush=True)
            if not confirm(TXT_PHP_RESTORE_CONFIRM if restore else TXT_PHP_REMOVE_CONFIRM,
                           processingText=TXT_PHP_SWITCH_PROGRESS):
                return onSelReturn()
            with runtime_operation("php_apply_retirement"):
                try:
                    path = apply_retirement(plan)
                finally:
                    self.changed()
            return onSelReturn(ok=f"{TXT_PHP_RESTORE_OK if restore else TXT_PHP_REMOVE_OK}\n{path}")
        except ManagedInstallError as error:
            return apt_failure(error)
        except (ManagedFsError, OSError, ValueError, subprocess.SubprocessError) as error:
            return onSelReturn(err=f"{TXT_PHP_RETIRE_ERROR} ({type(error).__name__})")
        except KeyboardInterrupt:
            return onSelReturn(ok=TXT_PHP_CANCELLED)

    def _source(self, source: PhpSource) -> onSelReturn:
        probe = None if source.restore else apt_probe()
        if not source.restore and probe is None:
            return onSelReturn()
        print_processing_status(TXT_PHP_SWITCH_REVIEW)
        with runtime_operation("php_review_source"):
            plan = review_source(source, probe)
        if plan.state == SourceState.AVAILABLE:
            return onSelReturn(ok=TXT_PHP_SOURCE_OK)
        if plan.state == SourceState.UNKNOWN:
            return onSelReturn(err=TXT_PHP_SOURCE_UNKNOWN)
        cls()
        print(f"{source.path}\n{source.uri}  {source.suite}\n{plan.backup.path}")
        print(TXT_PHP_SOURCE_NOTE, flush=True)
        if not confirm(TXT_PHP_SOURCE_ENABLE if source.restore else TXT_PHP_SOURCE_DISABLE,
                       processingText=TXT_PHP_SWITCH_PROGRESS):
            return onSelReturn()
        with runtime_operation("php_apply_source"):
            apply_source(plan)
        self.changed()
        return onSelReturn(ok=TXT_PHP_SOURCE_RESTORED if source.restore else TXT_PHP_SOURCE_DISABLED)
