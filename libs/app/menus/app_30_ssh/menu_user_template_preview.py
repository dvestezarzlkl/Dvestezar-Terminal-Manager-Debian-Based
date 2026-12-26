from __future__ import annotations

from pathlib import Path

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_block_items, c_menu_item, c_menu_title_label
from libs.JBLibs.input import anyKey, confirm, selectFile
from libs.JBLibs.term import cls, en_color, text_color

from libs.app import cfg
from libs.app.desired_state_executor import (
    ApplyPolicy,
    DesiredStateRunError,
    apply_plan,
    build_plan_report,
    loaded_document_from_mapping,
    render_plan_text,
)
from libs.app.desired_state_registry import build_registry
from libs.app.hub.managed_user_profile_cache import (
    ManagedUserProfileCacheError,
    load_cache as load_managed_profile_cache,
    request_detach as request_managed_profile_detach,
)
from libs.app.hub.managed_user_profiles import managed_user_profile_hash
from libs.app.managed_user_profile_control import (
    MODE_TEMPLATE_SYNC,
    managed_profile_control,
)
from libs.app.identity_user_template import (
    IdentityUserTemplateError,
    bind_template_document,
    export_user_template,
    load_user_template,
    save_user_template,
    save_user_template_document,
    template_path,
    template_username,
)
from libs.app.runtime_lock import runtime_operation
from .menu_user_access_policy import wait_user_access_ack
from .ssh_menu import ssh_menu


def _yes_no(value: object) -> str:
    if value is True:
        return TXT_ADMIN_YES
    if value is False:
        return TXT_ADMIN_NO
    return TXT_ADMIN_UNKNOWN


class menu_user_template_preview(ssh_menu):

    idleExitSafe = True
    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def _user(self) -> str:
        return self._mData.selectedUser.userName

    def _export(self):
        try:
            return export_user_template(self._user())
        except IdentityUserTemplateError as exc:
            self._export_error = type(exc).__name__
            return None

    def _stored_path(self) -> Path:
        return template_path(self._user())

    def _stored(self):
        path = self._stored_path()
        try:
            raw = load_user_template(path)
        except IdentityUserTemplateError as exc:
            try:
                exists = path.lstat() is not None
            except FileNotFoundError:
                exists = False
            except OSError:
                exists = True
            return None, (type(exc).__name__ if exists else "")
        if template_username(raw) != self._user():
            return None, "username mismatch"
        return raw, ""

    def _machine_id(self) -> str:
        machine_id = str(
            getattr(
                getattr(cfg, "machineInfo", None),
                "machine_id",
                "",
            )
            or ""
        ).strip()
        if not machine_id:
            raise IdentityUserTemplateError(
                TXT_IDENTITY_TEMPLATE_MACHINE_ID_MISSING
            )
        return machine_id

    def _hub_audit_state(self, exported):
        try:
            cache = load_managed_profile_cache()
        except ManagedUserProfileCacheError as exc:
            return (
                "ERROR",
                "",
                0,
                "UNKNOWN",
                type(exc).__name__,
            )

        machine_id = str(
            getattr(
                getattr(cfg, "machineInfo", None),
                "machine_id",
                "",
            )
            or ""
        ).strip()
        if cache.machine_id and cache.machine_id != machine_id:
            return ("ERROR", "", 0, "UNKNOWN", "machine-id mismatch")

        assignment = next(
            (
                item for item in cache.assignments
                if item.username == self._user()
            ),
            None,
        )
        if assignment is None:
            return ("LOCAL", "", 0, "LOCAL", "")

        detach_pending = self._user() in cache.detach_requests
        drift = "UNKNOWN"
        error = ""
        if exported is not None:
            try:
                observed_sha = managed_user_profile_hash(
                    exported.document,
                    require_portable=False,
                )
                drift = (
                    "IN SYNC"
                    if observed_sha == assignment.state_sha256
                    else "DRIFT"
                )
            except Exception as exc:
                error = type(exc).__name__
        return (
            ("DETACH-PENDING" if detach_pending else assignment.ownership_mode),
            assignment.profile_key,
            assignment.revision,
            drift,
            error,
        )

    def _hub_assignment(self):
        control = managed_profile_control(self._user())
        if control.mode != MODE_TEMPLATE_SYNC:
            raise IdentityUserTemplateError(
                TXT_IDENTITY_TEMPLATE_HUB_SYNC_NOT_ACTIVE
            )
        try:
            cache = load_managed_profile_cache()
        except ManagedUserProfileCacheError as exc:
            raise IdentityUserTemplateError(
                TXT_IDENTITY_TEMPLATE_HUB_CACHE_INVALID.format(
                    error=type(exc).__name__
                )
            ) from exc
        assignment = next(
            (
                item for item in cache.assignments
                if item.username == self._user()
            ),
            None,
        )
        if (
            assignment is None
            or assignment.profile_key != control.profile_key
            or assignment.revision != control.revision
            or assignment.ownership_mode != MODE_TEMPLATE_SYNC
        ):
            raise IdentityUserTemplateError(
                TXT_IDENTITY_TEMPLATE_HUB_CACHE_INVALID.format(
                    error="assignment mismatch"
                )
            )
        return assignment

    def _plan_hub(self):
        assignment = self._hub_assignment()
        raw = assignment.document
        username = template_username(raw, require_portable=True)
        if username != self._user():
            raise IdentityUserTemplateError(
                TXT_IDENTITY_TEMPLATE_USER_MISMATCH.format(
                    template=username,
                    selected=self._user(),
                )
            )
        machine_id = self._machine_id()
        bound = bind_template_document(raw, machine_id)
        loaded = loaded_document_from_mapping(
            bound,
            source=(
                f"hub-managed-profile:{assignment.profile_key}"
                f"@{assignment.revision}"
            ),
        )
        registry = build_registry(
            identity_acknowledge=lambda token, expires_at: wait_user_access_ack(
                self._user(),
                token,
                expires_at,
            )
        )
        report = build_plan_report(
            loaded,
            registry=registry,
            device_id=machine_id,
        )
        return report, registry, assignment

    def _plan_stored(self):
        raw, error = self._stored()
        if raw is None:
            if error:
                raise IdentityUserTemplateError(
                    TXT_IDENTITY_TEMPLATE_STORED_INVALID.format(error=error)
                )
            raise IdentityUserTemplateError(
                TXT_IDENTITY_TEMPLATE_STORED_MISSING
            )
        username = template_username(raw)
        if username != self._user():
            raise IdentityUserTemplateError(
                TXT_IDENTITY_TEMPLATE_USER_MISMATCH.format(
                    template=username,
                    selected=self._user(),
                )
            )
        machine_id = self._machine_id()
        bound = bind_template_document(raw, machine_id)
        loaded = loaded_document_from_mapping(
            bound,
            source=f"identity-template:{self._stored_path()}",
        )
        registry = build_registry(
            identity_acknowledge=lambda token, expires_at: wait_user_access_ack(
                self._user(),
                token,
                expires_at,
            )
        )
        report = build_plan_report(
            loaded,
            registry=registry,
            device_id=machine_id,
        )
        return report, registry

    def onShowMenu(self):
        username = self._user()
        exported = self._export()
        stored, stored_error = self._stored()
        path = self._stored_path()
        machine_id = str(
            getattr(
                getattr(cfg, "machineInfo", None),
                "machine_id",
                "",
            )
            or ""
        ).strip()

        if exported is None:
            portable_text = TXT_IDENTITY_TEMPLATE_UNAVAILABLE
            portable_color = en_color.BRIGHT_RED
            warning_count = "-"
        else:
            portable_text = (
                TXT_IDENTITY_TEMPLATE_PORTABLE
                if exported.portable
                else TXT_IDENTITY_TEMPLATE_NOT_PORTABLE
            )
            portable_color = (
                en_color.GREEN if exported.portable else en_color.YELLOW
            )
            warning_count = str(len(exported.warnings))

        hub_mode, hub_profile, hub_revision, hub_drift, hub_error = (
            self._hub_audit_state(exported)
        )

        if stored is not None:
            stored_text = TXT_IDENTITY_TEMPLATE_STORED_READY
            stored_color = en_color.GREEN
        elif stored_error:
            stored_text = TXT_IDENTITY_TEMPLATE_STORED_INVALID_SHORT
            stored_color = en_color.BRIGHT_RED
        else:
            stored_text = TXT_IDENTITY_TEMPLATE_STORED_NONE
            stored_color = en_color.BRIGHT_BLACK

        self._setAppHeader(
            TXT_IDENTITY_TEMPLATE_TITLE,
            "",
            c_menu_block_items([
                (TXT_IDENTITY_TEMPLATE_USER, username),
                (
                    TXT_IDENTITY_TEMPLATE_STATE,
                    text_color(portable_text, color=portable_color),
                ),
                (TXT_IDENTITY_TEMPLATE_WARNINGS, warning_count),
                (
                    TXT_IDENTITY_TEMPLATE_STORED,
                    text_color(stored_text, color=stored_color),
                ),
                (TXT_IDENTITY_TEMPLATE_PATH, str(path)),
                (
                    TXT_IDENTITY_TEMPLATE_BINDING,
                    machine_id or TXT_IDENTITY_TEMPLATE_MACHINE_ID_UNKNOWN,
                ),
            ]),
            username,
        )

        self.menu = [
            c_menu_title_label(TXT_IDENTITY_TEMPLATE_SECTION),
        ]

        if exported is None:
            self.menu.append(
                c_menu_item(
                    text_color(
                        TXT_IDENTITY_TEMPLATE_EXPORT_ERROR.format(
                            error=getattr(
                                self,
                                "_export_error",
                                TXT_ADMIN_UNKNOWN,
                            ),
                        ),
                        color=en_color.BRIGHT_RED,
                    ),
                    enabled=False,
                )
            )
        else:
            operation = exported.document["targets"][0]["operations"][0]
            params = operation["params"]
            keys = params["ssh"]["authorized_keys"]["keys"]
            access = params["ssh"]["access"]
            self.menu.extend([
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_SUDO,
                    enabled=False,
                    atRight=_yes_no(params["privilege"]["sudo"]),
                ),
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_NOPASSWD,
                    enabled=False,
                    atRight=_yes_no(
                        params["privilege"]["sudo_nopasswd_managed"]
                    ),
                ),
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_DIALOUT,
                    enabled=False,
                    atRight=_yes_no(params["privilege"]["dialout"]),
                ),
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_PASSWORD,
                    enabled=False,
                    atRight=TXT_IDENTITY_TEMPLATE_PASSWORD_STATE.format(
                        has_hash=_yes_no(params["password"]["has_password"]),
                        locked=_yes_no(params["password"]["locked"]),
                    ),
                ),
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_TOTP,
                    enabled=False,
                    atRight=params["totp"]["mode"],
                ),
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_PASSWORD_ACCESS,
                    enabled=False,
                    atRight=access["password"]["mode"],
                ),
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_KEY_ACCESS,
                    enabled=False,
                    atRight=access["public_key"]["mode"],
                ),
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_KEYS,
                    enabled=False,
                    atRight=str(len(keys)),
                ),
            ])
            if exported.warnings:
                self.menu.append(
                    c_menu_title_label(TXT_IDENTITY_TEMPLATE_WARNING_SECTION)
                )
                for warning in exported.warnings:
                    self.menu.append(
                        c_menu_item(
                            text_color(warning, color=en_color.YELLOW),
                            enabled=False,
                        )
                    )

        self.menu.append(
            c_menu_title_label(TXT_IDENTITY_TEMPLATE_HUB_SECTION)
        )
        mode_color = {
            "LOCAL": en_color.BRIGHT_BLACK,
            "TEMPLATE-AUDIT": en_color.CYAN,
            "TEMPLATE-SYNC": en_color.YELLOW,
            "DETACH-PENDING": en_color.YELLOW,
            "ERROR": en_color.BRIGHT_RED,
        }.get(hub_mode, en_color.YELLOW)
        mode_label = {
            "LOCAL": TXT_IDENTITY_TEMPLATE_HUB_MODE_LOCAL,
            "TEMPLATE-AUDIT": TXT_IDENTITY_TEMPLATE_HUB_MODE_AUDIT,
            "TEMPLATE-SYNC": TXT_IDENTITY_TEMPLATE_HUB_MODE_SYNC,
            "DETACH-PENDING": TXT_IDENTITY_TEMPLATE_HUB_MODE_DETACH_PENDING,
            "ERROR": TXT_IDENTITY_TEMPLATE_HUB_MODE_ERROR,
        }.get(hub_mode, hub_mode)
        drift_color = {
            "LOCAL": en_color.BRIGHT_BLACK,
            "IN SYNC": en_color.GREEN,
            "DRIFT": en_color.YELLOW,
            "UNKNOWN": en_color.BRIGHT_BLACK,
        }.get(hub_drift, en_color.YELLOW)
        self.menu.extend([
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_HUB_MODE,
                enabled=False,
                atRight=text_color(mode_label, color=mode_color),
            ),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_HUB_PROFILE,
                enabled=False,
                atRight=(
                    TXT_IDENTITY_TEMPLATE_HUB_PROFILE_VALUE.format(
                        profile=hub_profile,
                        revision=hub_revision,
                    )
                    if hub_profile
                    else TXT_IDENTITY_TEMPLATE_HUB_NONE
                ),
            ),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_HUB_DRIFT,
                enabled=False,
                atRight=text_color(hub_drift, color=drift_color),
            ),
        ])
        if hub_error:
            self.menu.append(
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_HUB_ERROR,
                    enabled=False,
                    atRight=hub_error,
                )
            )

        if hub_mode == "TEMPLATE-SYNC":
            self.menu.extend([
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_HUB_PREVIEW,
                    "hub-plan",
                    self.previewHub,
                ),
                c_menu_item(
                    text_color(
                        TXT_IDENTITY_TEMPLATE_HUB_APPLY,
                        color=en_color.BRIGHT_YELLOW,
                    ),
                    "hub-apply",
                    self.applyHub,
                ),
            ])

        if (
            hub_profile
            and hub_mode in {"TEMPLATE-AUDIT", "TEMPLATE-SYNC"}
        ):
            self.menu.append(
                c_menu_item(
                    text_color(
                        TXT_IDENTITY_TEMPLATE_HUB_DETACH,
                        color=en_color.YELLOW,
                    ),
                    "hub-detach",
                    self.detachHubProfile,
                )
            )
        elif hub_mode == "DETACH-PENDING":
            self.menu.append(
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_HUB_DETACH_PENDING,
                    enabled=False,
                )
            )

        self.menu.append(c_menu_title_label(TXT_IDENTITY_TEMPLATE_ACTIONS))
        if exported is not None:
            self.menu.extend([
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_SHOW_JSON,
                    "json",
                    self.showJson,
                    data=exported,
                ),
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_EXPORT_SAVE,
                    "save",
                    self.saveCurrent,
                    data=exported,
                ),
            ])

        self.menu.append(
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_IMPORT_FILE,
                "import",
                self.importFile,
            )
        )
        if stored is not None:
            self.menu.extend([
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_SHOW_STORED,
                    "stored-json",
                    self.showStored,
                    data=stored,
                ),
                c_menu_item(
                    TXT_IDENTITY_TEMPLATE_PREVIEW_STORED,
                    "plan",
                    self.previewStored,
                ),
                c_menu_item(
                    text_color(
                        TXT_IDENTITY_TEMPLATE_APPLY_STORED,
                        color=en_color.YELLOW,
                    ),
                    "apply",
                    self.applyStored,
                ),
            ])
        elif stored_error:
            self.menu.append(
                c_menu_item(
                    text_color(
                        TXT_IDENTITY_TEMPLATE_STORED_INVALID.format(
                            error=stored_error
                        ),
                        color=en_color.BRIGHT_RED,
                    ),
                    enabled=False,
                )
            )

    def previewHub(self, selItem: c_menu_item):
        del selItem
        try:
            report, _, assignment = self._plan_hub()
        except (IdentityUserTemplateError, DesiredStateRunError) as exc:
            return TXT_IDENTITY_TEMPLATE_HUB_PLAN_ERROR.format(
                error=str(exc)
            )
        cls()
        print(
            TXT_IDENTITY_TEMPLATE_HUB_PLAN_TITLE.format(
                profile=assignment.profile_key,
                revision=assignment.revision,
            )
        )
        print()
        print(render_plan_text(report))
        anyKey()
        return None

    def applyHub(self, selItem: c_menu_item):
        del selItem
        try:
            report, registry, assignment = self._plan_hub()
        except (IdentityUserTemplateError, DesiredStateRunError) as exc:
            return TXT_IDENTITY_TEMPLATE_HUB_PLAN_ERROR.format(
                error=str(exc)
            )

        if not report.plan.has_changes:
            return TXT_IDENTITY_TEMPLATE_HUB_NO_CHANGE

        cls()
        print(
            TXT_IDENTITY_TEMPLATE_HUB_PLAN_TITLE.format(
                profile=assignment.profile_key,
                revision=assignment.revision,
            )
        )
        print()
        print(render_plan_text(report))
        print()
        if not confirm(
            TXT_IDENTITY_TEMPLATE_HUB_APPLY_CONFIRM.format(
                user=self._user(),
                profile=assignment.profile_key,
                revision=assignment.revision,
                count=report.changed_count,
            )
        ):
            return None

        try:
            with runtime_operation("ssh.identity-template.hub-apply"):
                result = apply_plan(
                    report,
                    registry=registry,
                    policy=ApplyPolicy(
                        allow_guarded=True,
                        allow_destructive=False,
                    ),
                )
        except DesiredStateRunError as exc:
            return TXT_IDENTITY_TEMPLATE_HUB_APPLY_ERROR.format(
                error=str(exc)
            )

        try:
            self._mData.selectedUser.refresh()
        except Exception:
            pass
        return TXT_IDENTITY_TEMPLATE_HUB_APPLIED.format(
            run_id=result.run_id,
            revision=assignment.revision,
        )

    def detachHubProfile(self, selItem: c_menu_item):
        del selItem
        username = self._user()
        if not confirm(
            TXT_IDENTITY_TEMPLATE_HUB_DETACH_CONFIRM.format(user=username)
        ):
            return None
        try:
            request_managed_profile_detach(username)
        except ManagedUserProfileCacheError as exc:
            return TXT_IDENTITY_TEMPLATE_HUB_DETACH_ERROR.format(
                error=type(exc).__name__
            )
        return TXT_IDENTITY_TEMPLATE_HUB_DETACH_QUEUED

    def showJson(self, selItem: c_menu_item):
        exported = getattr(selItem, "data", None)
        if exported is None:
            return TXT_IDENTITY_TEMPLATE_UNAVAILABLE
        cls()
        print(TXT_IDENTITY_TEMPLATE_JSON_TITLE)
        print()
        print(exported.to_json(), end="")
        anyKey()
        return None

    def showStored(self, selItem: c_menu_item):
        raw = getattr(selItem, "data", None)
        if raw is None:
            return TXT_IDENTITY_TEMPLATE_STORED_MISSING
        import json
        cls()
        print(TXT_IDENTITY_TEMPLATE_STORED_JSON_TITLE)
        print()
        print(json.dumps(raw, indent=2, sort_keys=True, ensure_ascii=False))
        anyKey()
        return None

    def saveCurrent(self, selItem: c_menu_item):
        exported = getattr(selItem, "data", None)
        if exported is None:
            return TXT_IDENTITY_TEMPLATE_UNAVAILABLE
        path = self._stored_path()
        if path.exists() and not confirm(
            TXT_IDENTITY_TEMPLATE_OVERWRITE_CONFIRM.format(path=path)
        ):
            return None
        try:
            saved = save_user_template(exported, path=path)
        except IdentityUserTemplateError as exc:
            return TXT_IDENTITY_TEMPLATE_SAVE_ERROR.format(
                error=type(exc).__name__
            )
        return TXT_IDENTITY_TEMPLATE_SAVED.format(path=saved)

    def importFile(self, selItem: c_menu_item):
        del selItem
        start = self._stored_path().parent
        if not start.is_dir():
            start = Path("/etc") if Path("/etc").is_dir() else Path("/")
        selected = selectFile(
            str(start),
            message=TXT_IDENTITY_TEMPLATE_IMPORT_PICK,
            minMenuWidth=self.minMenuWidth,
            filterList=r"\.json$",
        )
        if selected is None:
            return None
        try:
            raw = load_user_template(Path(selected))
            imported_user = template_username(raw)
        except IdentityUserTemplateError as exc:
            return TXT_IDENTITY_TEMPLATE_IMPORT_ERROR.format(
                error=type(exc).__name__
            )
        if imported_user != self._user():
            return TXT_IDENTITY_TEMPLATE_USER_MISMATCH.format(
                template=imported_user,
                selected=self._user(),
            )

        target = self._stored_path()
        if target.exists() and not confirm(
            TXT_IDENTITY_TEMPLATE_OVERWRITE_CONFIRM.format(path=target)
        ):
            return None
        try:
            saved = save_user_template_document(raw, path=target)
        except IdentityUserTemplateError as exc:
            return TXT_IDENTITY_TEMPLATE_IMPORT_ERROR.format(
                error=type(exc).__name__
            )
        return TXT_IDENTITY_TEMPLATE_IMPORTED.format(path=saved)

    def previewStored(self, selItem: c_menu_item):
        del selItem
        try:
            report, _ = self._plan_stored()
        except (IdentityUserTemplateError, DesiredStateRunError) as exc:
            return TXT_IDENTITY_TEMPLATE_PLAN_ERROR.format(
                error=str(exc)
            )
        cls()
        print(TXT_IDENTITY_TEMPLATE_PLAN_TITLE)
        print()
        print(render_plan_text(report))
        anyKey()
        return None

    def applyStored(self, selItem: c_menu_item):
        del selItem
        try:
            report, registry = self._plan_stored()
        except (IdentityUserTemplateError, DesiredStateRunError) as exc:
            return TXT_IDENTITY_TEMPLATE_PLAN_ERROR.format(
                error=str(exc)
            )

        if not report.plan.has_changes:
            return TXT_IDENTITY_TEMPLATE_NO_CHANGE

        cls()
        print(TXT_IDENTITY_TEMPLATE_PLAN_TITLE)
        print()
        print(render_plan_text(report))
        print()
        if not confirm(
            TXT_IDENTITY_TEMPLATE_APPLY_CONFIRM.format(
                user=self._user(),
                count=report.changed_count,
            )
        ):
            return None

        try:
            with runtime_operation("ssh.identity-template.apply"):
                result = apply_plan(
                    report,
                    registry=registry,
                    policy=ApplyPolicy(
                        allow_guarded=True,
                        allow_destructive=False,
                    ),
                )
        except DesiredStateRunError as exc:
            return TXT_IDENTITY_TEMPLATE_APPLY_ERROR.format(
                error=str(exc)
            )

        try:
            self._mData.selectedUser.refresh()
        except Exception:
            pass
        return TXT_IDENTITY_TEMPLATE_APPLIED.format(
            run_id=result.run_id,
        )
