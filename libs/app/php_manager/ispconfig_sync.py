"""Owned Additional PHP Versions. Never infer ownership from a name or matching path."""

from dataclasses import asdict, dataclass, field, replace
import json
from pathlib import Path
import re
import secrets
import time
from typing import Literal

from libs.JBLibs.managed_fs import (
    ManagedFsError, ManagedPathSnapshot, ensure_managed_file, restore_managed_path, snapshot_managed_path,
)
from libs.app.runtime_lock import touch_runtime_operation

from .discovery import discover_php
from .installation_usage import InstallationUsage, read_installation_usage
from .ispconfig_addon import STATE, extension_installed
from .ispconfig_api import ApiSettings, ISPConfigApiError, _records, _remote, _settings
from .ispconfig_form import RegistrationFields, RegistrationForm, registration_form
from .ispconfig_inventory import Website, read_ispconfig_inventory
from .ispconfig_registration import _unit
from .managed_install import managed_slot_lock
from .managed_inventory import ManagedPhp, read_managed_builds
from .managed_jailkit import section_name


@dataclass(frozen=True)
class RegistrationChange:
    build: ManagedPhp
    action: Literal["add", "update", "delete", "adopt"]
    proposal: RegistrationForm
    previous: RegistrationFields | None
    revision: str | None
    settings: ApiSettings = field(repr=False)
    websites: tuple[Website, ...] = ()

    @property
    def changes(self) -> tuple[tuple[str, str, str], ...]:
        old = asdict(self.previous) if self.previous else {}
        new = {} if self.action == "delete" else asdict(self.proposal.fields)
        return tuple((key, str(old.get(key, "—")), str(new.get(key, "—")))
                     for key in sorted(old.keys() | new.keys()) if old.get(key) != new.get(key))


def current_usage(series: str) -> InstallationUsage:
    panel = read_ispconfig_inventory()
    if panel is not None:
        for usage in read_installation_usage(discover_php(), panel):
            if usage.installation.managed and usage.installation.series == series:
                return usage
    raise ISPConfigApiError("api_target_unverified")


def _owner_file(build: ManagedPhp) -> Path:
    return STATE / (build.series + ".json")


def locally_owned(form: RegistrationForm, series: str) -> bool:
    """Display hint only. Apply also checks the live revision and active installation."""
    if not form.instance or not form.record_id or not re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,2}", series):
        return False
    try:
        snap = snapshot_managed_path(STATE / (series + ".json"), max_file_bytes=1024)
        revision = _revision(json.loads(snap.data))
        return (snap.uid == 0 and snap.mode == 0o600
                and snap.data == _receipt(form, form.record_id, revision))
    except (OSError, ValueError, ManagedFsError, AttributeError):
        return False


def _fields(form: RegistrationForm) -> dict[str, object]:
    return {key: "" if value is None else value for key, value in asdict(form.fields).items()}


def _receipt(form: RegistrationForm, record_id: int, revision: str) -> bytes:
    return (json.dumps({"host": form.host, "instance": form.instance, "server": form.fields.server_id,
                        "id": record_id, "revision": revision}, sort_keys=True) + "\n").encode()


def _revision(row: dict[str, object]) -> str:
    value = row.get("revision")
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ISPConfigApiError("api_response_invalid")
    return value


def _match(form: RegistrationForm, settings: ApiSettings) -> dict[str, object] | None:
    return _match_records(form, _records(_remote(settings, "sysapps_php_list")))


def _match_records(form: RegistrationForm, records: list[dict[str, object]]) -> dict[str, object] | None:
    fields = _fields(form)
    matches = []
    for row in records:
        if str(row.get("server_id")) != str(fields["server_id"]):
            raise ISPConfigApiError("api_target_unverified")
        if (str(row.get("server_php_id")) == str(form.record_id or 0)
                or _unit(str(row.get("php_fpm_init_script"))) == fields["php_fpm_init_script"]
                or any(str(row.get(k, "")).rstrip("/").casefold() == str(fields[k]).casefold()
                       for k in ("name", "php_cli_binary", "php_jk_section", "php_fpm_pool_dir", "php_fpm_socket_dir"))):
            matches.append(row)
    if len(matches) > 1:
        raise ISPConfigApiError("api_conflict")
    return matches[0] if matches else None


def _verify_fields(
    form: RegistrationForm, row: dict[str, object], record_id: int, *, local_catalog: bool = False,
) -> None:
    """The panel stores unused CGI fields as SQL NULL. A missing key is never evidence."""
    if str(row.get("server_php_id")) != str(record_id):
        raise ISPConfigApiError("api_conflict")
    for key, expected in _fields(form).items():
        if key not in row:
            raise ISPConfigApiError("api_conflict")
        value = row[key]
        if key in ("php_fastcgi_binary", "php_fastcgi_ini_dir") and expected == "":
            # mariadb --batch emits NULL as text. JSON carries an explicit null.
            if value == ("NULL" if local_catalog else None):
                continue
        if str(value) != str(expected):
            raise ISPConfigApiError("api_conflict")


def _adoption_sites(form: RegistrationForm) -> tuple[Website, ...]:
    """Bind the preview to the actual website IDs, names, modes and activity, not just a count."""
    panel = read_ispconfig_inventory()
    if (not form.record_id or panel is None or panel.server_id != form.fields.server_id
            or form.web_count is None):
        raise ISPConfigApiError("api_target_unverified")
    sites = panel.websites_for(form.record_id)
    matches = [r for r in panel.registrations if r.record_id == form.record_id]
    if len(matches) != 1 or len(sites) != form.web_count:
        raise ISPConfigApiError("api_conflict")
    record = matches[0]
    _verify_fields(form, {
        **record.values, "server_id": record.server_id, "server_php_id": record.record_id,
        "name": record.name, "active": "y" if record.active else "n", "client_id": record.client_id,
        "sortprio": record.sort_priority, "php_jk_section": record.jailkit_section,
    }, form.record_id, local_catalog=True)
    return sites


def _state_directory() -> ManagedPathSnapshot:
    folder = snapshot_managed_path(STATE)
    if folder.kind != "directory" or folder.mode != 0o750 or folder.uid != 0:
        raise ISPConfigApiError("api_config_permissions")
    return folder


def review_registration(
    series: str, desired: RegistrationForm, *, remove: bool = False, adopt: bool = False,
) -> RegistrationChange:
    """Compare local evidence, exact remote row and the root-only receipt before showing the diff."""
    if adopt and remove:
        raise ISPConfigApiError("api_conflict")
    if not extension_installed():
        raise ISPConfigApiError("api_extension_missing")
    settings = _settings()
    build = next((b for b in read_managed_builds() if b.series == series), None)
    if build is None:
        raise ISPConfigApiError("api_target_unverified")
    actual = registration_form(current_usage(series))
    f = desired.fields
    if (not actual.instance or not actual.server or not actual.fields.php_jk_section
            or f.php_jk_section != section_name(series) or actual.differences
            or actual.state not in ("registered", "not_registered")
            or f.php_cli_binary != str(build.prefix / "bin/php")
            or f.php_fpm_init_script != build.unit.removesuffix(".service")
            or f.php_fpm_pool_dir != str(build.prefix / "etc/php-fpm.d")
            or f.php_fpm_ini_dir != str(build.prefix / "etc") or f.php_fpm_socket_dir != str(build.socket.parent)
            or not f.name.strip() or not re.fullmatch(r"[a-zA-Z0-9 ._()+-]{1,100}", f.name)
            or f.active not in ("y", "n") or f.client_id is None or f.sortprio is None):
        raise ISPConfigApiError("api_target_unverified")
    allowed = actual.with_choices(f.client_id, f.sortprio, f.php_jk_section)
    allowed = replace(allowed, fields=replace(allowed.fields, name=f.name, active=f.active))
    if allowed != desired:
        raise ISPConfigApiError("api_conflict")
    owner = snapshot_managed_path(_owner_file(build), max_file_bytes=1024)
    row = _match(desired, settings)
    if actual.record_id is None:
        if adopt or remove or row is not None or owner.kind != "missing" or actual.state != "not_registered":
            raise ISPConfigApiError("api_conflict")
        return RegistrationChange(build, "add", desired, None, None, settings)
    if not row:
        raise ISPConfigApiError("api_conflict")
    revision = _revision(row)
    _verify_fields(actual, row, actual.record_id)
    if adopt:
        # Never fold edits into adoption, overwrite a stale receipt or adopt a mixed CGI/FPM row.
        if (desired != actual or actual.state != "registered" or owner.kind != "missing"
                or f.php_fastcgi_binary or f.php_fastcgi_ini_dir or actual.server.id != f.server_id):
            raise ISPConfigApiError("api_conflict")
        _state_directory()
        return RegistrationChange(build, "adopt", actual, actual.fields, revision, settings, _adoption_sites(actual))
    verify_owner(actual, owner, revision)
    if actual.web_count != 0:
        raise ISPConfigApiError("api_in_use")
    return RegistrationChange(build, "delete" if remove else "update", actual if remove else desired,
                              actual.fields, revision, settings)


def verify_owner(actual: RegistrationForm, owner: ManagedPathSnapshot, revision: str) -> None:
    if actual.record_id is None:
        raise ISPConfigApiError("api_target_unverified")
    if owner.kind != "file" or owner.mode != 0o600 or owner.uid != 0:
        raise ISPConfigApiError("api_foreign")
    if owner.data != _receipt(actual, actual.record_id, revision):
        raise ISPConfigApiError("api_conflict")


def submit_approved(settings: ApiSettings, approved: dict[str, object]) -> dict[str, object]:
    """One local nonce transport for registration and website operations under managed_slot_lock."""
    nonce = secrets.token_hex(24)
    approved = {**approved, "nonce": nonce, "expires": int(time.time()) + 45}
    folder = _state_directory()
    path = STATE / "request.json"
    if snapshot_managed_path(path).kind != "missing":
        raise ISPConfigApiError("api_approval_busy")
    try:
        ensure_managed_file(path, json.dumps(approved).encode(), uid=0, gid=folder.gid, mode=0o640)
        result = _remote(settings, "sysapps_php_apply", nonce=nonce)
    finally:
        restore_managed_path(ManagedPathSnapshot(path, "missing"))
    if not isinstance(result, dict) or result.get("instance") != approved["instance"]:
        raise ISPConfigApiError("api_response_invalid")
    return result


def _submit(change: RegistrationChange) -> tuple[int, str | None]:
    """The API receives only a short-lived reference to the locally approved exact change."""
    if change.action not in ("add", "update", "delete"):
        raise ISPConfigApiError("api_conflict")
    form = change.proposal
    approved = {"host": form.host, "server": form.fields.server_id, "instance": form.instance,
                "series": change.build.series, "record_id": form.record_id or 0,
                "action": change.action, "revision": change.revision, "fields": _fields(form)}
    result = submit_approved(change.settings, approved)
    record_id = result.get("id")
    if type(record_id) is not int or record_id < 1 or (form.record_id and record_id != form.record_id):
        raise ISPConfigApiError("api_registration_identity_differs")
    return record_id, None if change.action == "delete" else _revision(result)


def _adopt_local(change: RegistrationChange) -> int:
    """Create only the local receipt under the slot lock. No request or remote write."""
    form = change.proposal
    if not form.record_id or not change.revision or change.action != "adopt":
        raise ISPConfigApiError("api_conflict")
    path = _owner_file(change.build)
    before = snapshot_managed_path(path, max_file_bytes=1024)
    if before.kind != "missing" or snapshot_managed_path(STATE / "request.json").kind != "missing":
        raise ISPConfigApiError("api_conflict")
    payload = _receipt(form, form.record_id, change.revision)
    try:
        ensure_managed_file(path, payload, mode=0o600, uid=0, gid=0)
        touch_runtime_operation()
        row = _match(form, change.settings)
        saved = snapshot_managed_path(path, max_file_bytes=1024)
        if (saved.kind != "file" or saved.uid != 0 or saved.gid != 0 or saved.mode != 0o600
                or saved.data != payload or not row or _revision(row) != change.revision
                or _adoption_sites(form) != change.websites):
            raise ISPConfigApiError("api_conflict")
        _verify_fields(form, row, form.record_id)
    except (Exception, KeyboardInterrupt):
        # A concurrent replacement must never be removed as our own.
        if snapshot_managed_path(path, max_file_bytes=1024).data == payload:
            restore_managed_path(before)
        raise
    return form.record_id


def apply_registration(change: RegistrationChange) -> int:
    """Require the same reviewed plan under lock. Never retry a write after an uncertain response."""
    form = change.proposal
    with managed_slot_lock(change.build):
        fresh = review_registration(change.build.series, form, remove=change.action == "delete",
                                    adopt=change.action == "adopt")
        if fresh != change:
            raise ISPConfigApiError("api_conflict")
        touch_runtime_operation()
        if fresh.action == "adopt":
            return _adopt_local(fresh)
        if not fresh.changes:
            raise ISPConfigApiError("api_conflict")
        try:
            record_id, revision = _submit(fresh)
            owner = _owner_file(fresh.build)
            if revision is not None:
                ensure_managed_file(owner, _receipt(form, record_id, revision), mode=0o600, uid=0, gid=0)
            touch_runtime_operation()
            found = _match(form, change.settings)
            if revision is None:
                if found is not None:
                    raise ISPConfigApiError("api_readback")
                restore_managed_path(ManagedPathSnapshot(owner, "missing"))
            else:
                if not found or _revision(found) != revision:
                    raise ISPConfigApiError("api_readback")
                _verify_fields(form, found, record_id)
            return record_id
        except (ManagedFsError, OSError, ISPConfigApiError) as error:
            if str(error) in ("api_conflict", "api_in_use", "api_permission_denied", "api_approval_busy",
                              "api_target_unverified", "api_approval_missing", "api_extension_missing"):
                raise
            raise ISPConfigApiError("api_readback") from error
