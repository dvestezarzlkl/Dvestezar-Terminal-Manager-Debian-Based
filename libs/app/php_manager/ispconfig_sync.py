"""Owned Additional PHP Versions. Never infer ownership from a name or matching path."""

from dataclasses import asdict, dataclass, field, replace
import json
from pathlib import Path
import re
import secrets
import time

from libs.JBLibs.managed_fs import (
    ManagedFsError, ManagedPathSnapshot, ensure_managed_file, restore_managed_path, snapshot_managed_path,
)
from libs.app.runtime_lock import touch_runtime_operation

from .discovery import discover_php
from .installation_usage import InstallationUsage, read_installation_usage
from .ispconfig_addon import STATE, extension_installed
from .ispconfig_api import ApiSettings, ISPConfigApiError, _records, _remote, _settings
from .ispconfig_form import RegistrationFields, RegistrationForm, registration_form
from .ispconfig_inventory import read_ispconfig_inventory
from .ispconfig_registration import _unit
from .managed_install import managed_slot_lock
from .managed_inventory import ManagedPhp, read_managed_builds
from .managed_jailkit import section_name


@dataclass(frozen=True)
class RegistrationChange:
    build: ManagedPhp
    action: str
    proposal: RegistrationForm
    previous: RegistrationFields | None
    revision: str | None
    settings: ApiSettings = field(repr=False)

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
    fields = _fields(form)
    records = _records(_remote(settings, "sysapps_php_list"))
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


def _verify_fields(form: RegistrationForm, row: dict[str, object], record_id: int) -> None:
    if (str(row.get("server_php_id")) != str(record_id)
            or any(str(row.get(key)) != str(value) for key, value in _fields(form).items())):
        raise ISPConfigApiError("api_conflict")


def review_registration(series: str, desired: RegistrationForm, *, remove: bool = False) -> RegistrationChange:
    """Compare local evidence, exact remote row and the root-only receipt before showing the diff."""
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
        if remove or row is not None or owner.kind != "missing" or actual.state != "not_registered":
            raise ISPConfigApiError("api_conflict")
        return RegistrationChange(build, "add", desired, None, None, settings)
    if owner.kind != "file" or owner.mode != 0o600 or owner.uid != 0:
        raise ISPConfigApiError("api_foreign")
    if not row:
        raise ISPConfigApiError("api_conflict")
    revision = _revision(row)
    if owner.data != _receipt(actual, actual.record_id, revision):
        raise ISPConfigApiError("api_conflict")
    _verify_fields(actual, row, actual.record_id)
    if actual.web_count != 0:
        raise ISPConfigApiError("api_in_use")
    return RegistrationChange(build, "delete" if remove else "update", actual if remove else desired,
                              actual.fields, revision, settings)


def _submit(change: RegistrationChange) -> tuple[int, str | None]:
    """The API receives only a short-lived reference to the locally approved exact change."""
    form = change.proposal
    nonce = secrets.token_hex(24)
    approved = {"host": form.host, "server": form.fields.server_id, "instance": form.instance,
                "series": change.build.series, "record_id": form.record_id or 0,
                "action": change.action, "revision": change.revision, "fields": _fields(form),
                "nonce": nonce, "expires": int(time.time()) + 45}
    folder = snapshot_managed_path(STATE)
    if folder.kind != "directory" or folder.mode != 0o750 or folder.uid != 0:
        raise ISPConfigApiError("api_config_permissions")
    path = STATE / "request.json"
    if snapshot_managed_path(path).kind != "missing":
        raise ISPConfigApiError("api_approval_busy")
    try:
        ensure_managed_file(path, json.dumps(approved).encode(), uid=0, gid=folder.gid, mode=0o640)
        result = _remote(change.settings, "sysapps_php_apply", nonce=nonce)
    finally:
        restore_managed_path(ManagedPathSnapshot(path, "missing"))
    if not isinstance(result, dict) or result.get("instance") != form.instance:
        raise ISPConfigApiError("api_response_invalid")
    record_id = result.get("id")
    if type(record_id) is not int or record_id < 1 or (form.record_id and record_id != form.record_id):
        raise ISPConfigApiError("api_registration_identity_differs")
    return record_id, None if change.action == "delete" else _revision(result)


def apply_registration(change: RegistrationChange) -> int:
    """Require the same reviewed plan under lock. Never retry a write after an uncertain response."""
    form = change.proposal
    with managed_slot_lock(change.build):
        fresh = review_registration(change.build.series, form, remove=change.action == "delete")
        if fresh != change or not fresh.changes:
            raise ISPConfigApiError("api_conflict")
        touch_runtime_operation()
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
