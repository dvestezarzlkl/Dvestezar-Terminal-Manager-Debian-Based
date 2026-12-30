"""ISPConfig JSON API transport. One local TLS policy and session lifecycle."""

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, OpenerDirector, ProxyHandler, Request, build_opener

from libs.JBLibs.managed_fs import (
    ManagedFsError, ManagedPathSnapshot, ensure_managed_file, restore_managed_path, snapshot_managed_path,
)

from .ispconfig_addon import extension_installed
from .ispconfig_form import RegistrationForm
from .ispconfig_registration import _normalise_field


_CONFIG = Path("/etc/jb_sys_apps/ispconfig-api.json")
_MAX_CONFIG = 8192
_MAX_RESPONSE = 256 * 1024


class ISPConfigApiError(ValueError):
    """Report a safe status without the endpoint credentials or remote reply."""


@dataclass(frozen=True)
class ApiReview:
    state: str
    registration_id: int | None = None
    differences: tuple[str, ...] = ()


@dataclass(frozen=True)
class ApiSettings:
    """Credentials for one server. The password is excluded from the representation."""

    endpoint: str
    username: str
    password: str = field(repr=False)
    ca_file: str | None = None

    def validate(self) -> None:
        try:
            endpoint = urlsplit(self.endpoint)
            port = endpoint.port
        except ValueError:
            raise ISPConfigApiError("api_config_invalid") from None
        if (endpoint.scheme != "https" or not endpoint.hostname or not self.endpoint.isprintable()
                or any(character.isspace() for character in self.endpoint) or "\\" in self.endpoint
                or endpoint.username is not None or endpoint.password is not None
                or "?" in self.endpoint or "#" in self.endpoint or port == 0
                or not endpoint.path.endswith("/remote/json.php")
                or not self.username or not self.username.isprintable() or not self.password
                or any(ch in self.password for ch in "\x00\r\n")
                or (self.ca_file is not None
                    and (not self.ca_file.isprintable() or not Path(self.ca_file).is_absolute()))):
            raise ISPConfigApiError("api_config_invalid")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ISPConfigApiError("api_redirect_refused")


def read_api_settings() -> ApiSettings | None:
    """Read the exact local config, including its ownership, without querying the API."""
    try:
        snapshot = snapshot_managed_path(_CONFIG, max_file_bytes=_MAX_CONFIG)
        if snapshot.kind == "missing":
            return None
        if snapshot.kind != "file" or snapshot.uid != 0 or snapshot.mode != 0o600:
            raise ISPConfigApiError("api_config_permissions")
        data = json.loads(snapshot.data)
        if (not isinstance(data, dict) or set(data) - {"endpoint", "username", "password", "ca_file"}
                or any(not isinstance(data.get(key), str) for key in ("endpoint", "username", "password"))
                or (data.get("ca_file") is not None and not isinstance(data["ca_file"], str))):
            raise ISPConfigApiError("api_config_invalid")
        settings = ApiSettings(data["endpoint"], data["username"], data["password"], data.get("ca_file"))
        settings.validate()
        return settings
    except ISPConfigApiError:
        raise
    except (ManagedFsError, OSError, UnicodeError, ValueError):
        raise ISPConfigApiError("api_config_invalid") from None


def save_api_settings(settings: ApiSettings, expected: ApiSettings | None) -> None:
    """Validate and atomically replace the local config with root-only permissions."""
    settings.validate()
    if read_api_settings() != expected:
        raise ISPConfigApiError("api_config_changed")
    try:
        payload = (json.dumps(asdict(settings), ensure_ascii=True) + "\n").encode("ascii")
        ensure_managed_file(_CONFIG, payload, mode=0o600, uid=0, gid=0, max_file_bytes=_MAX_CONFIG)
    except (OSError, ManagedFsError):
        raise ISPConfigApiError("api_config_write_failed") from None


def remove_api_settings(expected: ApiSettings) -> None:
    """Remove only the local file matching the reviewed ISPConfig credentials."""
    if read_api_settings() != expected:
        raise ISPConfigApiError("api_config_changed")
    try:
        restore_managed_path(ManagedPathSnapshot(_CONFIG, "missing"))
    except (OSError, ManagedFsError):
        raise ISPConfigApiError("api_config_write_failed") from None


def _settings() -> ApiSettings:
    settings = read_api_settings()
    if settings is None:
        raise ISPConfigApiError("api_not_configured")
    return settings


def _call(
    opener: OpenerDirector, endpoint: str, method: str, args: dict[str, object],
) -> object:
    request = Request(f"{endpoint}?{method}", data=json.dumps(args).encode("utf-8"),
                      headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener.open(request, timeout=5) as response:
            data = response.read(_MAX_RESPONSE + 1)
        if len(data) > _MAX_RESPONSE:
            raise ISPConfigApiError("api_response_invalid")
        reply = json.loads(data)
    except ISPConfigApiError:
        raise
    except HTTPError as error:
        raise ISPConfigApiError(f"api_http_{error.code}") from None
    except URLError as error:
        if isinstance(error.reason, ssl.SSLCertVerificationError):
            raise ISPConfigApiError("api_tls_verify_failed") from None
        raise ISPConfigApiError("api_unavailable_or_untrusted") from None
    except (OSError, UnicodeError, ValueError):
        raise ISPConfigApiError("api_unavailable_or_untrusted") from None
    if not isinstance(reply, dict):
        raise ISPConfigApiError("api_response_invalid")
    if reply.get("code") != "ok":
        code = reply.get("code")
        if code == "invalid_method":
            raise ISPConfigApiError("api_extension_missing")
        if code == "remote_fault" and reply.get("message") in (
            "api_permission_denied", "api_target_unverified", "api_read_failed", "api_write_failed",
            "api_conflict", "api_in_use", "api_approval_missing", "api_site_unsupported", "api_site_dependents",
        ):
            raise ISPConfigApiError(str(reply["message"]))
        if code == "permission_denied":
            raise ISPConfigApiError("api_permission_denied")
        raise ISPConfigApiError("api_login_refused" if method == "login" else "api_call_refused")
    return reply.get("response")


def _remote(settings: ApiSettings, method: str, **parameters: object) -> object:
    """Authenticate and log out, including when a remote method rejects the call."""
    try:
        tls = ssl.create_default_context(cafile=settings.ca_file)
    except (OSError, ValueError):
        raise ISPConfigApiError("api_ca_unavailable") from None
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=tls), _NoRedirect())
    session = _call(opener, settings.endpoint, "login", {"username": settings.username, "password": settings.password})
    if not isinstance(session, str) or not session:
        raise ISPConfigApiError("api_session_invalid")
    try:
        response = _call(opener, settings.endpoint, method, {"session_id": session, **parameters})
    except ISPConfigApiError:
        try:
            _call(opener, settings.endpoint, "logout", {"session_id": session})
        except ISPConfigApiError:
            pass
        raise
    _call(opener, settings.endpoint, "logout", {"session_id": session})
    return response


def _records(response: object) -> list[dict[str, object]]:
    if not isinstance(response, list) or not all(isinstance(row, dict) for row in response):
        raise ISPConfigApiError("api_response_invalid")
    return response


def _php_versions(server_id: int) -> list[dict[str, object]]:
    if type(server_id) is not int or not 1 <= server_id <= 2_147_483_647:
        raise ISPConfigApiError("api_target_unverified")
    settings = _settings()
    if extension_installed():
        try:
            return [row for row in _records(_remote(settings, "sysapps_php_list"))
                    if str(row.get("server_id")) == str(server_id)]
        except ISPConfigApiError as error:
            if str(error) not in ("api_permission_denied", "api_extension_missing"):
                raise
    return _records(_remote(settings, "server_get_php_versions", server_id=server_id,
                            php="php-fpm", get_full_data=True))


def test_api_connection(server_id: int) -> int:
    """Test TLS, login, read permission and logout without exporting any returned records."""
    return len(_php_versions(server_id))


def review_api(form: RegistrationForm) -> ApiReview:
    """Compare the verified local FPM endpoint with global PHP versions the API can read."""
    fields = form.fields
    if fields.server_id is None or fields.php_fpm_init_script is None or fields.php_cli_binary is None:
        raise ISPConfigApiError("api_target_unverified")
    if fields.client_id not in (0, None) and not extension_installed():
        return ApiReview("api_global_registrations_only")
    response = _php_versions(fields.server_id)
    endpoint_fields = {"php_fpm_init_script": fields.php_fpm_init_script, "php_cli_binary": fields.php_cli_binary}
    matches = [
        row for row in response if str(row.get("server_id")) == str(fields.server_id)
        and any(isinstance(row.get(key), str) and _normalise_field(key, row[key]) == _normalise_field(key, value)
                for key, value in endpoint_fields.items())
    ]
    if not matches:
        return ApiReview("api_global_record_absent")
    if len(matches) != 1:
        return ApiReview("api_multiple_candidates")
    row = matches[0]
    raw_id = str(row.get("server_php_id"))
    if not raw_id.isdecimal() or not 1 <= int(raw_id) <= 2_147_483_647:
        raise ISPConfigApiError("api_response_invalid")
    record_id = int(raw_id)
    if form.record_id is not None and record_id != form.record_id:
        return ApiReview("api_registration_identity_differs")
    differences = tuple(
        key for key, expected in asdict(fields).items()
        if expected is not None and (
            _normalise_field(key, row.get(key, "")) != _normalise_field(key, expected)
            if key.startswith("php_") and key != "php_jk_section" and isinstance(row.get(key), str)
            else str(row.get(key)) != str(expected)
        )
    )
    return ApiReview("api_record_differs" if differences else "api_record_matches", record_id, differences)
