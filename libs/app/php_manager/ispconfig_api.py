"""Read the documented ISPConfig JSON API with a server-local account."""

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, OpenerDirector, Request, build_opener

from libs.JBLibs.managed_fs import ManagedFsError, snapshot_managed_path

from .ispconfig_form import RegistrationForm
from .ispconfig_registration import _normalise_field


_CONFIG = Path("/etc/jb_sys_apps/ispconfig-api.json")
_MAX_RESPONSE = 256 * 1024


class ISPConfigApiError(ValueError):
    """Report a safe status without the endpoint credentials or remote reply."""


@dataclass(frozen=True)
class ApiReview:
    state: str
    registration_id: int | None = None
    differences: tuple[str, ...] = ()


@dataclass(frozen=True)
class _ApiSettings:
    endpoint: str
    username: str
    password: str
    ca_file: str | None


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ISPConfigApiError("api_redirect_refused")


def _settings() -> _ApiSettings:
    try:
        snapshot = snapshot_managed_path(_CONFIG, max_file_bytes=8192)
        if snapshot.kind == "missing":
            raise ISPConfigApiError("api_not_configured")
        if snapshot.kind != "file" or snapshot.uid != 0 or snapshot.mode != 0o600:
            raise ISPConfigApiError("api_config_permissions")
        data = json.loads(snapshot.data)
        if (not isinstance(data, dict) or set(data) - {"endpoint", "username", "password", "ca_file"}
                or any(not isinstance(data.get(key), str) or not data[key]
                       for key in ("endpoint", "username", "password"))):
            raise ISPConfigApiError("api_config_invalid")
        endpoint = urlsplit(data["endpoint"])
        ca = data.get("ca_file")
        if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None
                or endpoint.password is not None or endpoint.query or endpoint.fragment
                or not endpoint.path.endswith("/remote/json.php")
                or (ca is not None and (not isinstance(ca, str) or not Path(ca).is_absolute()))):
            raise ISPConfigApiError("api_config_invalid")
        return _ApiSettings(data["endpoint"], data["username"], data["password"], ca)
    except ISPConfigApiError:
        raise
    except (ManagedFsError, OSError, UnicodeError, ValueError) as error:
        raise ISPConfigApiError("api_config_invalid") from error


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
    except HTTPError as error:
        raise ISPConfigApiError(f"api_http_{error.code}") from error
    except (URLError, OSError, UnicodeError, ValueError) as error:
        raise ISPConfigApiError("api_unavailable_or_untrusted") from error
    if not isinstance(reply, dict):
        raise ISPConfigApiError("api_response_invalid")
    if reply.get("code") != "ok":
        code = reply.get("code")
        raise ISPConfigApiError("api_permission_denied" if code == "permission_denied" else "api_call_refused")
    return reply.get("response")


def review_api(form: RegistrationForm) -> ApiReview:
    """Compare the verified local FPM endpoint with global PHP versions the API can read."""
    fields = form.fields
    if fields.server_id is None or fields.php_fpm_init_script is None or fields.php_cli_binary is None:
        raise ISPConfigApiError("api_target_unverified")
    if fields.client_id not in (0, None):
        return ApiReview("api_global_registrations_only")
    settings = _settings()
    try:
        tls = ssl.create_default_context(cafile=settings.ca_file)
    except OSError as error:
        raise ISPConfigApiError("api_ca_unavailable") from error
    opener = build_opener(HTTPSHandler(context=tls), _NoRedirect())
    session = _call(opener, settings.endpoint, "login", {"username": settings.username, "password": settings.password})
    if not isinstance(session, str) or not session:
        raise ISPConfigApiError("api_session_invalid")
    try:
        response = _call(opener, settings.endpoint, "server_get_php_versions", {
            "session_id": session, "server_id": fields.server_id, "php": "php-fpm", "get_full_data": True,
        })
    finally:
        try:
            _call(opener, settings.endpoint, "logout", {"session_id": session})
        except ISPConfigApiError:
            pass
    if not isinstance(response, list) or not all(isinstance(row, dict) for row in response):
        raise ISPConfigApiError("api_response_invalid")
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
