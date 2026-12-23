"""Per-user SSH access policy with independent password and public-key axes.

Desired state is separate from live sshd configuration. Shared network-list
changes only alter desired resolution; live sshd changes require explicit Apply.

The runtime backend is provided by JBLibs.sshd_config:
- active sshd_config.d Include -> dedicated modular drop-in,
- no active Include -> clearly marked managed block in main sshd_config.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import pwd
import shlex
import shutil
import subprocess
import tempfile
import time
from typing import Callable, Mapping
from uuid import uuid4

from libs.JBLibs import sshd_config as sshd_cfg
from libs.JBLibs.ssh_security import authorized_key_count, effective_sudo, password_state, totp_state
from libs.JBLibs.session_ack import clear_pending_ack, create_pending_ack
from libs.JBLibs.systemUserManager import sshMng
from libs.app.network_lists import (
    NetworkListError,
    load as load_network_lists,
    normalize_name,
    normalize_network,
)
from libs.app.runtime_lock import touch_runtime_operation
from .totp_manager import (
    legacy_password_totp_required,
    password_user_enabled,
    user_enabled as totp_user_enabled,
)


MODE_INHERIT = "inherit"
MODE_OFF = "off"
MODE_ANY = "any"
MODE_CIDR = "cidr"
VALID_MODES = {MODE_INHERIT, MODE_OFF, MODE_ANY, MODE_CIDR}

AXIS_PASSWORD = "password"
AXIS_PUBLIC_KEY = "public_key"
VALID_AXES = {AXIS_PASSWORD, AXIS_PUBLIC_KEY}

POLICY_VERSION = 3
MANAGED_PREFIX = "00-jb-sys-apps-user-"
LEGACY_V1_PREFIX = "02-jb-sys-apps-user-"


class UserAccessPolicyError(RuntimeError):
    pass


@dataclass(frozen=True)
class AccessAxisPolicy:
    mode: str = MODE_INHERIT
    source_lists: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class UserAccessPolicy:
    password: AccessAxisPolicy = field(default_factory=AccessAxisPolicy)
    public_key: AccessAxisPolicy = field(default_factory=AccessAxisPolicy)
    password_totp: bool = False


@dataclass(frozen=True)
class UserAccessPolicyPaths:
    desired_dir: Path = Path("/etc/jb_sys_apps/ssh_user_access")
    legacy_desired_dir: Path = Path("/etc/jb_sys_apps/ssh_user_password")
    sshd_main: Path = Path("/etc/ssh/sshd_config")
    sshd_dir: Path = Path("/etc/ssh/sshd_config.d")
    backups: Path = Path("/var/backups/jb_sys_apps/ssh-user-access")
    pending_ack: Path = Path("/run/jb_sys_apps/ssh/pending_ack.json")


@dataclass(frozen=True)
class ApplyResult:
    status: str
    backup: str = ""
    backend: str = ""


Runner = Callable[..., subprocess.CompletedProcess[str]]
Acknowledge = Callable[[str, float], bool]


def _validate_username(username: str) -> str:
    name = str(username or "").strip()
    if not name or name == "root":
        raise UserAccessPolicyError(
            "Per-user SSH access policy is not available for root."
        )
    try:
        pwd.getpwnam(name)
    except KeyError as exc:
        raise UserAccessPolicyError(f"System user does not exist: {name}") from exc
    return name


def requires_ack_for_local_apply(username: str) -> bool:
    """Keep fresh-session confirmation for privileged or unverified targets."""
    try:
        account = pwd.getpwnam(username)
    except (KeyError, OSError):
        return True
    return account.pw_uid == 0 or effective_sudo(username) is not False


def _shared_paths(paths: UserAccessPolicyPaths) -> sshd_cfg.SshdConfigPaths:
    return sshd_cfg.SshdConfigPaths(
        main=paths.sshd_main,
        dropin_dir=paths.sshd_dir,
    )


def desired_path(
    username: str,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
) -> Path:
    return paths.desired_dir / f"{_validate_username(username)}.json"


def legacy_desired_path(
    username: str,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
) -> Path:
    return paths.legacy_desired_dir / f"{_validate_username(username)}.json"


def managed_dropin_name(username: str) -> str:
    return f"{MANAGED_PREFIX}{_validate_username(username)}.conf"


def managed_dropin_path(
    username: str,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
) -> Path:
    return paths.sshd_dir / managed_dropin_name(username)


def legacy_v1_dropin_path(
    username: str,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
) -> Path:
    return paths.sshd_dir / f"{LEGACY_V1_PREFIX}{_validate_username(username)}.conf"


def legacy_password_dropin_path(
    username: str,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
) -> Path:
    name = _validate_username(username)
    return paths.sshd_dir / f"{sshMng.SSHD_USER_PREFIX}{name}.conf"


def policy_id(username: str) -> str:
    return f"user-access:{_validate_username(username)}"


def _atomic_write(path: Path, content: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise UserAccessPolicyError(f"Unsafe directory: {path.parent}")
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise UserAccessPolicyError(f"Unsafe file: {path}")
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + ".",
        suffix=".tmp",
        dir=path.parent,
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, mode)
    finally:
        if tmp.exists():
            tmp.unlink()


def _normalize_axis(axis: AccessAxisPolicy) -> AccessAxisPolicy:
    mode = str(axis.mode or "").strip().lower()
    if mode not in VALID_MODES:
        raise UserAccessPolicyError(f"Unsupported SSH access mode: {axis.mode}")

    refs: list[str] = []
    seen_refs: set[str] = set()
    direct: list[str] = []
    seen_direct: set[str] = set()
    try:
        for raw in axis.source_lists:
            name = normalize_name(raw)
            if name not in seen_refs:
                seen_refs.add(name)
                refs.append(name)
        for raw in axis.sources:
            network = normalize_network(raw)
            if network not in seen_direct:
                seen_direct.add(network)
                direct.append(network)
    except NetworkListError as exc:
        raise UserAccessPolicyError(str(exc)) from exc

    return AccessAxisPolicy(mode, tuple(refs), tuple(direct))


def normalize_policy(policy: UserAccessPolicy) -> UserAccessPolicy:
    return UserAccessPolicy(
        password=_normalize_axis(policy.password),
        public_key=_normalize_axis(policy.public_key),
        password_totp=bool(policy.password_totp),
    )


def resolve_axis_sources(axis: AccessAxisPolicy) -> tuple[str, ...]:
    normalized = _normalize_axis(axis)
    try:
        resolved = load_network_lists().resolve(
            normalized.source_lists,
            normalized.sources,
        )
    except NetworkListError as exc:
        raise UserAccessPolicyError(str(exc)) from exc

    for value in resolved:
        network = ip_network(value, strict=False)
        if network.prefixlen == 0:
            raise UserAccessPolicyError(
                "A /0 source is not allowed; use ANY for unrestricted access."
            )
    if normalized.mode == MODE_CIDR and not resolved:
        raise UserAccessPolicyError(
            "CIDR mode requires at least one resolved source."
        )
    return resolved


def _axis_from_json(value: object, label: str) -> AccessAxisPolicy:
    if not isinstance(value, dict):
        raise UserAccessPolicyError(f"Invalid {label} access policy.")
    refs = value.get("source_lists", [])
    direct = value.get("sources", [])
    if not isinstance(refs, list) or not all(isinstance(v, str) for v in refs):
        raise UserAccessPolicyError(f"Invalid {label} source-list references.")
    if not isinstance(direct, list) or not all(isinstance(v, str) for v in direct):
        raise UserAccessPolicyError(f"Invalid {label} direct sources.")
    return _normalize_axis(
        AccessAxisPolicy(
            str(value.get("mode", MODE_INHERIT)),
            tuple(refs),
            tuple(direct),
        )
    )


def _legacy_v1_desired(
    username: str,
    paths: UserAccessPolicyPaths,
) -> UserAccessPolicy | None:
    path = legacy_desired_path(username, paths)
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file():
        raise UserAccessPolicyError(f"Unsafe legacy desired policy path: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise UserAccessPolicyError(
            "Cannot read legacy per-user password policy."
        ) from exc
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise UserAccessPolicyError(
            "Unsupported legacy per-user password policy format."
        )
    if raw.get("username") != username:
        raise UserAccessPolicyError("Legacy per-user policy username mismatch.")

    mode = str(raw.get("mode", "inherit")).strip().lower()
    refs = raw.get("source_lists", [])
    direct = raw.get("sources", [])
    if not isinstance(refs, list) or not all(isinstance(v, str) for v in refs):
        raise UserAccessPolicyError("Invalid legacy source-list references.")
    if not isinstance(direct, list) or not all(isinstance(v, str) for v in direct):
        raise UserAccessPolicyError("Invalid legacy direct sources.")

    if mode == "inherit":
        return UserAccessPolicy()
    if mode == "disabled":
        return normalize_policy(
            UserAccessPolicy(
                password=AccessAxisPolicy(MODE_OFF),
                public_key=AccessAxisPolicy(MODE_ANY),
            )
        )
    if mode == "sources":
        return normalize_policy(
            UserAccessPolicy(
                password=AccessAxisPolicy(
                    MODE_CIDR,
                    tuple(refs),
                    tuple(direct),
                ),
                public_key=AccessAxisPolicy(MODE_ANY),
            )
        )
    raise UserAccessPolicyError(f"Unsupported legacy password mode: {mode}")


def _legacy_live_policy(
    username: str,
    paths: UserAccessPolicyPaths,
) -> UserAccessPolicy | None:
    old_v1 = legacy_v1_dropin_path(username, paths)
    old_90 = legacy_password_dropin_path(username, paths)

    if old_v1.exists():
        if old_v1.is_symlink() or not old_v1.is_file():
            raise UserAccessPolicyError(f"Unsafe legacy SSHD path: {old_v1}")
        try:
            content = old_v1.read_text(encoding="utf-8")
        except OSError as exc:
            raise UserAccessPolicyError(
                f"Cannot read legacy SSHD policy: {old_v1}"
            ) from exc
        match_prefix = f"Match User {username} Address "
        for raw in content.splitlines():
            line = raw.strip()
            if line.startswith(match_prefix):
                expression = line[len(match_prefix):].strip()
                direct = tuple(
                    item.strip()
                    for item in expression.split(",")
                    if item.strip()
                )
                return normalize_policy(
                    UserAccessPolicy(
                        password=AccessAxisPolicy(
                            MODE_CIDR,
                            (),
                            direct,
                        ),
                        public_key=AccessAxisPolicy(MODE_ANY),
                    )
                )
        if "PasswordAuthentication no" in content:
            return normalize_policy(
                UserAccessPolicy(
                    password=AccessAxisPolicy(MODE_OFF),
                    public_key=AccessAxisPolicy(MODE_ANY),
                )
            )

    if old_90.exists():
        if old_90.is_symlink() or not old_90.is_file():
            raise UserAccessPolicyError(f"Unsafe legacy SSHD path: {old_90}")
        try:
            content = old_90.read_text(encoding="utf-8")
        except OSError as exc:
            raise UserAccessPolicyError(
                f"Cannot read legacy SSHD policy: {old_90}"
            ) from exc
        if "PasswordAuthentication no" in content:
            return normalize_policy(
                UserAccessPolicy(
                    password=AccessAxisPolicy(MODE_OFF),
                    public_key=AccessAxisPolicy(MODE_ANY),
                )
            )
    return None


def load_policy(
    username: str,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
) -> UserAccessPolicy:
    name = _validate_username(username)
    path = desired_path(name, paths)
    if not path.exists():
        legacy_desired = _legacy_v1_desired(name, paths)
        if legacy_desired is not None:
            return legacy_desired
        legacy_live = _legacy_live_policy(name, paths)
        return legacy_live if legacy_live is not None else UserAccessPolicy()

    if path.is_symlink() or not path.is_file():
        raise UserAccessPolicyError(f"Unsafe desired policy path: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise UserAccessPolicyError("Cannot read per-user SSH access policy.") from exc
    if not isinstance(raw, dict) or raw.get("version") not in {2, POLICY_VERSION}:
        raise UserAccessPolicyError("Unsupported per-user SSH access policy format.")
    if raw.get("username") != name:
        raise UserAccessPolicyError("Per-user SSH access policy username mismatch.")

    return normalize_policy(
        UserAccessPolicy(
            password=_axis_from_json(raw.get("password"), "password"),
            public_key=_axis_from_json(raw.get("public_key"), "public-key"),
            password_totp=(
                bool(raw.get("password_totp", False))
                if raw.get("version") == POLICY_VERSION
                else False
            ),
        )
    )


def save_policy(
    username: str,
    policy: UserAccessPolicy,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
) -> None:
    name = _validate_username(username)
    from libs.app.user_access_profiles import terminal_restricted
    if terminal_restricted(name):
        raise UserAccessPolicyError("SMB-only profile prohibits terminal access changes.")
    normalized = normalize_policy(policy)
    path = desired_path(name, paths)
    payload = json.dumps(
        {
            "version": POLICY_VERSION,
            "username": name,
            "password": {
                "mode": normalized.password.mode,
                "source_lists": list(normalized.password.source_lists),
                "sources": list(normalized.password.sources),
            },
            "public_key": {
                "mode": normalized.public_key.mode,
                "source_lists": list(normalized.public_key.source_lists),
                "sources": list(normalized.public_key.sources),
            },
            "password_totp": normalized.password_totp,
        },
        indent=2,
        sort_keys=True,
    ) + "\n"
    _atomic_write(path, payload, 0o600)

    legacy = legacy_desired_path(name, paths)
    if legacy.exists():
        if legacy.is_symlink() or not legacy.is_file():
            raise UserAccessPolicyError(
                f"Unsafe legacy desired policy path: {legacy}"
            )
        legacy.unlink()


def validate_desired(
    username: str,
    policy: UserAccessPolicy,
) -> UserAccessPolicy:
    name = _validate_username(username)
    normalized = normalize_policy(policy)

    if normalized.password.mode == MODE_CIDR:
        resolve_axis_sources(normalized.password)
    if normalized.public_key.mode == MODE_CIDR:
        resolve_axis_sources(normalized.public_key)

    key_totp = totp_user_enabled(name)
    if normalized.password_totp:
        if key_totp:
            raise UserAccessPolicyError(
                "Password+TOTP conflicts with active key+TOTP policy."
            )
        if normalized.password.mode not in {MODE_ANY, MODE_CIDR}:
            raise UserAccessPolicyError(
                "Password+TOTP requires password access mode ANY or CIDR."
            )
    elif key_totp and normalized.password.mode in {MODE_ANY, MODE_CIDR}:
        raise UserAccessPolicyError(
            "Password ANY/CIDR conflicts with active key+TOTP policy."
        )
    if key_totp and normalized.public_key.mode == MODE_OFF:
        raise UserAccessPolicyError(
            "Public-key OFF conflicts with active key+TOTP policy."
        )
    if (
        normalized.password.mode == MODE_OFF
        and normalized.public_key.mode == MODE_OFF
    ):
        raise UserAccessPolicyError(
            "Password and public key cannot both be explicitly OFF; "
            "use account Suspend for a full SSH login block."
        )
    return normalized


def _append_match(
    lines: list[str],
    condition: str,
    directives: tuple[tuple[str, str], ...],
) -> None:
    if not directives:
        return
    lines.append(f"Match {condition}")
    for key, value in directives:
        lines.append(f"    {key} {value}")
    lines.append("")


def render_sshd(
    username: str,
    policy: UserAccessPolicy,
    *,
    keyboard_directive: str,
    totp_active: bool | None = None,
) -> str:
    name = _validate_username(username)
    normalized = validate_desired(name, policy)
    key_totp = (
        totp_user_enabled(name)
        if totp_active is None
        else bool(totp_active)
    )

    lines = [
        "# Managed by SysApps SSH Manager - per-user SSH access policy",
    ]
    blocks = 0

    pwd = normalized.password
    pwd_sources = (
        resolve_axis_sources(pwd) if pwd.mode == MODE_CIDR else ()
    )
    if normalized.password_totp:
        if pwd.mode == MODE_CIDR:
            _append_match(
                lines,
                f"User {name} Address {','.join(pwd_sources)}",
                (
                    ("PasswordAuthentication", "no"),
                    (keyboard_directive, "yes"),
                ),
            )
            blocks += 1
            _append_match(
                lines,
                f"User {name}",
                (
                    ("PasswordAuthentication", "no"),
                    (keyboard_directive, "no"),
                ),
            )
            blocks += 1
        elif pwd.mode == MODE_ANY:
            _append_match(
                lines,
                f"User {name}",
                (
                    ("PasswordAuthentication", "no"),
                    (keyboard_directive, "yes"),
                ),
            )
            blocks += 1
    elif pwd.mode == MODE_CIDR:
        _append_match(
            lines,
            f"User {name} Address {','.join(pwd_sources)}",
            (
                ("PasswordAuthentication", "yes"),
                (keyboard_directive, "no"),
            ),
        )
        blocks += 1
        fallback = [("PasswordAuthentication", "no")]
        if not key_totp:
            fallback.append((keyboard_directive, "no"))
        _append_match(lines, f"User {name}", tuple(fallback))
        blocks += 1
    elif pwd.mode == MODE_ANY:
        _append_match(
            lines,
            f"User {name}",
            (
                ("PasswordAuthentication", "yes"),
                (keyboard_directive, "no"),
            ),
        )
        blocks += 1
    elif pwd.mode == MODE_OFF:
        directives = [("PasswordAuthentication", "no")]
        if not key_totp:
            directives.append((keyboard_directive, "no"))
        _append_match(lines, f"User {name}", tuple(directives))
        blocks += 1

    key = normalized.public_key
    key_sources = (
        resolve_axis_sources(key) if key.mode == MODE_CIDR else ()
    )
    if key.mode == MODE_CIDR:
        _append_match(
            lines,
            f"User {name} Address {','.join(key_sources)}",
            (("PubkeyAuthentication", "yes"),),
        )
        blocks += 1
        _append_match(
            lines,
            f"User {name}",
            (("PubkeyAuthentication", "no"),),
        )
        blocks += 1
    elif key.mode == MODE_ANY:
        _append_match(
            lines,
            f"User {name}",
            (("PubkeyAuthentication", "yes"),),
        )
        blocks += 1
    elif key.mode == MODE_OFF:
        _append_match(
            lines,
            f"User {name}",
            (("PubkeyAuthentication", "no"),),
        )
        blocks += 1

    if blocks == 0:
        return ""
    lines.append("Match all")
    return "\n".join(lines).rstrip() + "\n"


def _run(
    args: list[str],
    *,
    check: bool = False,
    timeout: int = 20,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            text=True,
            capture_output=True,
            check=check,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise UserAccessPolicyError(f"Command failed: {args[0]}") from exc


def _reload_sshd(*, runner: Runner) -> None:
    result = runner(
        ["systemctl", "reload", "ssh.service"],
        check=False,
        timeout=20,
    )
    if result.returncode != 0:
        runner(
            ["systemctl", "reload", "sshd.service"],
            check=True,
            timeout=20,
        )


def _contains(sources: tuple[str, ...], address: str) -> bool:
    try:
        client = ip_address(address)
    except ValueError:
        return False
    return any(client in ip_network(value, strict=False) for value in sources)


def _allowed_probe(network: str) -> str:
    return str(ip_network(network, strict=False).network_address)


def _denied_probe(sources: tuple[str, ...]) -> str:
    candidates = (
        "198.51.100.1",
        "203.0.113.1",
        "192.0.2.1",
        "10.255.255.254",
        "172.31.255.254",
        "2001:db8::1",
        "2001:db8:ffff::1",
        "::1",
    )
    for candidate in candidates:
        if not _contains(sources, candidate):
            return candidate
    raise UserAccessPolicyError(
        "Cannot find an address outside the CIDR set; use ANY for unrestricted access."
    )


def _effective(
    username: str,
    address: str,
    *,
    paths: UserAccessPolicyPaths,
    runner: Runner,
) -> dict[str, str]:
    try:
        return sshd_cfg.effective_sshd_values(
            username,
            address,
            paths=_shared_paths(paths),
            runner=runner,
        )
    except sshd_cfg.SshdConfigError as exc:
        raise UserAccessPolicyError(str(exc)) from exc


def _single_auth_method_allowed(
    values: dict[str, str],
    method: str,
) -> bool:
    raw = values.get("authenticationmethods", "").strip()
    if not raw or raw == "any":
        return True
    alternatives = raw.split()
    return method in alternatives


def _expect_value(
    values: dict[str, str],
    key: str,
    expected: str,
    context: str,
) -> None:
    actual = values.get(key, "")
    if actual != expected:
        raise UserAccessPolicyError(
            f"Effective sshd {key}={actual!r}, expected {expected!r} ({context})."
        )


def _validate_password_axis(
    username: str,
    axis: AccessAxisPolicy,
    *,
    key_totp: bool,
    password_totp: bool,
    paths: UserAccessPolicyPaths,
    runner: Runner,
) -> None:
    if axis.mode == MODE_INHERIT:
        return

    if password_totp:
        if axis.mode == MODE_ANY:
            values = _effective(
                username,
                "127.0.0.1",
                paths=paths,
                runner=runner,
            )
            _expect_value(
                values,
                "passwordauthentication",
                "no",
                "password+TOTP axis",
            )
            try:
                interactive = sshd_cfg.keyboard_interactive_enabled(values)
            except sshd_cfg.SshdConfigError as exc:
                raise UserAccessPolicyError(str(exc)) from exc
            if not interactive:
                raise UserAccessPolicyError(
                    "Keyboard-interactive is not enabled for password+TOTP."
                )
            return

        sources = resolve_axis_sources(axis)
        for network in sources:
            values = _effective(
                username,
                _allowed_probe(network),
                paths=paths,
                runner=runner,
            )
            _expect_value(
                values,
                "passwordauthentication",
                "no",
                f"password+TOTP allowed source {network}",
            )
            try:
                interactive = sshd_cfg.keyboard_interactive_enabled(values)
            except sshd_cfg.SshdConfigError as exc:
                raise UserAccessPolicyError(str(exc)) from exc
            if not interactive:
                raise UserAccessPolicyError(
                    f"Keyboard-interactive is disabled for password+TOTP source {network}."
                )

        denied = _effective(
            username,
            _denied_probe(sources),
            paths=paths,
            runner=runner,
        )
        _expect_value(
            denied,
            "passwordauthentication",
            "no",
            "outside password+TOTP CIDR allowlist",
        )
        try:
            interactive = sshd_cfg.keyboard_interactive_enabled(denied)
        except sshd_cfg.SshdConfigError as exc:
            raise UserAccessPolicyError(str(exc)) from exc
        if interactive:
            raise UserAccessPolicyError(
                "Keyboard-interactive remains enabled outside the password+TOTP CIDR allowlist."
            )
        return

    if axis.mode in {MODE_OFF, MODE_ANY}:
        values = _effective(
            username,
            "127.0.0.1",
            paths=paths,
            runner=runner,
        )
        expected = "yes" if axis.mode == MODE_ANY else "no"
        _expect_value(
            values,
            "passwordauthentication",
            expected,
            "password axis",
        )
        if expected == "yes" and not _single_auth_method_allowed(
            values,
            "password",
        ):
            raise UserAccessPolicyError(
                "Effective AuthenticationMethods does not allow password as "
                "a standalone login method."
            )
        if not key_totp:
            try:
                interactive = sshd_cfg.keyboard_interactive_enabled(values)
            except sshd_cfg.SshdConfigError as exc:
                raise UserAccessPolicyError(str(exc)) from exc
            if interactive:
                raise UserAccessPolicyError(
                    "Keyboard-interactive remains enabled while password access "
                    "is managed explicitly."
                )
        return

    sources = resolve_axis_sources(axis)
    for network in sources:
        values = _effective(
            username,
            _allowed_probe(network),
            paths=paths,
            runner=runner,
        )
        _expect_value(
            values,
            "passwordauthentication",
            "yes",
            f"password allowed source {network}",
        )
        try:
            interactive = sshd_cfg.keyboard_interactive_enabled(values)
        except sshd_cfg.SshdConfigError as exc:
            raise UserAccessPolicyError(str(exc)) from exc
        if interactive:
            raise UserAccessPolicyError(
                f"Keyboard-interactive remains enabled from password source {network}."
            )
        if not _single_auth_method_allowed(values, "password"):
            raise UserAccessPolicyError(
                f"AuthenticationMethods blocks standalone password login "
                f"from allowed source {network}."
            )

    denied = _effective(
        username,
        _denied_probe(sources),
        paths=paths,
        runner=runner,
    )
    _expect_value(
        denied,
        "passwordauthentication",
        "no",
        "outside password CIDR allowlist",
    )
    try:
        interactive = sshd_cfg.keyboard_interactive_enabled(denied)
    except sshd_cfg.SshdConfigError as exc:
        raise UserAccessPolicyError(str(exc)) from exc
    if interactive:
        raise UserAccessPolicyError(
            "Keyboard-interactive remains enabled outside the password CIDR allowlist."
        )


def _validate_key_axis(
    username: str,
    axis: AccessAxisPolicy,
    *,
    totp: bool,
    paths: UserAccessPolicyPaths,
    runner: Runner,
) -> None:
    if axis.mode == MODE_INHERIT:
        return

    if axis.mode in {MODE_OFF, MODE_ANY}:
        values = _effective(
            username,
            "127.0.0.1",
            paths=paths,
            runner=runner,
        )
        expected = "yes" if axis.mode == MODE_ANY else "no"
        _expect_value(
            values,
            "pubkeyauthentication",
            expected,
            "public-key axis",
        )
        if (
            expected == "yes"
            and not totp
            and not _single_auth_method_allowed(values, "publickey")
        ):
            raise UserAccessPolicyError(
                "Effective AuthenticationMethods does not allow public key "
                "as a standalone login method."
            )
        return

    sources = resolve_axis_sources(axis)
    for network in sources:
        values = _effective(
            username,
            _allowed_probe(network),
            paths=paths,
            runner=runner,
        )
        _expect_value(
            values,
            "pubkeyauthentication",
            "yes",
            f"public-key allowed source {network}",
        )
        if (
            not totp
            and not _single_auth_method_allowed(values, "publickey")
        ):
            raise UserAccessPolicyError(
                f"AuthenticationMethods blocks standalone public-key login "
                f"from allowed source {network}."
            )

    denied = _effective(
        username,
        _denied_probe(sources),
        paths=paths,
        runner=runner,
    )
    _expect_value(
        denied,
        "pubkeyauthentication",
        "no",
        "outside public-key CIDR allowlist",
    )


def _validate_password_totp_prerequisites(
    username: str,
    policy: UserAccessPolicy,
    *,
    paths: UserAccessPolicyPaths,
    runner: Runner,
) -> None:
    if not policy.password_totp:
        return
    pwd_state = password_state(username)
    if pwd_state.has_password is not True or pwd_state.locked is True:
        raise UserAccessPolicyError(
            "Password+TOTP requires an enabled Unix password."
        )
    state = totp_state(username)
    if not (
        state.package_installed
        and state.pam_module_installed
        and state.pam_sshd_enabled
        and state.user_secret_present
        and state.user_secret_safe
    ):
        raise UserAccessPolicyError(
            "Password+TOTP prerequisites are not ready."
        )
    if not (
        legacy_password_totp_required()
        or password_user_enabled(username)
    ):
        raise UserAccessPolicyError(
            "Password+TOTP is not required by PAM for this user."
        )
    axis = policy.password
    address = (
        _allowed_probe(resolve_axis_sources(axis)[0])
        if axis.mode == MODE_CIDR
        else "127.0.0.1"
    )
    values = _effective(
        username,
        address,
        paths=paths,
        runner=runner,
    )
    _expect_value(values, "usepam", "yes", "password+TOTP")


def _validate_totp_coexistence(
    username: str,
    policy: UserAccessPolicy,
    *,
    paths: UserAccessPolicyPaths,
    runner: Runner,
) -> None:
    if not totp_user_enabled(username):
        return

    key = policy.public_key
    if key.mode == MODE_CIDR:
        sources = resolve_axis_sources(key)
        address = _allowed_probe(sources[0])
    else:
        address = "127.0.0.1"

    values = _effective(
        username,
        address,
        paths=paths,
        runner=runner,
    )
    _expect_value(values, "passwordauthentication", "no", "active TOTP")
    _expect_value(values, "pubkeyauthentication", "yes", "active TOTP")
    try:
        interactive = sshd_cfg.keyboard_interactive_enabled(values)
    except sshd_cfg.SshdConfigError as exc:
        raise UserAccessPolicyError(str(exc)) from exc
    if not interactive:
        raise UserAccessPolicyError(
            "Keyboard-interactive is not effective for active TOTP."
        )
    methods = values.get("authenticationmethods", "")
    if "publickey" not in methods or "keyboard-interactive" not in methods:
        raise UserAccessPolicyError(
            "Active TOTP AuthenticationMethods is not effective."
        )


def validate_effective(
    username: str,
    policy: UserAccessPolicy,
    *,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
    runner: Runner = _run,
) -> None:
    name = _validate_username(username)
    normalized = validate_desired(name, policy)
    key_totp = totp_user_enabled(name)

    _validate_password_axis(
        name,
        normalized.password,
        key_totp=key_totp,
        password_totp=normalized.password_totp,
        paths=paths,
        runner=runner,
    )
    _validate_key_axis(
        name,
        normalized.public_key,
        totp=key_totp,
        paths=paths,
        runner=runner,
    )
    _validate_password_totp_prerequisites(
        name,
        normalized,
        paths=paths,
        runner=runner,
    )
    _validate_totp_coexistence(
        name,
        normalized,
        paths=paths,
        runner=runner,
    )


def _persistent_backup(
    username: str,
    paths: UserAccessPolicyPaths,
) -> Path:
    stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    target = paths.backups / f"{stamp}-{username}-{uuid4().hex[:8]}"
    target.mkdir(parents=True, mode=0o700, exist_ok=False)
    os.chmod(target, 0o700)

    candidates = (
        (paths.sshd_main, "sshd_config"),
        (managed_dropin_path(username, paths), "managed-current.conf"),
        (legacy_v1_dropin_path(username, paths), "legacy-02.conf"),
        (legacy_password_dropin_path(username, paths), "legacy-90.conf"),
        (desired_path(username, paths), "desired-v3.json"),
        (legacy_desired_path(username, paths), "desired-v1.json"),
    )
    for source, backup_name in candidates:
        if not source.exists():
            continue
        if source.is_symlink() or not source.is_file():
            raise UserAccessPolicyError(f"Unsafe backup source: {source}")
        shutil.copy2(source, target / backup_name)
    return target


def _remove_regular(path: Path) -> None:
    if not path.exists():
        return
    if path.is_symlink() or not path.is_file():
        raise UserAccessPolicyError(f"Unsafe legacy SSHD path: {path}")
    path.unlink()


def _restore_backup_file(source: Path, target: Path) -> None:
    if source.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    elif target.exists():
        _remove_regular(target)


def _restore_from_backup(
    username: str,
    paths: UserAccessPolicyPaths,
    backup: Path,
    *,
    runner: Runner,
) -> None:
    main_backup = backup / "sshd_config"
    if main_backup.is_file():
        shutil.copy2(main_backup, paths.sshd_main)
    _restore_backup_file(
        backup / "managed-current.conf",
        managed_dropin_path(username, paths),
    )
    _restore_backup_file(
        backup / "legacy-02.conf",
        legacy_v1_dropin_path(username, paths),
    )
    _restore_backup_file(
        backup / "legacy-90.conf",
        legacy_password_dropin_path(username, paths),
    )
    try:
        sshd_cfg.validate_sshd_config(
            paths=_shared_paths(paths),
            runner=runner,
        )
    except sshd_cfg.SshdConfigError as exc:
        raise UserAccessPolicyError(str(exc)) from exc
    _reload_sshd(runner=runner)


def restore_live_backup(
    username: str,
    backup: str | Path,
    *,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
    runner: Runner = _run,
) -> None:
    """Restore a persistent live-SSHD backup created by apply_policy().

    Desired policy JSON remains caller-owned and is intentionally not restored
    here. This lets higher-level transactions snapshot/restore their own
    declarative state without duplicating the SSHD backend.
    """
    name = _validate_username(username)
    target = Path(backup)
    try:
        resolved = target.resolve(strict=True)
        backup_root = paths.backups.resolve(strict=False)
    except OSError as exc:
        raise UserAccessPolicyError(
            f"Cannot resolve SSH access backup: {type(exc).__name__}"
        ) from exc
    if not resolved.is_relative_to(backup_root):
        raise UserAccessPolicyError("SSH access backup is outside managed backup root.")
    if resolved.is_symlink() or not resolved.is_dir():
        raise UserAccessPolicyError("SSH access backup is not a safe directory.")
    _restore_from_backup(
        name,
        paths,
        resolved,
        runner=runner,
    )


def _guarded_rollback_script(
    username: str,
    paths: UserAccessPolicyPaths,
    backup: Path,
) -> str:
    commands = ["set -eu"]
    main_backup = backup / "sshd_config"
    if main_backup.is_file():
        commands.append(
            "cp -p -- "
            + shlex.quote(str(main_backup))
            + " "
            + shlex.quote(str(paths.sshd_main))
        )

    for source, target in (
        (backup / "managed-current.conf", managed_dropin_path(username, paths)),
        (backup / "legacy-02.conf", legacy_v1_dropin_path(username, paths)),
        (backup / "legacy-90.conf", legacy_password_dropin_path(username, paths)),
    ):
        if source.is_file():
            commands.append(
                "mkdir -p -- " + shlex.quote(str(target.parent))
            )
            commands.append(
                "cp -p -- "
                + shlex.quote(str(source))
                + " "
                + shlex.quote(str(target))
            )
        else:
            commands.append("rm -f -- " + shlex.quote(str(target)))

    commands.append("sshd -t")
    commands.append(
        "(systemctl reload ssh.service || systemctl reload sshd.service)"
    )
    return "; ".join(commands)


def _arm_guarded_rollback(
    username: str,
    paths: UserAccessPolicyPaths,
    backup: Path,
    *,
    seconds: int,
    runner: Runner,
) -> tuple[str, float]:
    if not 30 <= seconds <= 600:
        raise UserAccessPolicyError(
            "Rollback timeout must be 30..600 seconds."
        )
    unit = "jb-sys-apps-user-access-rollback-" + uuid4().hex[:12]
    expires = time.time() + seconds
    runner([
        "systemd-run",
        "--quiet",
        "--unit",
        unit,
        "--on-active",
        f"{seconds}s",
        "--timer-property=AccuracySec=1s",
        "/bin/bash",
        "-c",
        _guarded_rollback_script(username, paths, backup),
    ], check=True, timeout=20)
    return unit, expires


def _cancel_guarded_rollback(unit: str, *, runner: Runner) -> None:
    if not unit:
        return
    runner(
        ["systemctl", "stop", f"{unit}.timer", f"{unit}.service"],
        check=False,
        timeout=15,
    )
    runner(
        ["systemctl", "reset-failed", f"{unit}.service"],
        check=False,
        timeout=15,
    )


def candidate_config(
    username: str,
    policy: UserAccessPolicy,
    *,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
    runner: Runner = _run,
) -> str:
    normalized = validate_desired(username, policy)
    key_totp = totp_user_enabled(username)
    keyboard_directive = "KbdInteractiveAuthentication"
    if (
        normalized.password.mode != MODE_INHERIT
        and (normalized.password_totp or not key_totp)
    ):
        try:
            keyboard_directive = sshd_cfg.detect_keyboard_interactive_directive(
                paths=_shared_paths(paths),
                runner=runner,
                probe_user=username,
                match_scope=True,
            )
        except sshd_cfg.SshdConfigError as exc:
            raise UserAccessPolicyError(str(exc)) from exc
    return render_sshd(
        username,
        normalized,
        keyboard_directive=keyboard_directive,
        totp_active=key_totp,
    )


def backend_status(
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
    *,
    runner: Runner = _run,
) -> str:
    try:
        return sshd_cfg.detect_sshd_config_backend(
            paths=_shared_paths(paths),
            runner=runner,
        )
    except sshd_cfg.SshdConfigError as exc:
        raise UserAccessPolicyError(str(exc)) from exc


def apply_policy(
    username: str,
    policy: UserAccessPolicy,
    *,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
    runner: Runner = _run,
    acknowledge: Acknowledge | None = None,
    rollback_seconds: int = 90,
    env: Mapping[str, str] | None = None,
) -> ApplyResult:
    name = _validate_username(username)
    from libs.app.user_access_profiles import terminal_restricted
    if terminal_restricted(name):
        raise UserAccessPolicyError("SMB-only profile prohibits terminal access changes.")
    normalized = validate_desired(name, policy)

    if normalized.password_totp:
        pwd_state = password_state(name)
        if pwd_state.has_password is not True or pwd_state.locked is True:
            raise UserAccessPolicyError(
                "Password+TOTP requires an enabled Unix password."
            )
        state = totp_state(name)
        if not (
            state.package_installed
            and state.pam_module_installed
            and state.pam_sshd_enabled
            and state.user_secret_present
            and state.user_secret_safe
            and (
                legacy_password_totp_required()
                or password_user_enabled(name)
            )
        ):
            raise UserAccessPolicyError(
                "Password+TOTP PAM prerequisites are not effective."
            )

    if (
        normalized.password.mode == MODE_OFF
        and normalized.public_key.mode in {MODE_ANY, MODE_CIDR, MODE_INHERIT}
        and authorized_key_count(name) < 1
    ):
        raise UserAccessPolicyError(
            "Password OFF requires at least one authorized SSH key."
        )

    candidate = candidate_config(
        name,
        normalized,
        paths=paths,
        runner=runner,
    )
    legacy_v1 = legacy_v1_dropin_path(name, paths)
    legacy_90 = legacy_password_dropin_path(name, paths)
    legacy_present = legacy_v1.exists() or legacy_90.exists()

    try:
        matches = sshd_cfg.managed_config_matches(
            policy_id(name),
            managed_dropin_name(name),
            candidate if candidate else None,
            paths=_shared_paths(paths),
            runner=runner,
        )
    except sshd_cfg.SshdConfigError as exc:
        raise UserAccessPolicyError(str(exc)) from exc

    if matches and not legacy_present:
        validate_effective(
            name,
            normalized,
            paths=paths,
            runner=runner,
        )
        return ApplyResult(
            "NO_CHANGE",
            backend=backend_status(paths, runner=runner),
        )

    backup = _persistent_backup(name, paths)
    try:
        old_v1_snapshot = sshd_cfg.snapshot(legacy_v1)
        old_90_snapshot = sshd_cfg.snapshot(legacy_90)
    except sshd_cfg.SshdConfigError as exc:
        raise UserAccessPolicyError(str(exc)) from exc
    mutation: sshd_cfg.ManagedMutation | None = None
    rollback_unit = ""
    token = ""
    expires = 0.0

    try:
        if acknowledge is not None:
            rollback_unit, expires = _arm_guarded_rollback(
                name,
                paths,
                backup,
                seconds=rollback_seconds,
                runner=runner,
            )
            token = create_pending_ack(
                paths.pending_ack,
                expires_at=expires,
                rollback_unit=rollback_unit,
                expected_user=name,
                purpose="ssh-user-access-policy",
                env=env,
            )
        if candidate:
            mutation = sshd_cfg.apply_managed_config(
                policy_id(name),
                managed_dropin_name(name),
                candidate,
                paths=_shared_paths(paths),
                runner=runner,
            )
        else:
            mutation = sshd_cfg.remove_managed_config(
                policy_id(name),
                managed_dropin_name(name),
                paths=_shared_paths(paths),
                runner=runner,
            )

        _remove_regular(legacy_v1)
        _remove_regular(legacy_90)
        touch_runtime_operation()

        try:
            sshd_cfg.validate_sshd_config(
                paths=_shared_paths(paths),
                runner=runner,
            )
        except sshd_cfg.SshdConfigError as exc:
            raise UserAccessPolicyError(str(exc)) from exc

        _reload_sshd(runner=runner)
        touch_runtime_operation()
        validate_effective(
            name,
            normalized,
            paths=paths,
            runner=runner,
        )
        if acknowledge is not None:
            if not acknowledge(token, expires):
                _restore_from_backup(
                    name,
                    paths,
                    backup,
                    runner=runner,
                )
                _cancel_guarded_rollback(
                    rollback_unit,
                    runner=runner,
                )
                return ApplyResult(
                    "ROLLED_BACK",
                    str(backup),
                    mutation.backend if mutation is not None else "",
                )
            validate_effective(
                name,
                normalized,
                paths=paths,
                runner=runner,
            )
            _cancel_guarded_rollback(
                rollback_unit,
                runner=runner,
            )
        return ApplyResult(
            "APPLIED",
            str(backup),
            mutation.backend if mutation is not None else "",
        )
    except Exception as exc:
        if mutation is not None:
            try:
                sshd_cfg.restore_mutation(mutation)
            finally:
                sshd_cfg.restore(old_v1_snapshot)
                sshd_cfg.restore(old_90_snapshot)
            try:
                sshd_cfg.validate_sshd_config(
                    paths=_shared_paths(paths),
                    runner=runner,
                )
                _reload_sshd(runner=runner)
            except Exception:
                pass
        if rollback_unit:
            _cancel_guarded_rollback(
                rollback_unit,
                runner=runner,
            )
        if isinstance(exc, sshd_cfg.SshdConfigError):
            raise UserAccessPolicyError(str(exc)) from exc
        raise
    finally:
        if token:
            clear_pending_ack(token, path=paths.pending_ack)



def remove_policy_artifacts(
    username: str,
    *,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
    runner: Runner = _run,
) -> None:
    """Remove SysApps-owned desired/live SSH access policy for one username.

    Unlike normal policy editing this cleanup intentionally does not require the
    passwd account to still exist, so a higher-level lifecycle can revoke/delete
    a temporary account first and remove stale SSHD/desired artifacts afterward.
    """
    name = str(username or "").strip()
    if (
        not name
        or name == "root"
        or len(name) > 64
        or any(ch in name for ch in ("/", "\\", "\x00", "\n", "\r"))
    ):
        raise UserAccessPolicyError("Invalid username for SSH policy cleanup.")

    managed_name = f"{MANAGED_PREFIX}{name}.conf"
    managed_id = f"user-access:{name}"
    legacy_v1 = paths.sshd_dir / f"{LEGACY_V1_PREFIX}{name}.conf"
    legacy_90 = paths.sshd_dir / f"{sshMng.SSHD_USER_PREFIX}{name}.conf"
    desired = paths.desired_dir / f"{name}.json"
    legacy_desired = paths.legacy_desired_dir / f"{name}.json"

    try:
        old_v1_snapshot = sshd_cfg.snapshot(legacy_v1)
        old_90_snapshot = sshd_cfg.snapshot(legacy_90)
    except sshd_cfg.SshdConfigError as exc:
        raise UserAccessPolicyError(str(exc)) from exc

    mutation: sshd_cfg.ManagedMutation | None = None
    try:
        mutation = sshd_cfg.remove_managed_config(
            managed_id,
            managed_name,
            paths=_shared_paths(paths),
            runner=runner,
        )
        _remove_regular(legacy_v1)
        _remove_regular(legacy_90)
        try:
            sshd_cfg.validate_sshd_config(
                paths=_shared_paths(paths),
                runner=runner,
            )
        except sshd_cfg.SshdConfigError as exc:
            raise UserAccessPolicyError(str(exc)) from exc
        _reload_sshd(runner=runner)
    except Exception as exc:
        if mutation is not None:
            try:
                sshd_cfg.restore_mutation(mutation)
            finally:
                sshd_cfg.restore(old_v1_snapshot)
                sshd_cfg.restore(old_90_snapshot)
            try:
                sshd_cfg.validate_sshd_config(
                    paths=_shared_paths(paths),
                    runner=runner,
                )
                _reload_sshd(runner=runner)
            except Exception:
                pass
        if isinstance(exc, sshd_cfg.SshdConfigError):
            raise UserAccessPolicyError(str(exc)) from exc
        raise

    # Desired files are not part of live sshd. Remove them only after the live
    # policy is safely gone; a failure here is retryable without widening access.
    _remove_regular(desired)
    _remove_regular(legacy_desired)


def live_status(
    username: str,
    policy: UserAccessPolicy,
    *,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
    runner: Runner = _run,
) -> str:
    name = _validate_username(username)
    try:
        candidate = candidate_config(
            name,
            policy,
            paths=paths,
            runner=runner,
        )
    except UserAccessPolicyError:
        return "error"

    if (
        legacy_v1_dropin_path(name, paths).exists()
        or legacy_password_dropin_path(name, paths).exists()
    ):
        return "pending"

    try:
        matches = sshd_cfg.managed_config_matches(
            policy_id(name),
            managed_dropin_name(name),
            candidate if candidate else None,
            paths=_shared_paths(paths),
            runner=runner,
        )
    except sshd_cfg.SshdConfigError:
        return "error"
    if not matches:
        return "pending"

    try:
        validate_effective(
            name,
            policy,
            paths=paths,
            runner=runner,
        )
    except UserAccessPolicyError:
        return "error"
    return "effective"
