"""Per-user SSH password source policy for SysApps SSH Manager.

Desired state is stored separately from live sshd configuration. Named network
lists are resolved only for preview/apply; changing a shared list never reloads
sshd implicitly.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile
from typing import Callable
from uuid import uuid4

from libs.JBLibs.ssh_security import authorized_key_count
from libs.JBLibs.systemUserManager import sshMng
from libs.app.network_lists import (
    NetworkListError,
    load as load_network_lists,
    normalize_name,
    normalize_network,
)
from libs.app.runtime_lock import touch_runtime_operation
from .totp_manager import user_enabled as totp_user_enabled


MODE_INHERIT = "inherit"
MODE_DISABLED = "disabled"
MODE_SOURCES = "sources"
VALID_MODES = {MODE_INHERIT, MODE_DISABLED, MODE_SOURCES}


class UserPasswordPolicyError(RuntimeError):
    pass


@dataclass(frozen=True)
class UserPasswordPolicy:
    mode: str = MODE_INHERIT
    source_lists: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class UserPasswordPolicyPaths:
    desired_dir: Path = Path("/etc/jb_sys_apps/ssh_user_password")
    sshd_dir: Path = Path("/etc/ssh/sshd_config.d")
    backups: Path = Path("/var/backups/jb_sys_apps/ssh-user-password")


@dataclass(frozen=True)
class ApplyResult:
    status: str
    backup: str = ""


Runner = Callable[..., subprocess.CompletedProcess[str]]


def _validate_username(username: str) -> str:
    name = str(username or "").strip()
    if not name or name == "root":
        raise UserPasswordPolicyError("Per-user password source policy is not available for root.")
    try:
        pwd.getpwnam(name)
    except KeyError as exc:
        raise UserPasswordPolicyError(f"System user does not exist: {name}") from exc
    return name


def desired_path(username: str, paths: UserPasswordPolicyPaths = UserPasswordPolicyPaths()) -> Path:
    return paths.desired_dir / f"{_validate_username(username)}.json"


def managed_sshd_path(username: str, paths: UserPasswordPolicyPaths = UserPasswordPolicyPaths()) -> Path:
    name = _validate_username(username)
    # 00 = root policy, 01 = managed TOTP. Per-user password source policy
    # intentionally comes next and therefore before common 50/90 distro overrides.
    return paths.sshd_dir / f"02-jb-sys-apps-user-{name}.conf"


def legacy_sshd_path(username: str, paths: UserPasswordPolicyPaths = UserPasswordPolicyPaths()) -> Path:
    name = _validate_username(username)
    return paths.sshd_dir / f"{sshMng.SSHD_USER_PREFIX}{name}.conf"


def _atomic_write(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise UserPasswordPolicyError(f"Unsafe directory: {path.parent}")
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise UserPasswordPolicyError(f"Unsafe file: {path}")
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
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


def _normalize_policy(policy: UserPasswordPolicy) -> UserPasswordPolicy:
    mode = str(policy.mode or "").strip().lower()
    if mode not in VALID_MODES:
        raise UserPasswordPolicyError(f"Unsupported password policy mode: {policy.mode}")

    refs: list[str] = []
    seen_refs: set[str] = set()
    direct: list[str] = []
    seen_direct: set[str] = set()
    try:
        for raw in policy.source_lists:
            name = normalize_name(raw)
            if name not in seen_refs:
                seen_refs.add(name)
                refs.append(name)
        for raw in policy.sources:
            network = normalize_network(raw)
            if network not in seen_direct:
                seen_direct.add(network)
                direct.append(network)
    except NetworkListError as exc:
        raise UserPasswordPolicyError(str(exc)) from exc
    return UserPasswordPolicy(mode, tuple(refs), tuple(direct))


def resolve_sources(policy: UserPasswordPolicy) -> tuple[str, ...]:
    normalized = _normalize_policy(policy)
    try:
        resolved = load_network_lists().resolve(
            normalized.source_lists,
            normalized.sources,
        )
    except NetworkListError as exc:
        raise UserPasswordPolicyError(str(exc)) from exc
    for value in resolved:
        network = ip_network(value, strict=False)
        if network.prefixlen == 0:
            raise UserPasswordPolicyError(
                "A /0 source is not allowed; use INHERIT for unrestricted password access."
            )
    if normalized.mode == MODE_SOURCES and not resolved:
        raise UserPasswordPolicyError(
            "Source-restricted password policy requires at least one CIDR."
        )
    return resolved


def _legacy_live_policy(username: str, paths: UserPasswordPolicyPaths) -> UserPasswordPolicy | None:
    path = legacy_sshd_path(username, paths)
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file():
        raise UserPasswordPolicyError(f"Unsafe managed sshd path: {path}")
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UserPasswordPolicyError(f"Cannot read managed sshd policy: {path}") from exc
    if "PasswordAuthentication no" in content and " Address " not in content:
        return UserPasswordPolicy(MODE_DISABLED)
    return None


def load_policy(
    username: str,
    paths: UserPasswordPolicyPaths = UserPasswordPolicyPaths(),
) -> UserPasswordPolicy:
    name = _validate_username(username)
    path = paths.desired_dir / f"{name}.json"
    if not path.exists():
        legacy = _legacy_live_policy(name, paths)
        return legacy if legacy is not None else UserPasswordPolicy()
    if path.is_symlink() or not path.is_file():
        raise UserPasswordPolicyError(f"Unsafe desired policy path: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise UserPasswordPolicyError("Cannot read per-user password policy.") from exc
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise UserPasswordPolicyError("Unsupported per-user password policy format.")
    if raw.get("username") != name:
        raise UserPasswordPolicyError("Per-user password policy username mismatch.")
    refs = raw.get("source_lists", [])
    direct = raw.get("sources", [])
    if not isinstance(refs, list) or not all(isinstance(v, str) for v in refs):
        raise UserPasswordPolicyError("Invalid source-list references.")
    if not isinstance(direct, list) or not all(isinstance(v, str) for v in direct):
        raise UserPasswordPolicyError("Invalid direct sources.")
    return _normalize_policy(
        UserPasswordPolicy(str(raw.get("mode", MODE_INHERIT)), tuple(refs), tuple(direct))
    )


def save_policy(
    username: str,
    policy: UserPasswordPolicy,
    paths: UserPasswordPolicyPaths = UserPasswordPolicyPaths(),
) -> None:
    name = _validate_username(username)
    normalized = _normalize_policy(policy)
    if normalized.mode == MODE_SOURCES:
        if totp_user_enabled(name):
            raise UserPasswordPolicyError(
                "Source-restricted password login conflicts with active key+TOTP policy."
            )
        resolve_sources(normalized)
    path = paths.desired_dir / f"{name}.json"
    payload = json.dumps({
        "version": 1,
        "username": name,
        "mode": normalized.mode,
        "source_lists": list(normalized.source_lists),
        "sources": list(normalized.sources),
    }, indent=2, sort_keys=True) + "\n"
    _atomic_write(path, payload, 0o600)


def render_sshd(username: str, policy: UserPasswordPolicy) -> str:
    name = _validate_username(username)
    normalized = _normalize_policy(policy)
    if normalized.mode == MODE_INHERIT:
        return ""
    if normalized.mode == MODE_DISABLED:
        return (
            "# Managed by SysApps SSH Manager - per-user password policy\n"
            f"Match User {name}\n"
            "    PubkeyAuthentication yes\n"
            "    PasswordAuthentication no\n"
            "    KbdInteractiveAuthentication no\n"
            "    AuthenticationMethods publickey\n"
            "\n"
            "Match all\n"
        )

    if totp_user_enabled(name):
        raise UserPasswordPolicyError(
            "Source-restricted password login conflicts with active key+TOTP policy."
        )
    sources = resolve_sources(normalized)
    expression = ",".join(sources)
    return (
        "# Managed by SysApps SSH Manager - per-user password source policy\n"
        f"Match User {name} Address {expression}\n"
        "    PubkeyAuthentication yes\n"
        "    PasswordAuthentication yes\n"
        "    KbdInteractiveAuthentication no\n"
        "    AuthenticationMethods any\n"
        "\n"
        f"Match User {name}\n"
        "    PubkeyAuthentication yes\n"
        "    PasswordAuthentication no\n"
        "    KbdInteractiveAuthentication no\n"
        "    AuthenticationMethods publickey\n"
        "\n"
        "Match all\n"
    )


def _run(args: list[str], *, check: bool = False, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            text=True,
            capture_output=True,
            check=check,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise UserPasswordPolicyError(f"Command failed: {args[0]}") from exc


def _reload_sshd(*, runner: Runner) -> None:
    result = runner(["systemctl", "reload", "ssh.service"], check=False, timeout=20)
    if result.returncode != 0:
        runner(["systemctl", "reload", "sshd.service"], check=True, timeout=20)


def _effective(username: str, address: str, *, runner: Runner) -> dict[str, str]:
    result = runner(
        ["sshd", "-T", "-C", f"user={username},host=localhost,addr={address}"],
        check=True,
        timeout=15,
    )
    values: dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        key, sep, value = line.partition(" ")
        if sep:
            values[key.strip().lower()] = value.strip()
    return values


def _contains(sources: tuple[str, ...], address: str) -> bool:
    try:
        client = ip_address(address)
    except ValueError:
        return False
    return any(client in ip_network(value, strict=False) for value in sources)


def _allowed_probe(network: str) -> str:
    return str(ip_network(network, strict=False).network_address)


def _denied_probe(sources: tuple[str, ...]) -> str:
    for candidate in (
        "198.51.100.1",
        "203.0.113.1",
        "192.0.2.1",
        "10.255.255.254",
        "2001:db8::1",
        "::1",
    ):
        if not _contains(sources, candidate):
            return candidate
    raise UserPasswordPolicyError("Cannot find a safe denied-address probe.")


def validate_effective(
    username: str,
    policy: UserPasswordPolicy,
    *,
    runner: Runner = _run,
) -> None:
    name = _validate_username(username)
    normalized = _normalize_policy(policy)
    if normalized.mode == MODE_INHERIT:
        return

    if normalized.mode == MODE_DISABLED:
        values = _effective(name, "198.51.100.1", runner=runner)
        if values.get("pubkeyauthentication") != "yes":
            raise UserPasswordPolicyError("Public-key authentication is not effective.")
        if values.get("passwordauthentication") != "no":
            raise UserPasswordPolicyError("Password authentication is still effective.")
        if totp_user_enabled(name):
            methods = values.get("authenticationmethods", "")
            if "publickey" not in methods or "keyboard-interactive" not in methods:
                raise UserPasswordPolicyError("Active TOTP policy is not effective.")
        else:
            if values.get("kbdinteractiveauthentication") != "no":
                raise UserPasswordPolicyError("Keyboard-interactive authentication is still effective.")
            if values.get("authenticationmethods") != "publickey":
                raise UserPasswordPolicyError("Disabled password policy is not key-only.")
        return

    if totp_user_enabled(name):
        raise UserPasswordPolicyError(
            "Source-restricted password login conflicts with active key+TOTP policy."
        )

    sources = resolve_sources(normalized)
    for network in sources:
        values = _effective(name, _allowed_probe(network), runner=runner)
        if values.get("pubkeyauthentication") != "yes":
            raise UserPasswordPolicyError(
                f"Public-key authentication is not effective from allowed source {network}."
            )
        if values.get("passwordauthentication") != "yes":
            raise UserPasswordPolicyError(
                f"Password authentication is not effective from allowed source {network}."
            )
        if values.get("kbdinteractiveauthentication") != "no":
            raise UserPasswordPolicyError(
                f"Keyboard-interactive remains enabled from allowed source {network}."
            )
        if values.get("authenticationmethods") not in {"any", ""}:
            raise UserPasswordPolicyError(
                f"Allowed source {network} does not accept a single password or key method."
            )

    denied = _effective(name, _denied_probe(sources), runner=runner)
    if denied.get("pubkeyauthentication") != "yes":
        raise UserPasswordPolicyError("Public-key authentication is not effective outside the allowlist.")
    if denied.get("passwordauthentication") != "no":
        raise UserPasswordPolicyError("Password authentication is still effective outside the allowlist.")
    if denied.get("kbdinteractiveauthentication") != "no":
        raise UserPasswordPolicyError("Keyboard-interactive is still effective outside the allowlist.")
    if denied.get("authenticationmethods") != "publickey":
        raise UserPasswordPolicyError("Outside the allowlist the account is not key-only.")


def _backup(
    username: str,
    paths: UserPasswordPolicyPaths,
) -> tuple[Path, bool, bool]:
    live = managed_sshd_path(username, paths)
    legacy = legacy_sshd_path(username, paths)
    stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    target = paths.backups / f"{stamp}-{username}-{uuid4().hex[:8]}"
    target.mkdir(parents=True, mode=0o700, exist_ok=False)
    os.chmod(target, 0o700)
    live_existed = live.exists()
    legacy_existed = legacy.exists()
    for path, backup_name in (
        (live, "managed.conf"),
        (legacy, "legacy-90.conf"),
    ):
        if not path.exists():
            continue
        if path.is_symlink() or not path.is_file():
            raise UserPasswordPolicyError(f"Unsafe managed sshd path: {path}")
        shutil.copy2(path, target / backup_name)
    return target, live_existed, legacy_existed


def _restore(
    username: str,
    backup: Path,
    live_existed: bool,
    legacy_existed: bool,
    paths: UserPasswordPolicyPaths,
    *,
    runner: Runner,
) -> None:
    live = managed_sshd_path(username, paths)
    legacy = legacy_sshd_path(username, paths)
    if live_existed:
        shutil.copy2(backup / "managed.conf", live)
    elif live.exists():
        live.unlink()
    if legacy_existed:
        shutil.copy2(backup / "legacy-90.conf", legacy)
    elif legacy.exists():
        legacy.unlink()
    runner(["sshd", "-t"], check=True, timeout=15)
    _reload_sshd(runner=runner)


def apply_policy(
    username: str,
    policy: UserPasswordPolicy,
    *,
    paths: UserPasswordPolicyPaths = UserPasswordPolicyPaths(),
    runner: Runner = _run,
) -> ApplyResult:
    name = _validate_username(username)
    normalized = _normalize_policy(policy)

    if normalized.mode == MODE_DISABLED and authorized_key_count(name) < 1:
        raise UserPasswordPolicyError(
            "Password login cannot be disabled until the user has an enabled SSH key."
        )
    if normalized.mode == MODE_SOURCES and totp_user_enabled(name):
        raise UserPasswordPolicyError(
            "Source-restricted password login cannot be combined with active key+TOTP."
        )

    candidate = render_sshd(name, normalized)
    live = managed_sshd_path(name, paths)
    current = ""
    if live.exists():
        if live.is_symlink() or not live.is_file():
            raise UserPasswordPolicyError(f"Unsafe managed sshd path: {live}")
        current = live.read_text(encoding="utf-8")
    legacy = legacy_sshd_path(name, paths)
    if (
        not legacy.exists()
        and (current == candidate or (not candidate and not live.exists()))
    ):
        validate_effective(name, normalized, runner=runner)
        return ApplyResult("NO_CHANGE")

    backup, live_existed, legacy_existed = _backup(name, paths)
    mutation_started = False
    try:
        mutation_started = True
        if candidate:
            _atomic_write(live, candidate, 0o644)
        elif live.exists():
            live.unlink()
        if legacy.exists():
            legacy.unlink()
        touch_runtime_operation()
        runner(["sshd", "-t"], check=True, timeout=15)
        _reload_sshd(runner=runner)
        touch_runtime_operation()
        validate_effective(name, normalized, runner=runner)
        return ApplyResult("APPLIED", str(backup))
    except Exception:
        if mutation_started:
            _restore(
                name,
                backup,
                live_existed,
                legacy_existed,
                paths,
                runner=runner,
            )
        raise


def live_status(
    username: str,
    policy: UserPasswordPolicy,
    *,
    paths: UserPasswordPolicyPaths = UserPasswordPolicyPaths(),
    runner: Runner = _run,
) -> str:
    name = _validate_username(username)
    normalized = _normalize_policy(policy)
    candidate = render_sshd(name, normalized)
    live = managed_sshd_path(name, paths)
    legacy = legacy_sshd_path(name, paths)
    if legacy.exists():
        return "pending"
    if not live.exists():
        if normalized.mode == MODE_INHERIT:
            return "effective"
        return "pending"
    if live.is_symlink() or not live.is_file():
        return "error"
    try:
        current = live.read_text(encoding="utf-8")
    except OSError:
        return "error"
    if current != candidate:
        return "pending"
    try:
        validate_effective(name, normalized, runner=runner)
    except UserPasswordPolicyError:
        return "error"
    return "effective"
