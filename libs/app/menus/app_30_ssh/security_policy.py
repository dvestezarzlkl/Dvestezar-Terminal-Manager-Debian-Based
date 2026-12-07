"""Guarded root SSH source policy for SSH Manager.

The live sshd mutation is always protected by an independent systemd rollback
and a fresh direct-root SSH acknowledgement.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time
from typing import Callable, Mapping
from uuid import uuid4

from libs.JBLibs.session_ack import clear_pending_ack, create_pending_ack
from libs.JBLibs.ssh_security import authorized_key_count, inspect_admin_accounts
from libs.app.network_lists import NetworkListError, load as load_network_lists
from libs.app.runtime_lock import touch_runtime_operation


class RootSshPolicyError(RuntimeError):
    pass


@dataclass(frozen=True)
class RootSshPolicy:
    enabled: bool = False
    source_lists: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class SshSecurityPaths:
    config: Path = Path("/etc/jb_sys_apps/ssh_security.json")
    managed_sshd: Path = Path("/etc/ssh/sshd_config.d/00-jb-sys-apps-security.conf")
    backups: Path = Path("/var/backups/jb_sys_apps/ssh")
    pending_ack: Path = Path("/run/jb_sys_apps/ssh/pending_ack.json")


@dataclass(frozen=True)
class ApplyResult:
    status: str
    backup: str = ""


Runner = Callable[..., subprocess.CompletedProcess[str]]
Acknowledge = Callable[[str, float], bool]


def _run(args: list[str], *, check: bool = False, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args, text=True, capture_output=True, check=check, timeout=timeout
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RootSshPolicyError(f"Command failed: {args[0]}") from exc


def _atomic_write(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise RootSshPolicyError(f"Unsafe directory: {path.parent}")
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise RootSshPolicyError(f"Unsafe file: {path}")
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


def load_policy(paths: SshSecurityPaths = SshSecurityPaths()) -> RootSshPolicy:
    path = paths.config
    if not path.exists():
        return RootSshPolicy()
    if path.is_symlink() or not path.is_file():
        raise RootSshPolicyError(f"Unsafe SSH security config: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RootSshPolicyError("Cannot read SSH security configuration.") from exc
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise RootSshPolicyError("Unsupported SSH security configuration.")
    root = raw.get("root", {})
    if not isinstance(root, dict):
        raise RootSshPolicyError("Invalid root SSH policy.")
    refs = root.get("source_lists", [])
    direct = root.get("sources", [])
    if not isinstance(refs, list) or not all(isinstance(v, str) for v in refs):
        raise RootSshPolicyError("Invalid root source-list references.")
    if not isinstance(direct, list) or not all(isinstance(v, str) for v in direct):
        raise RootSshPolicyError("Invalid root direct sources.")
    return RootSshPolicy(bool(root.get("enabled", False)), tuple(refs), tuple(direct))


def save_policy(policy: RootSshPolicy, paths: SshSecurityPaths = SshSecurityPaths()) -> None:
    resolve_sources(policy)
    payload = json.dumps({
        "version": 1,
        "root": {
            "enabled": bool(policy.enabled),
            "source_lists": list(policy.source_lists),
            "sources": list(policy.sources),
        },
    }, indent=2, sort_keys=True) + "\n"
    _atomic_write(paths.config, payload, 0o600)


def resolve_sources(policy: RootSshPolicy) -> tuple[str, ...]:
    try:
        values = load_network_lists().resolve(policy.source_lists, policy.sources)
    except NetworkListError as exc:
        raise RootSshPolicyError(str(exc)) from exc
    normalized: list[str] = []
    for value in values:
        network = ip_network(value, strict=False)
        if network.prefixlen == 0:
            raise RootSshPolicyError("A /0 source would defeat root source restriction.")
        normalized.append(str(network))
    if policy.enabled and not normalized:
        raise RootSshPolicyError("Enabled root policy requires at least one source network.")
    return tuple(normalized)


def render_root_sshd(policy: RootSshPolicy) -> str:
    if not policy.enabled:
        raise RootSshPolicyError("Root SSH policy is not enabled.")
    sources = resolve_sources(policy)
    source_expr = ",".join(sources)
    return (
        "# Managed by SysApps SSH Manager - do not edit manually\n"
        f"Match User root Address {source_expr}\n"
        "    PermitRootLogin prohibit-password\n"
        "    PubkeyAuthentication yes\n"
        "    PasswordAuthentication no\n"
        "    KbdInteractiveAuthentication no\n"
        "    AuthenticationMethods publickey\n"
        "\n"
        "Match User root\n"
        "    PermitRootLogin no\n"
        "\n"
        "Match all\n"
    )


def fallback_admins() -> tuple[str, ...]:
    result: list[str] = []
    for account in inspect_admin_accounts():
        if account.uid0 or account.authorized_keys < 1:
            continue
        if account.effective_sudo is True or account.sudo_group:
            result.append(account.username)
    return tuple(result)


def _client_address(env: Mapping[str, str] | None = None) -> str:
    source = os.environ if env is None else env
    parts = str(source.get("SSH_CONNECTION", "")).split()
    return parts[0] if len(parts) >= 4 else ""


def _source_contains(sources: tuple[str, ...], address: str) -> bool:
    if not address:
        return True
    try:
        client = ip_address(address)
    except ValueError:
        return False
    return any(client in ip_network(value, strict=False) for value in sources)


def preflight(policy: RootSshPolicy, *, env: Mapping[str, str] | None = None) -> tuple[str, ...]:
    sources = resolve_sources(policy)
    if authorized_key_count("root") < 1:
        raise RootSshPolicyError("Root has no authorized SSH key.")
    rescue = fallback_admins()
    if not rescue:
        raise RootSshPolicyError("No non-root SSH-key administrator with sudo was found.")
    client = _client_address(env)
    if client and not _source_contains(sources, client):
        raise RootSshPolicyError("Current SSH client address is not in the new root allowlist.")
    return rescue


def _effective(
    address: str,
    *,
    runner: Runner,
) -> dict[str, str]:
    result = runner(
        ["sshd", "-T", "-C", f"user=root,host=localhost,addr={address}"],
        check=True,
        timeout=15,
    )
    values: dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        key, sep, value = line.partition(" ")
        if sep:
            values[key.strip().lower()] = value.strip()
    return values


def _allowed_probe(network: str) -> str:
    return str(ip_network(network, strict=False).network_address)


def _denied_probe(sources: tuple[str, ...]) -> str:
    candidates = ("198.51.100.1", "203.0.113.1", "192.0.2.1", "2001:db8::1", "::1")
    for candidate in candidates:
        if not _source_contains(sources, candidate):
            return candidate
    raise RootSshPolicyError("Cannot find a safe denied-address probe.")


def validate_effective(policy: RootSshPolicy, *, runner: Runner = _run) -> None:
    sources = resolve_sources(policy)
    for network in sources:
        values = _effective(_allowed_probe(network), runner=runner)
        if values.get("permitrootlogin") != "prohibit-password":
            raise RootSshPolicyError("Allowed source does not have root key-only access.")
        if values.get("pubkeyauthentication") != "yes":
            raise RootSshPolicyError("Public-key authentication is not effective for root.")
        if values.get("passwordauthentication") != "no":
            raise RootSshPolicyError("Password authentication is still effective for root.")
        if values.get("authenticationmethods") != "publickey":
            raise RootSshPolicyError("Root authentication method is not exactly publickey.")
    denied = _effective(_denied_probe(sources), runner=runner)
    if denied.get("permitrootlogin") != "no":
        raise RootSshPolicyError("Root is not denied outside the allowlist.")


def _backup(paths: SshSecurityPaths) -> tuple[Path, bool]:
    stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    target = paths.backups / f"{stamp}-{uuid4().hex[:8]}"
    target.mkdir(parents=True, mode=0o700, exist_ok=False)
    os.chmod(target, 0o700)
    existed = paths.managed_sshd.exists()
    if existed:
        if paths.managed_sshd.is_symlink() or not paths.managed_sshd.is_file():
            raise RootSshPolicyError("Managed sshd path is unsafe.")
        shutil.copy2(paths.managed_sshd, target / "managed.conf")
    return target, existed


def _rollback_script(paths: SshSecurityPaths, backup: Path, existed: bool) -> str:
    commands = ["set -eu"]
    if existed:
        commands.append(
            "cp -p -- " + shlex.quote(str(backup / "managed.conf")) + " " +
            shlex.quote(str(paths.managed_sshd))
        )
    else:
        commands.append("rm -f -- " + shlex.quote(str(paths.managed_sshd)))
    commands.append("sshd -t")
    commands.append("(systemctl reload ssh.service || systemctl reload sshd.service)")
    return "; ".join(commands)


def _arm_rollback(
    paths: SshSecurityPaths,
    backup: Path,
    existed: bool,
    *,
    seconds: int,
    runner: Runner,
) -> tuple[str, float]:
    if not 30 <= seconds <= 600:
        raise RootSshPolicyError("Rollback timeout must be 30..600 seconds.")
    unit = "jb-sys-apps-ssh-rollback-" + uuid4().hex[:12]
    expires = time.time() + float(seconds)
    runner([
        "systemd-run", "--quiet", "--unit", unit, "--on-active", f"{seconds}s",
        "--timer-property=AccuracySec=1s", "/bin/bash", "-c",
        _rollback_script(paths, backup, existed),
    ], check=True, timeout=20)
    return unit, expires


def _cancel_rollback(unit: str, *, runner: Runner) -> None:
    runner(["systemctl", "stop", f"{unit}.timer", f"{unit}.service"], check=False, timeout=15)
    runner(["systemctl", "reset-failed", f"{unit}.service"], check=False, timeout=15)


def _reload_sshd(*, runner: Runner) -> None:
    result = runner(["systemctl", "reload", "ssh.service"], check=False, timeout=20)
    if result.returncode != 0:
        runner(["systemctl", "reload", "sshd.service"], check=True, timeout=20)


def _restore(
    paths: SshSecurityPaths,
    backup: Path,
    existed: bool,
    *,
    runner: Runner,
) -> None:
    if existed:
        shutil.copy2(backup / "managed.conf", paths.managed_sshd)
    elif paths.managed_sshd.exists():
        paths.managed_sshd.unlink()
    runner(["sshd", "-t"], check=True, timeout=15)
    _reload_sshd(runner=runner)


def apply_root_policy(
    policy: RootSshPolicy,
    *,
    acknowledge: Acknowledge,
    rollback_seconds: int = 90,
    paths: SshSecurityPaths = SshSecurityPaths(),
    runner: Runner = _run,
    env: Mapping[str, str] | None = None,
) -> ApplyResult:
    preflight(policy, env=env)
    touch_runtime_operation()
    candidate = render_root_sshd(policy)
    current = ""
    if paths.managed_sshd.is_file() and not paths.managed_sshd.is_symlink():
        current = paths.managed_sshd.read_text(encoding="utf-8")
    if current == candidate:
        validate_effective(policy, runner=runner)
        return ApplyResult("NO_CHANGE")

    backup, existed = _backup(paths)
    unit, expires = _arm_rollback(
        paths, backup, existed, seconds=rollback_seconds, runner=runner
    )
    touch_runtime_operation()
    token = ""
    mutation_started = False
    try:
        token = create_pending_ack(
            paths.pending_ack,
            expires_at=expires,
            rollback_unit=unit,
            expected_user="root",
            purpose="ssh-root-policy",
            env=env,
        )
        _atomic_write(paths.managed_sshd, candidate, 0o644)
        mutation_started = True
        runner(["sshd", "-t"], check=True, timeout=15)
        validate_effective(policy, runner=runner)
        touch_runtime_operation()
        _reload_sshd(runner=runner)
        touch_runtime_operation()
        if not acknowledge(token, expires):
            _restore(paths, backup, existed, runner=runner)
            _cancel_rollback(unit, runner=runner)
            return ApplyResult("ROLLED_BACK", str(backup))
        live = paths.managed_sshd.read_text(encoding="utf-8")
        if sha256(live.encode("utf-8")).digest() != sha256(candidate.encode("utf-8")).digest():
            raise RootSshPolicyError("Managed sshd configuration changed before finalization.")
        validate_effective(policy, runner=runner)
        touch_runtime_operation()
        _cancel_rollback(unit, runner=runner)
        return ApplyResult("APPLIED", str(backup))
    except Exception:
        if mutation_started:
            try:
                _restore(paths, backup, existed, runner=runner)
            except Exception:
                # Keep the independent systemd rollback armed if manual restore fails.
                raise
            else:
                _cancel_rollback(unit, runner=runner)
        else:
            _cancel_rollback(unit, runner=runner)
        raise
    finally:
        if token:
            clear_pending_ack(token, path=paths.pending_ack)
