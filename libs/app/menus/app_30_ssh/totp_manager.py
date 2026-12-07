"""Optional per-user SSH TOTP management without changing ordinary SFTP users."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import glob
import grp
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

from libs.JBLibs.session_ack import clear_pending_ack, create_pending_ack
from libs.JBLibs.ssh_security import authorized_key_count, totp_state


TOTP_GROUP = "jb-ssh-totp"


class TotpManagerError(RuntimeError):
    pass


@dataclass(frozen=True)
class TotpPaths:
    pam_sshd: Path = Path("/etc/pam.d/sshd")
    sshd_group: Path = Path("/etc/ssh/sshd_config.d/01-jb-sys-apps-totp.conf")
    backups: Path = Path("/var/backups/jb_sys_apps/ssh-totp")
    pending_ack: Path = Path("/run/jb_sys_apps/ssh/pending_ack.json")


@dataclass(frozen=True)
class TotpApplyResult:
    status: str
    backup: str = ""


Runner = Callable[..., subprocess.CompletedProcess[str]]
Acknowledge = Callable[[str, float], bool]


def _run(args: list[str], *, check: bool = False, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args, text=True, capture_output=True, check=check, timeout=timeout
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TotpManagerError(f"Command failed: {args[0]}") from exc


def package_installed() -> bool:
    state = totp_state("root")
    return state.package_installed and state.pam_module_installed


def install_package(*, runner: Runner = _run) -> None:
    result = runner(
        ["apt-get", "install", "-y", "libpam-google-authenticator"],
        check=False,
        timeout=180,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise TotpManagerError(detail or "libpam-google-authenticator installation failed.")


def initialize_user(username: str) -> None:
    try:
        user = pwd.getpwnam(username)
    except KeyError as exc:
        raise TotpManagerError(f"Unknown user: {username}") from exc
    if username == "root":
        raise TotpManagerError(
            "Root TOTP activation is not enabled yet; keep root on guarded key-only source restriction."
        )
    if not package_installed():
        raise TotpManagerError("Install libpam-google-authenticator first.")
    result = subprocess.run([
        "runuser", "-u", username, "--", "google-authenticator"
    ], check=False)
    if result.returncode != 0:
        raise TotpManagerError("google-authenticator setup was not completed.")
    state = totp_state(username)
    if not state.user_secret_present or not state.user_secret_safe:
        raise TotpManagerError("TOTP secret was not created with safe ownership/permissions.")


def _module_exists(name: str) -> bool:
    patterns = (f"/lib/security/{name}", f"/lib/*/security/{name}",
                f"/usr/lib/security/{name}", f"/usr/lib/*/security/{name}")
    return any(glob.glob(pattern) for pattern in patterns)


def _pam_block() -> str:
    return "\n".join([
        "# BEGIN JB_SYS_APPS_SSH_TOTP",
        f"auth [success=1 default=ignore] pam_succeed_if.so user ingroup {TOTP_GROUP}",
        "auth substack common-auth",
        f"auth [success=1 default=ignore] pam_succeed_if.so user notingroup {TOTP_GROUP}",
        "auth required pam_google_authenticator.so",
        "# END JB_SYS_APPS_SSH_TOTP",
    ])


def render_pam(current: str) -> str:
    begin = "# BEGIN JB_SYS_APPS_SSH_TOTP"
    end = "# END JB_SYS_APPS_SSH_TOTP"
    if begin in current or end in current:
        if current.count(begin) != 1 or current.count(end) != 1:
            raise TotpManagerError("Existing managed PAM block is malformed.")
        start = current.index(begin)
        stop = current.index(end, start) + len(end)
        return current[:start] + _pam_block() + current[stop:]
    candidates = ("@include common-auth", "auth include common-auth")
    matches = [line for line in candidates if current.splitlines().count(line) == 1]
    if len(matches) != 1:
        raise TotpManagerError("Cannot identify exactly one SSH common-auth line.")
    return current.replace(matches[0], _pam_block(), 1)


def render_sshd_group() -> str:
    return (
        "# Managed by SysApps SSH Manager - per-user TOTP group\n"
        f"Match Group {TOTP_GROUP}\n"
        "    PubkeyAuthentication yes\n"
        "    PasswordAuthentication no\n"
        "    KbdInteractiveAuthentication yes\n"
        "    AuthenticationMethods publickey,keyboard-interactive:pam\n"
        "\n"
        "Match all\n"
    )


def _atomic_write(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise TotpManagerError(f"Unsafe directory: {path.parent}")
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise TotpManagerError(f"Unsafe file: {path}")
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


def _group_exists() -> bool:
    try:
        grp.getgrnam(TOTP_GROUP)
        return True
    except KeyError:
        return False


def user_enabled(username: str) -> bool:
    try:
        group = grp.getgrnam(TOTP_GROUP)
        user = pwd.getpwnam(username)
    except KeyError:
        return False
    return username in group.gr_mem or user.pw_gid == group.gr_gid


def _ensure_group(username: str, *, runner: Runner) -> bool:
    existed = _group_exists()
    if not existed:
        runner(["groupadd", "--system", TOTP_GROUP], check=True, timeout=20)
    if not user_enabled(username):
        runner(["usermod", "-aG", TOTP_GROUP, username], check=True, timeout=20)
    return existed


def _remove_group_member(username: str, *, runner: Runner) -> None:
    if not _group_exists() or not user_enabled(username):
        return
    runner(["gpasswd", "-d", username, TOTP_GROUP], check=False, timeout=20)


def _backup(paths: TotpPaths) -> tuple[Path, bool]:
    if paths.pam_sshd.is_symlink() or not paths.pam_sshd.is_file():
        raise TotpManagerError("Unsafe or missing /etc/pam.d/sshd.")
    stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    target = paths.backups / f"{stamp}-{uuid4().hex[:8]}"
    target.mkdir(parents=True, mode=0o700, exist_ok=False)
    os.chmod(target, 0o700)
    shutil.copy2(paths.pam_sshd, target / "pam-sshd")
    sshd_existed = paths.sshd_group.exists()
    if sshd_existed:
        if paths.sshd_group.is_symlink() or not paths.sshd_group.is_file():
            raise TotpManagerError("Unsafe managed TOTP sshd file.")
        shutil.copy2(paths.sshd_group, target / "sshd-group.conf")
    return target, sshd_existed


def _rollback_script(
    username: str,
    paths: TotpPaths,
    backup: Path,
    sshd_existed: bool,
    was_enabled: bool,
) -> str:
    commands = [
        "set -eu",
        "cp -p -- " + shlex.quote(str(backup / "pam-sshd")) + " " + shlex.quote(str(paths.pam_sshd)),
    ]
    if sshd_existed:
        commands.append(
            "cp -p -- " + shlex.quote(str(backup / "sshd-group.conf")) + " " +
            shlex.quote(str(paths.sshd_group))
        )
    else:
        commands.append("rm -f -- " + shlex.quote(str(paths.sshd_group)))
    if not was_enabled:
        commands.append(
            "gpasswd -d " + shlex.quote(username) + " " +
            shlex.quote(TOTP_GROUP) + " >/dev/null 2>&1 || true"
        )
    commands.append("sshd -t")
    commands.append("(systemctl reload ssh.service || systemctl reload sshd.service)")
    return "; ".join(commands)


def _arm_rollback(
    username: str,
    paths: TotpPaths,
    backup: Path,
    sshd_existed: bool,
    was_enabled: bool,
    *,
    seconds: int,
    runner: Runner,
) -> tuple[str, float]:
    if not 30 <= seconds <= 600:
        raise TotpManagerError("Rollback timeout must be 30..600 seconds.")
    unit = "jb-sys-apps-totp-rollback-" + uuid4().hex[:12]
    expires = time.time() + seconds
    runner([
        "systemd-run", "--quiet", "--unit", unit, "--on-active", f"{seconds}s",
        "--timer-property=AccuracySec=1s", "/bin/bash", "-c",
        _rollback_script(
            username, paths, backup, sshd_existed, was_enabled
        ),
    ], check=True, timeout=20)
    return unit, expires


def _cancel(unit: str, *, runner: Runner) -> None:
    runner(["systemctl", "stop", f"{unit}.timer", f"{unit}.service"], check=False, timeout=15)
    runner(["systemctl", "reset-failed", f"{unit}.service"], check=False, timeout=15)


def _reload(*, runner: Runner) -> None:
    result = runner(["systemctl", "reload", "ssh.service"], check=False, timeout=20)
    if result.returncode != 0:
        runner(["systemctl", "reload", "sshd.service"], check=True, timeout=20)


def _restore(
    username: str,
    paths: TotpPaths,
    backup: Path,
    sshd_existed: bool,
    was_enabled: bool,
    *,
    runner: Runner,
) -> None:
    shutil.copy2(backup / "pam-sshd", paths.pam_sshd)
    if sshd_existed:
        shutil.copy2(backup / "sshd-group.conf", paths.sshd_group)
    elif paths.sshd_group.exists():
        paths.sshd_group.unlink()
    if not was_enabled:
        _remove_group_member(username, runner=runner)
    runner(["sshd", "-t"], check=True, timeout=15)
    _reload(runner=runner)


def _validate_effective(username: str, *, runner: Runner) -> None:
    result = runner([
        "sshd", "-T", "-C", f"user={username},host=localhost,addr=127.0.0.1"
    ], check=True, timeout=15)
    values = {}
    for line in (result.stdout or "").splitlines():
        key, sep, value = line.partition(" ")
        if sep:
            values[key.strip().lower()] = value.strip()
    expected = {
        "usepam": "yes",
        "pubkeyauthentication": "yes",
        "passwordauthentication": "no",
        "kbdinteractiveauthentication": "yes",
        "authenticationmethods": "publickey,keyboard-interactive:pam",
    }
    for key, value in expected.items():
        if values.get(key) != value:
            raise TotpManagerError(f"Effective sshd {key} is not {value}.")


def enable_user(
    username: str,
    *,
    acknowledge: Acknowledge,
    rollback_seconds: int = 90,
    paths: TotpPaths = TotpPaths(),
    runner: Runner = _run,
    env: Mapping[str, str] | None = None,
) -> TotpApplyResult:
    if username == "root":
        raise TotpManagerError("Root TOTP must be integrated with guarded root policy.")
    try:
        pwd.getpwnam(username)
    except KeyError as exc:
        raise TotpManagerError(f"Unknown user: {username}") from exc
    state = totp_state(username)
    if not state.package_installed or not state.pam_module_installed:
        raise TotpManagerError("Install libpam-google-authenticator first.")
    if not state.user_secret_present or not state.user_secret_safe:
        raise TotpManagerError("Create a safe user TOTP secret first.")
    if authorized_key_count(username) < 1:
        raise TotpManagerError("TOTP activation requires at least one authorized SSH key.")
    try:
        sudo_group = grp.getgrnam("sudo")
        user = pwd.getpwnam(username)
        can_ack = username in sudo_group.gr_mem or user.pw_gid == sudo_group.gr_gid
    except KeyError:
        can_ack = False
    if not can_ack:
        raise TotpManagerError(
            "TOTP guarded activation is limited to sudo administrators."
        )
    if not _module_exists("pam_succeed_if.so"):
        raise TotpManagerError("pam_succeed_if.so is unavailable.")
    if paths.pam_sshd.is_symlink() or not paths.pam_sshd.is_file():
        raise TotpManagerError("Unsafe or missing /etc/pam.d/sshd.")
    current_pam = paths.pam_sshd.read_text(encoding="utf-8")
    pam_candidate = render_pam(current_pam)
    sshd_candidate = render_sshd_group()
    if user_enabled(username) and paths.sshd_group.is_file() and _pam_block() in current_pam:
        _validate_effective(username, runner=runner)
        return TotpApplyResult("NO_CHANGE")

    was_enabled = user_enabled(username)
    backup, sshd_existed = _backup(paths)
    unit, expires = _arm_rollback(
        username,
        paths,
        backup,
        sshd_existed,
        was_enabled,
        seconds=rollback_seconds,
        runner=runner,
    )
    token = ""
    mutation_started = False
    try:
        token = create_pending_ack(
            paths.pending_ack,
            expires_at=expires,
            rollback_unit=unit,
            expected_user=username,
            purpose="ssh-user-totp",
            env=env,
        )
        mutation_started = True
        _atomic_write(paths.pam_sshd, pam_candidate, 0o644)
        _atomic_write(paths.sshd_group, sshd_candidate, 0o644)
        runner(["sshd", "-t"], check=True, timeout=15)
        _reload(runner=runner)
        # Only after both PAM and sshd are valid/live may membership activate TOTP.
        _ensure_group(username, runner=runner)
        _validate_effective(username, runner=runner)
        if not acknowledge(token, expires):
            _restore(
                username,
                paths,
                backup,
                sshd_existed,
                was_enabled,
                runner=runner,
            )
            _cancel(unit, runner=runner)
            return TotpApplyResult("ROLLED_BACK", str(backup))
        _validate_effective(username, runner=runner)
        _cancel(unit, runner=runner)
        return TotpApplyResult("APPLIED", str(backup))
    except Exception:
        if mutation_started:
            try:
                _restore(
                    username,
                    paths,
                    backup,
                    sshd_existed,
                    was_enabled,
                    runner=runner,
                )
            except Exception:
                # Keep the independent systemd rollback armed if manual restore fails.
                raise
            else:
                _cancel(unit, runner=runner)
        else:
            _cancel(unit, runner=runner)
        raise
    finally:
        if token:
            clear_pending_ack(token, path=paths.pending_ack)


def disable_user(username: str, *, runner: Runner = _run) -> bool:
    if username == "root":
        raise TotpManagerError("Root TOTP must be changed through guarded root policy.")
    enabled = user_enabled(username)
    if enabled:
        _remove_group_member(username, runner=runner)
    return enabled
