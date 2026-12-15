"""Guarded, manual UFW mutation for Firewall Manager.

This is the only module in app_40_firewall allowed to write /etc/ufw or invoke
live UFW enable/reload/disable commands. Hub collectors must never import it.
"""
from __future__ import annotations

from libs.app.runtime_lock import touch_runtime_operation
from libs.JBLibs.ssh_security import get_ssh_ports
from libs.JBLibs.session_ack import current_session_info
from libs.JBLibs.managed_fs import ManagedFsError, ensure_managed_file

from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import time
from typing import Callable
from uuid import uuid4

from .ack import clear_pending_ack, create_pending_ack
from .compiler import (
    CandidateResult,
    CompiledFirewall,
    build_candidate,
    compile_firewall,
    managed_digest,
)
from .config import FirewallConfig, normalize_config
from .hub_provider import inspect_ufw_service
from .policy import FirewallPolicyError
from .ufw_console import (
    UfwAddPort,
    UfwAddService,
    UfwPortSpec,
    build_ufw_add_args,
    filter_ss_listeners,
    filter_table_rules,
    native_rule_matches_specs,
    port_specs_for_query,
)
from .ssh_safety import (
    SshManagementPath,
    configured_ssh_paths,
    current_ssh_path,
    managed_change_requires_ssh_ack,
    missing_activation_ssh_ports,
    native_rule_requires_ssh_ack,
)


class FirewallApplyError(RuntimeError):
    pass


@dataclass(frozen=True)
class ApplyPaths:
    before4: Path = Path("/etc/ufw/before.rules")
    before6: Path = Path("/etc/ufw/before6.rules")
    state: Path = Path("/var/lib/jb_sys_apps/firewall/state.json")
    backups: Path = Path("/var/lib/jb_sys_apps/firewall/backups")
    pending_ack: Path = Path("/run/jb_sys_apps/firewall/pending_ack.json")
    user4: Path = Path("/etc/ufw/user.rules")
    user6: Path = Path("/etc/ufw/user6.rules")
    defaults: Path = Path("/etc/default/ufw")


@dataclass(frozen=True)
class ApplyPlan:
    compiled: CompiledFirewall
    ipv4: CandidateResult
    ipv6: CandidateResult | None

    @property
    def changed(self) -> bool:
        return self.ipv4.changed or bool(self.ipv6 and self.ipv6.changed)


@dataclass(frozen=True)
class ApplyResult:
    status: str
    changed_files: bool
    activated: bool
    backup_dir: str = ""


@dataclass(frozen=True)
class FirewallApplyInspection:
    plan: ApplyPlan
    service_status: str
    before4_hash: str
    before6_hash: str


@dataclass(frozen=True)
class UfwNumberedRule:
    number: int
    text: str


@dataclass(frozen=True)
class UfwDeleteResult:
    status: str
    remaining: tuple[UfwNumberedRule, ...]
    backup_dir: str
    ssh_ack_required: bool


@dataclass(frozen=True)
class UfwAddResult:
    status: str
    rules: tuple[UfwNumberedRule, ...]
    command: tuple[str, ...]
    output: str = ""


@dataclass(frozen=True)
class UfwPortDiagnostics:
    query: str
    profile_info: str
    specs: tuple[UfwPortSpec, ...]
    listeners: tuple[str, ...]
    native_rules: tuple[UfwNumberedRule, ...]
    ipv4_rules: tuple[str, ...]
    ipv6_rules: tuple[str, ...]


@dataclass(frozen=True)
class LiveFirewallRules:
    """Diagnostic report, not a single iptables-restore input file."""
    text: str
    errors: tuple[str, ...] = ()


Runner = Callable[..., subprocess.CompletedProcess[str]]
Acknowledge = Callable[[str, float], bool]


def _run(
    args: list[str],
    *,
    input_text: str | None = None,
    check: bool = True,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            input=input_text,
            text=True,
            capture_output=True,
            check=check,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        detail = ""
        if isinstance(exc, subprocess.CalledProcessError):
            detail = (exc.stderr or exc.stdout or "").strip()
        raise FirewallApplyError(
            f"Command failed: {args[0]}" + (f": {detail}" if detail else "")
        ) from exc


def _binary(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise FirewallApplyError(f"Required command is not available: {name}")
    return found


_UFW_NUMBERED_RULE_RE = re.compile(r"^\s*\[\s*(\d+)\]\s+(.+?)\s*$")


def _parse_numbered_ufw_rules(output: str) -> tuple[UfwNumberedRule, ...]:
    rules: list[UfwNumberedRule] = []
    for raw_line in output.splitlines():
        if not raw_line.lstrip().startswith("["):
            continue
        match = _UFW_NUMBERED_RULE_RE.match(raw_line)
        if match is None:
            raise FirewallApplyError(
                f"Cannot safely parse numbered UFW rule: {raw_line.strip()}"
            )
        number = int(match.group(1))
        text = re.sub(r"\s+", " ", match.group(2).strip())
        if not text:
            raise FirewallApplyError("Numbered UFW rule has an empty description.")
        rules.append(UfwNumberedRule(number, text))

    expected = list(range(1, len(rules) + 1))
    if [rule.number for rule in rules] != expected:
        raise FirewallApplyError(
            "Numbered UFW rule list is not sequential; refusing mutation."
        )
    return tuple(rules)


def list_numbered_ufw_rules(
    *,
    runner: Runner = _run,
) -> tuple[UfwNumberedRule, ...]:
    ufw = _binary("ufw")
    result = runner(
        [ufw, "status", "numbered"],
        check=True,
        timeout=20,
    )
    return _parse_numbered_ufw_rules(result.stdout or "")


def ufw_app_list(*, runner: Runner = _run) -> str:
    ufw = _binary("ufw")
    result = runner([ufw, "app", "list"], check=True, timeout=20)
    return (result.stdout or "").strip()


def ufw_app_info(profile: str, *, runner: Runner = _run) -> str:
    name = str(profile).strip()
    if not name:
        raise FirewallApplyError("UFW application profile name is empty.")
    ufw = _binary("ufw")
    result = runner([ufw, "app", "info", name], check=True, timeout=20)
    return (result.stdout or "").strip()


def ufw_version(*, runner: Runner = _run) -> str:
    ufw = _binary("ufw")
    result = runner([ufw, "--version"], check=True, timeout=15)
    output = (result.stdout or result.stderr or "").strip()
    if not output:
        return ""
    first_line = output.splitlines()[0].strip()
    match = re.match(r"(?i)^ufw\s+(.+)$", first_line)
    return match.group(1).strip() if match else first_line


def collect_live_firewall_rules(*, runner: Runner = _run) -> LiveFirewallRules:
    """Read kernel rulesets, not the desired firewall.json or disk rules."""
    sections = [
        ("ufw status verbose", ("ufw", "status", "verbose")),
        ("iptables-save -c", ("iptables-save", "-c")),
        ("ip6tables-save -c", ("ip6tables-save", "-c")),
    ]
    if shutil.which("nft"):
        sections.append(("nft list ruleset", ("nft", "list", "ruleset")))
    errors: list[str] = []
    output: list[str] = []
    for label, argv in sections:
        output.append(f"# --- {label} ---")
        try:
            result = runner([_binary(argv[0]), *argv[1:]], check=True, timeout=30)
            output.append((result.stdout or "").rstrip() or "# (no output)")
        except FirewallApplyError as exc:
            errors.append(label)
            output.append(f"# ERROR: {exc}")
        output.append("")
    if len(sections) == 3:
        output.append("# nft: executable not available; nft-native tables not inspected.")
    header = [
        "# SysApps live firewall diagnostic snapshot",
        "# Collected: " + datetime.now().astimezone().isoformat(),
        "# Report only; do not pass the combined report to a restore command.",
        "# PARTIAL: " + ", ".join(errors) if errors else "# Collected sources: OK",
        "",
    ]
    return LiveFirewallRules("\n".join(header + output) + "\n", tuple(errors))


def export_live_firewall_rules(
    snapshot: LiveFirewallRules,
    *,
    path: Path = Path("/tmp/cur_fw.rules"),
) -> Path:
    """Atomically publish a private diagnostic report; never follow a link."""
    try:
        try:
            info = path.lstat()
        except FileNotFoundError:
            info = None
        if info is not None and (
            not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise FirewallApplyError(f"Unsafe firewall report target: {path}")
        ensure_managed_file(
            path, snapshot.text.encode("utf-8"),
            mode=0o600, uid=os.geteuid(), max_file_bytes=16 * 1024 * 1024,
        )
    except (OSError, UnicodeError, ManagedFsError) as exc:
        raise FirewallApplyError(f"Cannot export firewall report: {exc}") from exc
    return path


def add_native_ufw_rule(
    spec: UfwAddPort | UfwAddService,
    *,
    runner: Runner = _run,
) -> UfwAddResult:
    if isinstance(spec, UfwAddService):
        # Fail before mutation if the requested profile does not exist.
        ufw_app_info(spec.profile, runner=runner)

    before = list_numbered_ufw_rules(runner=runner)
    ufw = _binary("ufw")
    args = build_ufw_add_args(spec)
    runner([ufw, "--dry-run", *args], check=True, timeout=20)
    result = runner([ufw, *args], check=True, timeout=30)
    after = list_numbered_ufw_rules(runner=runner)

    before_counts = Counter(item.text for item in before)
    after_counts = Counter(item.text for item in after)
    if before_counts - after_counts:
        raise FirewallApplyError(
            "Native UFW rule set lost an existing rule during add; inspect UFW state."
        )
    status = "NO_CHANGE" if after == before else "ADDED"
    return UfwAddResult(
        status=status,
        rules=after,
        command=tuple([ufw, *args]),
        output=(result.stdout or result.stderr or "").strip(),
    )


def diagnose_ufw_port(
    query: str,
    *,
    runner: Runner = _run,
) -> UfwPortDiagnostics:
    target = str(query).strip()
    if not target:
        raise FirewallApplyError("Port/profile query is empty.")

    profile_info = ""
    if not target.isdigit():
        profile_info = ufw_app_info(target, runner=runner)
    try:
        specs = port_specs_for_query(target, profile_info or None)
    except ValueError as exc:
        raise FirewallApplyError(str(exc)) from exc

    ss = _binary("ss")
    ss_result = runner([ss, "-H", "-lntup"], check=True, timeout=20)
    listeners = filter_ss_listeners(ss_result.stdout or "", specs)

    native = list_numbered_ufw_rules(runner=runner)
    native_matches = tuple(
        rule for rule in native
        if (
            (not target.isdigit() and target.lower() in rule.text.lower())
            or native_rule_matches_specs(rule.text, specs)
        )
    )

    ipv4_rules: tuple[str, ...] = ()
    ipv6_rules: tuple[str, ...] = ()
    iptables_save = _binary("iptables-save")
    result4 = runner([iptables_save, "-t", "filter"], check=True, timeout=20)
    ipv4_rules = filter_table_rules(result4.stdout or "", specs)

    try:
        ip6tables_save = _binary("ip6tables-save")
        result6 = runner([ip6tables_save, "-t", "filter"], check=True, timeout=20)
        ipv6_rules = filter_table_rules(result6.stdout or "", specs)
    except FirewallApplyError:
        ipv6_rules = ()

    return UfwPortDiagnostics(
        query=target,
        profile_info=profile_info,
        specs=specs,
        listeners=listeners,
        native_rules=native_matches,
        ipv4_rules=ipv4_rules,
        ipv6_rules=ipv6_rules,
    )


def _discover_ssh_paths(*, runner: Runner) -> tuple[SshManagementPath, ...]:
    active = current_ssh_path()
    if active is not None:
        return (active,)
    try:
        sshd = _binary("sshd")
        result = runner([sshd, "-T"], check=True, timeout=15)
    except FirewallApplyError:
        return ()
    return configured_ssh_paths(result.stdout or "")


def delete_numbered_ufw_rule(
    rule: UfwNumberedRule,
    *,
    snapshot: tuple[UfwNumberedRule, ...],
    acknowledge: Acknowledge,
    rollback_seconds: int = 90,
    paths: ApplyPaths = ApplyPaths(),
    runner: Runner = _run,
) -> UfwDeleteResult:
    if rule not in snapshot:
        raise FirewallApplyError("Selected UFW rule is not part of the displayed snapshot.")

    current = list_numbered_ufw_rules(runner=runner)
    if current != snapshot:
        raise FirewallApplyError(
            "UFW rule list changed after selection; reload the list and choose again."
        )

    touch_runtime_operation()
    ssh_paths = _discover_ssh_paths(runner=runner)
    require_ack = native_rule_requires_ssh_ack(rule.text, ssh_paths)
    ufw = _binary("ufw")
    before_user4 = _read_regular(paths.user4, required=False)
    before_user6 = _read_regular(paths.user6, required=False)
    backup, existed = _create_native_backup(paths)
    unit, rollback_expires_at = _arm_native_rollback(
        paths,
        backup,
        existed,
        ufw=ufw,
        seconds=rollback_seconds,
        runner=runner,
    )

    mutation_started = False
    token = ""
    try:
        _assert_optional_source_unchanged(paths.user4, before_user4)
        _assert_optional_source_unchanged(paths.user6, before_user6)
        if list_numbered_ufw_rules(runner=runner) != snapshot:
            raise FirewallApplyError(
                "UFW rule list changed after selection; reload the list and choose again."
            )

        if require_ack:
            token = create_pending_ack(
                paths.pending_ack,
                expires_at=rollback_expires_at,
                rollback_unit=unit,
            )

        runner(
            [ufw, "--force", "delete", str(rule.number)],
            check=True,
            timeout=30,
        )
        touch_runtime_operation()
        mutation_started = True

        remaining = list_numbered_ufw_rules(runner=runner)
        expected_texts = tuple(
            item.text for item in snapshot if item.number != rule.number
        )
        if tuple(item.text for item in remaining) != expected_texts:
            raise FirewallApplyError(
                "UFW rule list changed unexpectedly after delete; inspect UFW state."
            )

        if require_ack and not acknowledge(token, rollback_expires_at):
            _cancel_rollback(unit, runner=runner)
            _restore_native_backup(paths, backup, existed, ufw=ufw, runner=runner)
            return UfwDeleteResult("ROLLED_BACK", snapshot, str(backup), True)

        _cancel_rollback(unit, runner=runner)
        final_rules = list_numbered_ufw_rules(runner=runner)
        if tuple(item.text for item in final_rules) != expected_texts:
            _restore_native_backup(paths, backup, existed, ufw=ufw, runner=runner)
            raise FirewallApplyError(
                "Rollback fired or native UFW state changed before finalization."
            )
        return UfwDeleteResult("DELETED", final_rules, str(backup), require_ack)
    except Exception:
        _cancel_rollback(unit, runner=runner)
        if mutation_started:
            try:
                _restore_native_backup(paths, backup, existed, ufw=ufw, runner=runner)
            except Exception:
                pass
        raise
    finally:
        if token:
            clear_pending_ack(token, path=paths.pending_ack)


def _read_regular(path: Path, *, required: bool) -> str | None:
    if not path.exists():
        if required:
            raise FirewallApplyError(f"Required UFW file is missing: {path}")
        return None
    if path.is_symlink() or not path.is_file():
        raise FirewallApplyError(f"UFW path must be a regular file: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise FirewallApplyError(f"Cannot read UFW file: {path}") from exc


def build_apply_plan(
    config: FirewallConfig,
    *,
    before4: str,
    before6: str | None,
) -> ApplyPlan:
    compiled = compile_firewall(config)
    ipv4 = build_candidate(before4, compiled.ipv4, allow_openvpn=True)
    ipv6: CandidateResult | None = None
    if before6 is not None:
        ipv6 = build_candidate(before6, compiled.ipv6, allow_openvpn=False)
    elif compiled.explicit_ipv6:
        raise FirewallPolicyError(
            "IPv6 firewall rule exists but /etc/ufw/before6.rules is unavailable."
        )
    return ApplyPlan(compiled, ipv4, ipv6)


@dataclass(frozen=True)
class _ActivationSshSnapshot:
    native4: str | None
    native6: str | None
    defaults: str | None
    ports: tuple[int, ...]
    current: SshManagementPath | None


def _activation_ssh_snapshot(
    plan: ApplyPlan, paths: ApplyPaths,
) -> _ActivationSshSnapshot:
    """Check first enable without trusting UFW status output while inactive."""
    ports = tuple(sorted(set(get_ssh_ports())))
    if not ports:
        raise FirewallApplyError(
            "Cannot activate UFW: effective SSH listen ports could not be resolved."
        )
    session = current_session_info()
    current = current_ssh_path({"SSH_CONNECTION": session.ssh_connection})
    if session.ssh_connection and current is None:
        raise FirewallApplyError(
            "Cannot activate UFW: current SSH management path is invalid."
        )
    native4 = _read_regular(paths.user4, required=False)
    native6 = _read_regular(paths.user6, required=False)
    defaults = _read_regular(paths.defaults, required=False)
    ipv6_values = re.findall(
        r"(?m)^[ \t]*IPV6[ \t]*=[ \t]*([^#\r\n]+)", defaults or ""
    )
    ipv6_enabled = (
        len(ipv6_values) == 1
        and ipv6_values[0].strip().strip("\"'").lower() == "yes"
    )
    missing = missing_activation_ssh_ports(
        ports,
        ipv4=(plan.ipv4.content, native4 or ""),
        ipv6=(plan.ipv6.content, native6 or "")
        if ipv6_enabled and plan.ipv6 is not None else (),
        current=current,
    )
    if missing:
        raise FirewallApplyError(
            "Cannot activate UFW: missing explicit inbound TCP allow "
            "for SSH port(s) " + ", ".join(str(port) for port in missing)
            + " in managed/native rules (including current source/family "
            "when available)."
        )
    return _ActivationSshSnapshot(native4, native6, defaults, ports, current)


def inspect_activation_ssh(
    config: FirewallConfig, *, paths: ApplyPaths = ApplyPaths(),
) -> None:
    """Read-only preflight shared by the inactive menu and guarded Apply."""
    before4 = _read_regular(paths.before4, required=True)
    before6 = _read_regular(paths.before6, required=False)
    assert before4 is not None
    plan = build_apply_plan(config, before4=before4, before6=before6)
    _activation_ssh_snapshot(plan, paths)


def _assert_activation_ssh_unchanged(
    snapshot: _ActivationSshSnapshot, plan: ApplyPlan, paths: ApplyPaths,
) -> None:
    if _activation_ssh_snapshot(plan, paths) != snapshot:
        raise FirewallApplyError(
            "SSH port definitions or native UFW rules changed concurrently; "
            "review the activation again."
        )


def inspect_local_config(
    config: FirewallConfig,
    *,
    paths: ApplyPaths = ApplyPaths(),
) -> FirewallApplyInspection:
    """Inspect the exact local UFW candidate without mutating runtime state."""
    status = inspect_ufw_service()
    if not status.detected:
        raise FirewallApplyError("UFW is not installed.")
    if status.status not in {"active", "inactive"}:
        raise FirewallApplyError(
            f"UFW status is not safe to inspect for Apply: {status.status}"
        )

    before4 = _read_regular(paths.before4, required=True)
    before6 = _read_regular(paths.before6, required=False)
    assert before4 is not None
    plan = build_apply_plan(config, before4=before4, before6=before6)
    return FirewallApplyInspection(
        plan=plan,
        service_status=status.status,
        before4_hash=sha256(before4.encode("utf-8")).hexdigest(),
        before6_hash=(
            sha256(before6.encode("utf-8")).hexdigest()
            if before6 is not None
            else ""
        ),
    )


def _atomic_replace(path: Path, content: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise FirewallApplyError(f"Refusing non-regular UFW file: {path}")
    info = path.stat()
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, stat.S_IMODE(info.st_mode))
        try:
            os.fchown(fd, info.st_uid, info.st_gid)
        except PermissionError as exc:
            raise FirewallApplyError(f"Cannot preserve ownership of {path}") from exc
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        directory_fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if tmp.exists():
            tmp.unlink()


def _backup_file(path: Path, target: Path) -> bool:
    if not path.exists():
        return False
    if path.is_symlink() or not path.is_file():
        raise FirewallApplyError(f"Refusing backup of non-regular path: {path}")
    shutil.copy2(path, target)
    return True


def _create_native_backup(paths: ApplyPaths) -> tuple[Path, dict[str, bool]]:
    stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    backup = paths.backups / f"native-{stamp}-{uuid4().hex[:8]}"
    try:
        backup.mkdir(parents=True, mode=0o700, exist_ok=False)
        os.chmod(backup, 0o700)
        existed = {
            "user4": _backup_file(paths.user4, backup / "user.rules"),
            "user6": _backup_file(paths.user6, backup / "user6.rules"),
        }
        (backup / "metadata.json").write_text(
            json.dumps({
                "created_at": datetime.now().astimezone().isoformat(),
                "kind": "native_ufw_delete",
                "files": existed,
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        os.chmod(backup / "metadata.json", 0o600)
        return backup, existed
    except OSError as exc:
        raise FirewallApplyError("Cannot create native UFW rollback backup.") from exc


def _native_rollback_script(
    paths: ApplyPaths,
    backup: Path,
    existed: dict[str, bool],
    *,
    ufw: str,
) -> str:
    commands = ["set -eu"]
    for key, source, target in (
        ("user4", backup / "user.rules", paths.user4),
        ("user6", backup / "user6.rules", paths.user6),
    ):
        if existed[key]:
            commands.append(
                "cp -p -- " + shlex.quote(str(source)) + " " + shlex.quote(str(target))
            )
        else:
            commands.append("rm -f -- " + shlex.quote(str(target)))
    commands.append(shlex.quote(ufw) + " reload")
    return "; ".join(commands)


def _arm_native_rollback(
    paths: ApplyPaths,
    backup: Path,
    existed: dict[str, bool],
    *,
    ufw: str,
    seconds: int,
    runner: Runner,
) -> tuple[str, float]:
    if not 15 <= seconds <= 600:
        raise FirewallApplyError("Rollback timeout must be 15..600 seconds.")
    systemd_run = _binary("systemd-run")
    unit = "jb-sys-apps-ufw-native-rollback-" + uuid4().hex[:12]
    expires_at = time.time() + float(seconds)
    runner(
        [
            systemd_run,
            "--quiet",
            "--unit", unit,
            "--on-active", f"{seconds}s",
            "--timer-property=AccuracySec=1s",
            "/bin/bash", "-c",
            _native_rollback_script(paths, backup, existed, ufw=ufw),
        ],
        check=True,
        timeout=20,
    )
    return unit, expires_at


def _restore_native_backup(
    paths: ApplyPaths,
    backup: Path,
    existed: dict[str, bool],
    *,
    ufw: str,
    runner: Runner,
) -> None:
    for key, source, target in (
        ("user4", backup / "user.rules", paths.user4),
        ("user6", backup / "user6.rules", paths.user6),
    ):
        try:
            if existed[key]:
                shutil.copy2(source, target)
            elif target.exists():
                target.unlink()
        except OSError as exc:
            raise FirewallApplyError(
                f"Rollback could not restore {target}."
            ) from exc
    runner([ufw, "reload"], check=False, timeout=30)


def _create_backup(paths: ApplyPaths, *, was_active: bool) -> tuple[Path, dict[str, bool]]:
    stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    backup = paths.backups / f"{stamp}-{uuid4().hex[:8]}"
    try:
        backup.mkdir(parents=True, mode=0o700, exist_ok=False)
        os.chmod(backup, 0o700)
        existed = {
            "before4": _backup_file(paths.before4, backup / "before.rules"),
            "before6": _backup_file(paths.before6, backup / "before6.rules"),
        }
        metadata = {
            "created_at": datetime.now().astimezone().isoformat(),
            "was_active": was_active,
            "files": existed,
        }
        (backup / "metadata.json").write_text(
            json.dumps(metadata, indent=2) + "\n",
            encoding="utf-8",
        )
        os.chmod(backup / "metadata.json", 0o600)
        return backup, existed
    except OSError as exc:
        raise FirewallApplyError("Cannot create firewall rollback backup.") from exc


def _rollback_script(
    paths: ApplyPaths,
    backup: Path,
    existed: dict[str, bool],
    touched: dict[str, bool],
    *,
    ufw: str,
    was_active: bool,
) -> str:
    commands = ["set -eu"]
    pairs = (
        ("before4", backup / "before.rules", paths.before4),
        ("before6", backup / "before6.rules", paths.before6),
    )
    for key, source, target in pairs:
        if not touched[key]:
            continue
        if existed[key]:
            commands.append(
                "cp -p -- " + shlex.quote(str(source)) + " " + shlex.quote(str(target))
            )
        else:
            commands.append("rm -f -- " + shlex.quote(str(target)))
    commands.append(
        shlex.quote(ufw) + (" reload" if was_active else " disable")
    )
    return "; ".join(commands)


def _arm_rollback(
    paths: ApplyPaths,
    backup: Path,
    existed: dict[str, bool],
    touched: dict[str, bool],
    *,
    ufw: str,
    was_active: bool,
    seconds: int,
    runner: Runner,
) -> tuple[str, float]:
    if not 15 <= seconds <= 600:
        raise FirewallApplyError("Rollback timeout must be 15..600 seconds.")
    systemd_run = _binary("systemd-run")
    unit = "jb-sys-apps-ufw-rollback-" + uuid4().hex[:12]
    # Use a conservative wall-clock deadline captured before systemd-run.
    # The actual timer cannot expire earlier than this estimate because it is
    # created only by the command below; UI and headless ACK therefore never
    # advertise more time than the independent rollback really has.
    expires_at = time.time() + float(seconds)
    runner(
        [
            systemd_run,
            "--quiet",
            "--unit", unit,
            "--on-active", f"{seconds}s",
            "--timer-property=AccuracySec=1s",
            "/bin/bash", "-c",
            _rollback_script(
                paths, backup, existed, touched,
                ufw=ufw, was_active=was_active
            ),
        ],
        check=True,
        timeout=20,
    )
    return unit, expires_at


def _cancel_rollback(unit: str, *, runner: Runner) -> None:
    systemctl = _binary("systemctl")
    runner(
        [systemctl, "stop", f"{unit}.timer", f"{unit}.service"],
        check=False,
        timeout=15,
    )
    runner(
        [systemctl, "reset-failed", f"{unit}.service"],
        check=False,
        timeout=15,
    )


def _restore_backup(
    paths: ApplyPaths,
    backup: Path,
    existed: dict[str, bool],
    touched: dict[str, bool],
    *,
    ufw: str,
    was_active: bool,
    runner: Runner,
) -> None:
    pairs = (
        ("before4", backup / "before.rules", paths.before4),
        ("before6", backup / "before6.rules", paths.before6),
    )
    for key, source, target in pairs:
        if not touched[key]:
            continue
        try:
            if existed[key]:
                shutil.copy2(source, target)
            elif target.exists():
                target.unlink()
        except OSError as exc:
            raise FirewallApplyError(
                f"Rollback could not restore {target}."
            ) from exc
    runner(
        [ufw, "reload"] if was_active else [ufw, "disable"],
        check=False,
        timeout=30,
    )


def restore_apply_backup(
    backup_dir: str,
    *,
    touched_ipv4: bool,
    touched_ipv6: bool,
    paths: ApplyPaths = ApplyPaths(),
    runner: Runner = _run,
) -> None:
    """Restore one backup created by apply_local_config and verify runtime state."""
    backup = Path(str(backup_dir))
    if not backup.is_absolute() or backup.is_symlink() or not backup.is_dir():
        raise FirewallApplyError("Invalid firewall Apply backup directory.")

    try:
        root = paths.backups.resolve(strict=True)
        resolved = backup.resolve(strict=True)
    except OSError as exc:
        raise FirewallApplyError("Cannot resolve firewall Apply backup.") from exc
    if resolved.parent != root:
        raise FirewallApplyError("Firewall Apply backup is outside the managed backup root.")

    metadata_path = resolved / "metadata.json"
    if (
        metadata_path.is_symlink()
        or not metadata_path.is_file()
    ):
        raise FirewallApplyError("Firewall Apply backup metadata is invalid.")
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise FirewallApplyError("Cannot read firewall Apply backup metadata.") from exc
    if not isinstance(metadata, dict):
        raise FirewallApplyError("Firewall Apply backup metadata is invalid.")

    was_active = metadata.get("was_active")
    files = metadata.get("files")
    if type(was_active) is not bool or not isinstance(files, dict):
        raise FirewallApplyError("Firewall Apply backup metadata is incomplete.")
    if set(files) != {"before4", "before6"} or any(
        type(files[key]) is not bool for key in ("before4", "before6")
    ):
        raise FirewallApplyError("Firewall Apply backup file metadata is invalid.")

    existed = {
        "before4": files["before4"],
        "before6": files["before6"],
    }
    touched = {
        "before4": bool(touched_ipv4),
        "before6": bool(touched_ipv6),
    }
    targets = {
        "before4": paths.before4,
        "before6": paths.before6,
    }
    for key, name in (("before4", "before.rules"), ("before6", "before6.rules")):
        source = resolved / name
        target = targets[key]
        if touched[key] and existed[key] and (
            source.is_symlink() or not source.is_file()
        ):
            raise FirewallApplyError(
                f"Firewall Apply backup is missing required file: {name}"
            )
        if touched[key] and (
            target.is_symlink()
            or (target.exists() and not target.is_file())
        ):
            raise FirewallApplyError(
                f"Refusing unsafe firewall rollback target: {target}"
            )

    ufw = _binary("ufw")
    _restore_backup(
        paths,
        resolved,
        existed,
        touched,
        ufw=ufw,
        was_active=was_active,
        runner=runner,
    )

    expected_status = "active" if was_active else "inactive"
    actual_status = inspect_ufw_service().status
    if actual_status != expected_status:
        raise FirewallApplyError(
            "Firewall backup restore did not recover the previous UFW state."
        )

    for key, name, target in (
        ("before4", "before.rules", paths.before4),
        ("before6", "before6.rules", paths.before6),
    ):
        if not touched[key]:
            continue
        source = resolved / name
        if existed[key]:
            if (
                target.is_symlink()
                or not target.is_file()
                or _file_hash(target) != _file_hash(source)
            ):
                raise FirewallApplyError(
                    f"Firewall backup restore did not recover {target}."
                )
        elif target.exists():
            raise FirewallApplyError(
                f"Firewall backup restore did not remove {target}."
            )


def _assert_source_unchanged(path: Path, expected: str) -> None:
    current = _read_regular(path, required=True)
    if current != expected:
        raise FirewallApplyError(
            f"UFW file changed concurrently; refusing to overwrite: {path}"
        )


def _assert_optional_source_unchanged(path: Path, expected: str | None) -> None:
    current = _read_regular(path, required=False)
    if current != expected:
        raise FirewallApplyError(
            f"UFW file changed concurrently; refusing to mutate: {path}"
        )


def _file_hash(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _config_hash(config: FirewallConfig) -> str:
    payload = json.dumps(
        asdict(normalize_config(config)),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return sha256(payload.encode("utf-8")).hexdigest()


def _save_state(
    paths: ApplyPaths,
    config: FirewallConfig,
    plan: ApplyPlan,
    *,
    backup: Path,
) -> None:
    target = paths.state
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if target.exists() and target.is_symlink():
        raise FirewallApplyError("Firewall apply state must not be a symlink.")
    state = {
        "version": 1,
        "last_applied_at": datetime.now().astimezone().isoformat(),
        "config_hash": _config_hash(config),
        "ipv4_managed_hash": plan.ipv4.desired_hash,
        "ipv6_managed_hash": (
            plan.ipv6.desired_hash if plan.ipv6 is not None else ""
        ),
        "backup_dir": str(backup),
    }
    fd, tmp_name = tempfile.mkstemp(
        prefix=target.name + ".", suffix=".tmp", dir=target.parent
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(state, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    finally:
        if tmp.exists():
            tmp.unlink()


def _candidate_still_live(paths: ApplyPaths, plan: ApplyPlan) -> bool:
    if _file_hash(paths.before4) != sha256(plan.ipv4.content.encode("utf-8")).hexdigest():
        return False
    if plan.ipv6 is not None:
        if not paths.before6.is_file():
            return False
        if _file_hash(paths.before6) != sha256(
            plan.ipv6.content.encode("utf-8")
        ).hexdigest():
            return False
    return inspect_ufw_service().status == "active"


def apply_local_config(
    config: FirewallConfig,
    *,
    acknowledge: Acknowledge,
    rollback_seconds: int = 90,
    paths: ApplyPaths = ApplyPaths(),
    runner: Runner = _run,
) -> ApplyResult:
    """Apply local config with pre-armed rollback and explicit live acknowledgement."""
    status = inspect_ufw_service()
    if not status.detected:
        raise FirewallApplyError("UFW is not installed.")
    if status.status not in {"active", "inactive"}:
        raise FirewallApplyError(f"UFW status is not safe to mutate: {status.status}")
    was_active = status.status == "active"

    before4 = _read_regular(paths.before4, required=True)
    before6 = _read_regular(paths.before6, required=False)
    assert before4 is not None
    try:
        plan = build_apply_plan(config, before4=before4, before6=before6)
        touch_runtime_operation()
    except FirewallPolicyError as exc:
        raise FirewallApplyError(str(exc)) from exc

    if was_active and not plan.changed:
        return ApplyResult("NO_CHANGE", False, False)

    activation_snapshot = (
        None if was_active else _activation_ssh_snapshot(plan, paths)
    )

    # Do not feed before.rules to iptables-restore in isolation: stock UFW
    # files may reference chains provided by the complete UFW ruleset (for
    # example ufw-logging-deny). The authoritative syntax/backend preflight is
    # `ufw --dry-run reload|enable` after the exact candidate is staged, with
    # backup + independent rollback already armed and before any live reload.
    ufw = _binary("ufw")
    backup, existed = _create_backup(paths, was_active=was_active)
    _assert_source_unchanged(paths.before4, before4)
    if before6 is not None:
        _assert_source_unchanged(paths.before6, before6)

    touched = {
        "before4": plan.ipv4.changed,
        "before6": bool(plan.ipv6 is not None and plan.ipv6.changed),
    }
    unit, rollback_expires_at = _arm_rollback(
        paths,
        backup,
        existed,
        touched,
        ufw=ufw,
        was_active=was_active,
        seconds=rollback_seconds,
        runner=runner,
    )
    touch_runtime_operation()
    ssh_paths = _discover_ssh_paths(runner=runner)
    require_ack = (
        not was_active
        or managed_change_requires_ssh_ack(
            before4=before4,
            before6=before6,
            compiled=plan.compiled,
            paths=ssh_paths,
        )
    )

    mutation_started = False
    token = ""
    try:
        # Recheck after arming the timer: another administrator/process may
        # have touched UFW while the rollback unit was being created.
        _assert_source_unchanged(paths.before4, before4)
        if before6 is not None:
            _assert_source_unchanged(paths.before6, before6)

        if activation_snapshot is not None:
            _assert_activation_ssh_unchanged(activation_snapshot, plan, paths)

        if require_ack:
            token = create_pending_ack(
                paths.pending_ack,
                expires_at=rollback_expires_at,
                rollback_unit=unit,
            )

        if plan.ipv4.changed:
            mutation_started = True
            _atomic_replace(paths.before4, plan.ipv4.content)
        if plan.ipv6 is not None and plan.ipv6.changed:
            mutation_started = True
            _atomic_replace(paths.before6, plan.ipv6.content)
        touch_runtime_operation()

        runner(
            [ufw, "--dry-run", "reload"]
            if was_active
            else [ufw, "--dry-run", "--force", "enable"],
            check=True,
            timeout=30,
        )
        touch_runtime_operation()
        if activation_snapshot is not None:
            # Native rules and SSH config must still match the approved
            # preflight. Check the actual staged files before live enable.
            _assert_activation_ssh_unchanged(activation_snapshot, plan, paths)
            _assert_source_unchanged(paths.before4, plan.ipv4.content)
            if plan.ipv6 is not None:
                _assert_source_unchanged(paths.before6, plan.ipv6.content)
        mutation_started = True
        runner(
            [ufw, "reload"] if was_active else [ufw, "--force", "enable"],
            check=True,
            timeout=30,
        )
        if inspect_ufw_service().status != "active":
            raise FirewallApplyError("UFW did not become/remain active after Apply.")
        touch_runtime_operation()

        accepted = (
            bool(acknowledge(token, rollback_expires_at))
            if require_ack
            else True
        )
        if not accepted:
            _cancel_rollback(unit, runner=runner)
            _restore_backup(
                paths,
                backup,
                existed,
                touched,
                ufw=ufw,
                was_active=was_active,
                runner=runner,
            )
            return ApplyResult("ROLLED_BACK", plan.changed, not was_active, str(backup))

        _cancel_rollback(unit, runner=runner)
        if not _candidate_still_live(paths, plan):
            _restore_backup(
                paths,
                backup,
                existed,
                touched,
                ufw=ufw,
                was_active=was_active,
                runner=runner,
            )
            raise FirewallApplyError(
                "Rollback fired or live UFW state changed before confirmation."
            )

        _save_state(paths, config, plan, backup=backup)
        touch_runtime_operation()
        return ApplyResult("APPLIED", plan.changed, not was_active, str(backup))
    except Exception:
        _cancel_rollback(unit, runner=runner)
        if mutation_started:
            try:
                _restore_backup(
                    paths,
                    backup,
                    existed,
                    touched,
                    ufw=ufw,
                    was_active=was_active,
                    runner=runner,
                )
            except Exception:
                pass
        raise
    finally:
        if token:
            clear_pending_ack(token, path=paths.pending_ack)


def disable_ufw(*, runner: Runner = _run) -> None:
    status = inspect_ufw_service()
    if not status.detected:
        raise FirewallApplyError("UFW is not installed.")
    if status.status == "inactive":
        return
    if status.status != "active":
        raise FirewallApplyError(f"UFW status is not safe to mutate: {status.status}")
    ufw = _binary("ufw")
    runner([ufw, "disable"], check=True, timeout=30)
    if inspect_ufw_service().status != "inactive":
        raise FirewallApplyError("UFW disable command did not result in inactive state.")
