"""Local, opt-in PKI maintenance using the same CA writer, journal and revocation backend."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from libs.JBLibs.managed_fs import ensure_managed_file
from libs.JBLibs.systemdService import c_service
from libs.app.runtime_lock import touch_runtime_operation

from .client_provision import Target, load_target
from .inventory import Instance, Role, Roots, _public_certificate, inspect_inventory, inspect_named_instance
from .issuance_files import Change, commit_issuance, issuance_lock, load_pending, recover_issuance, snapshot_output
from .revocation import _signed_crl, prepare_revocation, publish_revocation
from .webmin_ca import CAError, _read_profile, issue_staged, read_ca_file


POLICY_FILE = ".sysapps-maintenance.json"
RESULT_FILE = ".sysapps-maintenance-result.json"
_BINDING = ".sysapps-authority.json"


@dataclass(frozen=True)
class MaintenancePolicy:
    """Hourly due checks; approval includes a brief restart only when the server cert changes."""

    enabled: bool = False
    allow_server_restart: bool = False
    crl_before_days: int = 7
    server_before_days: int = 30


@dataclass(frozen=True)
class MaintenanceStatus:
    policy: MaintenancePolicy
    ca_expires: datetime
    crl_expires: datetime
    server_expires: datetime
    crl_due: bool
    server_due: bool


@dataclass(frozen=True)
class MaintenanceResult:
    unit: str
    crl_renewed: bool = False
    server_renewed: bool = False
    restarted: bool = False


def policy_bytes(policy: MaintenancePolicy) -> bytes:
    return (json.dumps({"version": 1, **asdict(policy)}, sort_keys=True) + "\n").encode("ascii")


def read_policy(authority: Path) -> MaintenancePolicy:
    path = authority / POLICY_FILE
    if snapshot_output(path).kind == "missing":
        return MaintenancePolicy()
    value = json.loads(read_ca_file(path, 4096).data)
    expected = {"version", *asdict(MaintenancePolicy())}
    if (set(value) != expected or value.pop("version") != 1
            or type(value["enabled"]) is not bool or type(value["allow_server_restart"]) is not bool
            or type(value["crl_before_days"]) is not int or not 1 <= value["crl_before_days"] <= 14
            or type(value["server_before_days"]) is not int or not 1 <= value["server_before_days"] <= 90):
        raise CAError("invalid automatic renewal policy")
    return MaintenancePolicy(**value)


def _managed(target: Target) -> None:
    if snapshot_output(target.ca.index.parent / _BINDING).kind != "file":
        raise CAError("automatic renewal requires the dedicated SysApps server/CA binding")
    if target.ca.unique_subject:
        raise CAError("automatic server renewal requires a CA which preserves subject history")


def maintenance_status(target: Target, now: datetime | None = None) -> MaintenanceStatus:
    """Read expiry and approval without modifying CA, certificates, logs or units."""
    _managed(target)
    issuer = _public_certificate(target.ca.certificate)
    server = target.server.server_certificate
    if server is None or target.server.server_key is None or target.server.crl is None:
        raise CAError("verified server identity and file CRL are required")
    cert = _public_certificate(server)
    crl = _signed_crl(read_ca_file(target.server.crl).data, issuer)
    if crl.next_update_utc is None:
        raise CAError("the CRL has no expiry")
    policy = read_policy(target.ca.index.parent)
    moment = now or datetime.now(timezone.utc)
    return MaintenanceStatus(policy, issuer.not_valid_after_utc, crl.next_update_utc, cert.not_valid_after_utc,
                             crl.next_update_utc <= moment + timedelta(days=policy.crl_before_days),
                             cert.not_valid_after_utc <= moment + timedelta(days=policy.server_before_days))


def configure_maintenance(target: Target, enabled: bool) -> None:
    """Persist the operator's explicit renewal/restart decision under the common CA lock."""
    _managed(target)
    if type(enabled) is not bool:
        raise CAError("invalid automatic renewal choice")
    with issuance_lock(target.ca):
        if load_pending(target.ca):
            raise CAError("a CA operation needs recovery first")
        current = read_policy(target.ca.index.parent)
        policy = MaintenancePolicy(enabled, enabled, current.crl_before_days, current.server_before_days)
        ensure_managed_file(target.ca.index.parent / POLICY_FILE, policy_bytes(policy), mode=0o600)
        if read_policy(target.ca.index.parent) != policy:
            raise CAError("automatic renewal policy did not verify")


def restart_instance(unit: str) -> None:
    """Restart only the selected instance through the shared systemd service API."""
    base, separator, identifier = unit.removesuffix(".service").partition("@")
    service = c_service(base, identifier if separator else None)
    if not service.ok or not service.restart() or not service.running():
        raise CAError("the renewed server did not start; previous certificate must be restored")


def _recover_server(instance: Instance, roots: Roots, restart: Callable[[str], None]) -> None:
    """Recover only this initializer's server journal after a process interruption."""
    if instance.config is None or instance.ca_certificate is None or instance.server is None:
        return
    # The initializer's fixed profile lets recovery resolve the CA even when a
    # crash occurred between server.crt and its public fingerprint manifest.
    profile = roots.config / f"openvpn-ssl-{instance.config.stem}.cnf"
    if not profile.exists():
        return
    ca = _read_profile(profile, instance, roots)
    if ca is None or (pending := load_pending(ca)) is None:
        return
    server_path = instance.server.server_certificate
    if pending.unit != instance.unit or pending.common_name != instance.config.stem + "-server" or pending.renewal:
        raise CAError("another CA operation needs its dedicated recovery")
    allowed = {ca.index, ca.serial_file, ca.issued_dir / pending.serial_filename,
               server_path, ca.index.parent / _BINDING}
    if {change.before.path for change in pending.changes} != allowed:
        raise CAError("server recovery paths are not the approved server-only set")
    old_binding = next(change.before for change in pending.changes if change.before.path.name == _BINDING)
    old_server = next(change.before for change in pending.changes if change.before.path == server_path)
    binding = json.loads(old_binding.data)
    issuer = _public_certificate(ca.certificate)
    cert = x509.load_pem_x509_certificate(old_server.data)
    cert.verify_directly_issued_by(issuer)
    if binding != {"version": 1, "instance": instance.config.stem,
                   "ca_sha256": hashlib.sha256(issuer.public_bytes(serialization.Encoding.DER)).hexdigest(),
                   "server_sha256": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()}:
        raise CAError("server recovery CA identity is unverified")
    recover_issuance(ca, pending, pending.common_name, allowed)
    if instance.running:
        restart(instance.unit)


def maintain_instance(
    instance: Instance, *, roots: Roots = Roots(), force: bool = False,
    refresh: Callable[[str, Roots], Instance] = inspect_named_instance,
    restart: Callable[[str], None] = restart_instance,
) -> MaintenanceResult:
    """Renew due CRL/cert with the same CA/key, preserve history, verify, recover on failure.

    `force` is for an explicitly confirmed local menu operation, not a timer flag.
    A stopped instance remains stopped. Encrypted CA keys require manual renewal.
    """
    _recover_server(instance, roots, restart)
    target = load_target(refresh(instance.unit, roots), roots, require_fresh_status=False)
    status = maintenance_status(target)
    if not status.policy.enabled:
        return MaintenanceResult(instance.unit)
    with issuance_lock(target.ca):
        fresh = load_target(refresh(instance.unit, roots), roots, require_fresh_status=False)
        if fresh.ca != target.ca or fresh.server != target.server or load_pending(target.ca):
            raise CAError("server/CA changed or a CA writer needs recovery")
        status = maintenance_status(fresh)
        if not status.policy.enabled:
            return MaintenanceResult(instance.unit)
        issuer_before = read_ca_file(target.ca.certificate)
        key_before = read_ca_file(target.ca.private_key)
        crl_done = False
        if status.crl_due or force:
            files = prepare_revocation(fresh, "", (), "", refresh_crl=True)
            touch_runtime_operation()
            if read_ca_file(target.ca.certificate) != issuer_before or read_ca_file(target.ca.private_key) != key_before:
                raise CAError("CA changed during CRL renewal")
            publish_revocation(files)
            touch_runtime_operation()
            crl_done = files.new_crl != files.crl.data
        server_done = restarted = False
        if status.server_due or force:
            if not status.policy.allow_server_restart:
                raise CAError("server certificate renewal has no approved restart policy")
            assert fresh.server.server_certificate is not None and fresh.server.server_key is not None
            cert_before = read_ca_file(fresh.server.server_certificate)
            server_key = read_ca_file(fresh.server.server_key)
            if server_key.mode is None or server_key.mode & 0o077:
                raise CAError("server private key is not protected")
            old_cert = x509.load_pem_x509_certificate(cert_before.data)
            cn = instance.config.stem + "-server" if instance.config else ""
            now = datetime.now(timezone.utc)
            days = min(1095, (status.ca_expires - now - timedelta(minutes=2)).days)
            if days < max(30, status.policy.server_before_days + 1):
                raise CAError("CA is approaching expiry; it is never replaced automatically")
            index, serial = read_ca_file(target.ca.index), read_ca_file(target.ca.serial_file, 128)
            assert index.mode is not None and serial.mode is not None and cert_before.mode is not None
            binding_before = read_ca_file(target.ca.index.parent / _BINDING, 4096)
            assert binding_before.mode is not None
            with tempfile.TemporaryDirectory(prefix="sysapps-server-renew-") as temporary:
                issued = issue_staged(target.ca, Path(temporary), cn, days, index, serial,
                                      server_certificate=old_cert, server_private_key=server_key.data)
            touch_runtime_operation()
            binding = json.loads(binding_before.data)
            new_cert = x509.load_pem_x509_certificate(issued.certificate)
            binding["server_sha256"] = hashlib.sha256(new_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
            issued_path = snapshot_output(target.ca.issued_dir / issued.serial_filename)
            if issued_path.kind != "missing":
                raise CAError("the renewed server serial copy already exists")
            changes = (Change(issued_path, 0o600, issued.certificate),
                       Change(index, index.mode, issued.index), Change(serial, serial.mode, issued.next_serial),
                       Change(cert_before, cert_before.mode, issued.certificate),
                       Change(binding_before, binding_before.mode, (json.dumps(binding) + "\n").encode("ascii")))
            if (read_ca_file(target.ca.certificate) != issuer_before or read_ca_file(target.ca.private_key) != key_before
                    or read_ca_file(fresh.server.server_key) != server_key):
                raise CAError("CA or server key changed during signing")

            def finish() -> None:
                nonlocal restarted
                checked = load_target(refresh(instance.unit, roots), roots, require_fresh_status=False)
                if checked.server != fresh.server:
                    raise CAError("server configuration changed during renewal")
                if fresh.instance.running:
                    restart(instance.unit)
                    restarted = True

            try:
                commit_issuance(target.ca, instance.unit, cn, issued.serial_filename, changes, finish=finish)
                touch_runtime_operation()
            except BaseException:
                if fresh.instance.running:
                    restart(instance.unit)
                raise
            server_done = True
        result = MaintenanceResult(instance.unit, crl_done, server_done, restarted)
        record = {"version": 1, "at": datetime.now(timezone.utc).isoformat(), **asdict(result)}
        ensure_managed_file(target.ca.index.parent / RESULT_FILE, (json.dumps(record) + "\n").encode(), mode=0o600)
        return result


def main() -> int:
    """Timer entry point; local managed servers only, no Hub dependency or terminal prompts."""
    from libs.JBLibs.helper import getLogger
    from libs.app import cfg

    cfg.load()
    log = getLogger("openvpn.maintenance")
    failures = 0
    for instance in inspect_inventory().instances:
        if instance.role is not Role.SERVER or instance.ca_certificate is None:
            continue
        authority = instance.ca_certificate.parent
        try:
            if not (authority / _BINDING).is_file() or not read_policy(authority).enabled:
                continue
            result = maintain_instance(instance)
            log.info("OpenVPN maintenance unit=%s crl=%s server=%s restarted=%s", result.unit,
                     result.crl_renewed, result.server_renewed, result.restarted)
        except Exception as error:
            failures += 1
            # Exception payloads may come from system/CA libraries. Do not persist them.
            log.error("OpenVPN maintenance unit=%s failed type=%s", instance.unit, type(error).__name__)
    return 1 if failures else 0
