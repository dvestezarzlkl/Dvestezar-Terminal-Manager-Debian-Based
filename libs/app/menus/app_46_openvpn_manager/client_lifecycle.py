"""Guarded Revoke / Remove on one VPN server. Revocation is permanent even on cleanup failure."""

from __future__ import annotations

from dataclasses import dataclass, field
import csv
import os
from pathlib import Path
from typing import Callable

from cryptography.x509.oid import NameOID

from libs.JBLibs.managed_fs import (
    ManagedFsError, ManagedPathSnapshot, ensure_managed_directory, restore_managed_path,
)
from libs.app.runtime_lock import touch_runtime_operation

from .client_inventory import Client
from .client_provision import Target, _bundle_files, load_target, valid_cn
from .inventory import Instance, Roots, _public_certificate, inspect_named_instance
from .issuance_files import PendingIssuanceError, issuance_lock, load_pending, snapshot_output, trusted_directory
from .management import ManagementError, management_session
from .revocation import prepare_revocation, publish_revocation
from .webmin_ca import CAError, read_ca_file


class ClientChanged(ValueError):
    """The displayed client or daemon is no longer the same."""


class RemovalConflict(ValueError):
    """The client owns unknown or ambiguous files that require administrator review."""


class IncompleteRevocation(RuntimeError):
    """The CRL was published but the index, runtime or cleanup needs a retry."""


@dataclass(frozen=True)
class Review:
    """Bind the confirmation to one instance, certificate set and client file inventory."""

    target: Target
    client: Client
    remove: bool
    files: tuple[ManagedPathSnapshot, ...] = field(repr=False)
    ccd: ManagedPathSnapshot | None = field(repr=False)
    config_sha: str
    ca_sha: str
    renewing: bool = False


@dataclass(frozen=True)
class Result:
    disconnected: int
    removed: bool


def _bundle_names(cn: str) -> set[str]:
    return {*_bundle_files(cn), "ta.key", "tls-crypt.key", f"{cn}.pem", f"{cn}.csr",
            f"{cn}.p12", f"{cn}.zip"}


def _client_files(target: Target, cn: str) -> tuple[ManagedPathSnapshot, ...]:
    """Snapshot exact Webmin client filenames. Never replace or delete an unknown bundle."""
    protected = {
        target.ca.private_key, target.ca.certificate, target.ca.serial_file, target.ca.index,
        target.ca.profile, target.ca.crl_number, target.server.crl, target.server.tls_key,
        target.server.server_certificate, target.server.server_key, target.server.pool_persist,
    }
    directory = target.clients / cn
    candidates = [target.ca.index.parent / f"{cn}.{suffix}" for suffix in ("key", "pem", "csr", "crt")]
    if snapshot_output(directory).kind != "missing":
        trusted_directory(directory)
        allowed = _bundle_names(cn)
        for path in sorted(directory.iterdir()):
            if path.name not in allowed:
                raise RemovalConflict
            candidates.append(path)
    files: list[ManagedPathSnapshot] = []
    for path in candidates:
        if path in protected or path.parent == target.ca.issued_dir:
            raise RemovalConflict
        snapshot = snapshot_output(path)
        if snapshot.kind == "missing":
            continue
        if (snapshot.kind != "file" or snapshot.uid != os.geteuid() or snapshot.mode is None
                or snapshot.mode & 0o022 or path.lstat().st_nlink != 1):
            raise RemovalConflict
        if path.name == f"{cn}.crt":
            certificate = _public_certificate(path)
            names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if len(names) != 1 or names[0].value != cn:
                raise RemovalConflict
        files.append(snapshot)
    return tuple(files)


def review_client(
    instance: Instance, client: Client, *, remove: bool, roots: Roots = Roots(), renewing: bool = False,
) -> Review:
    """Prepare a preview without altering the CA, management interface or credentials."""
    cn = client.common_name
    if (renewing and remove) or not valid_cn(cn) or not client.certificates or cn.casefold() in {"ca", "default"}:
        raise ClientChanged
    target = load_target(instance, roots, require_fresh_status=False)
    server = target.server
    if server.crl is None or server.server_certificate is None or server.server_key is None:
        raise CAError("missing server certificate, key or file CRL")
    if not instance.running or instance.pid <= 1 or len(server.management) not in {2, 3}:
        raise ManagementError
    if instance.config is None or instance.clients is None:
        raise ClientChanged
    if client not in instance.clients.rows or any(
        c.common_name != cn and c.common_name.casefold() == cn.casefold() for c in instance.clients.rows
    ):
        raise ClientChanged
    certificate = _public_certificate(server.server_certificate)
    if (any(attr.value.casefold() == cn.casefold() for attr in certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME))
            or any(int(r.serial, 16) == certificate.serial_number for r in client.certificates)):
        raise ClientChanged
    ccd = None
    if client.ccd is not None:
        expected = target.ccd / cn
        if client.ccd.removed:
            expected = target.ccd / ".sysapps-removed" / cn
        if client.ccd.path != expected:
            raise RemovalConflict
        ccd = read_ca_file(expected, 32768)
    files = _client_files(target, cn) if remove or renewing else ()
    return Review(target, client, remove, files, ccd, read_ca_file(instance.config).sha256,
                  read_ca_file(target.ca.certificate).sha256, renewing)


def _current(
    review: Review, roots: Roots, refresh: Callable[[str, Roots], Instance],
) -> Review:
    expected, cn = review.target, review.client.common_name
    instance = refresh(expected.instance.unit, roots)
    if not instance.clients or instance.pid != expected.instance.pid or instance.config != expected.instance.config:
        raise ClientChanged
    client = next((c for c in instance.clients.rows if c.common_name == cn), None)
    if client is None or client.certificates != review.client.certificates or client.ccd != review.client.ccd:
        raise ClientChanged
    fresh = review_client(instance, client, remove=review.remove, roots=roots, renewing=review.renewing)
    if (fresh.target.ca != expected.ca or fresh.target.ccd != expected.ccd
            or fresh.target.server != expected.server or fresh.target.clients != expected.clients
            or fresh.files != review.files or fresh.ccd != review.ccd
            or fresh.config_sha != review.config_sha or fresh.ca_sha != review.ca_sha):
        raise ClientChanged
    return fresh


def _remove(review: Review) -> None:
    target, client = review.target, review.client
    cn = client.common_name
    directory = target.clients / cn
    if _client_files(target, cn) != review.files:
        raise RemovalConflict
    for snapshot in review.files:
        if snapshot_output(snapshot.path) != snapshot:
            raise RemovalConflict
        restore_managed_path(ManagedPathSnapshot(snapshot.path, "missing"))
    if snapshot_output(directory).kind != "missing":
        trusted_directory(directory)
        restore_managed_path(ManagedPathSnapshot(directory, "missing"))
    if client.ccd is not None and not client.ccd.removed and review.ccd is not None:
        # Move the CCD out of the active namespace last. It still owns the fixed address.
        archive = target.ccd / ".sysapps-removed"
        if snapshot_output(archive).kind == "missing":
            ensure_managed_directory(archive, mode=0o700)
        trusted_directory(archive)
        if snapshot_output(archive / cn).kind != "missing" or snapshot_output(client.ccd.path) != review.ccd:
            raise RemovalConflict
        os.rename(client.ccd.path, archive / cn)
        if read_ca_file(archive / cn, 32768).sha256 != review.ccd.sha256:
            raise RemovalConflict
    if _client_files(target, cn) or snapshot_output(target.ccd / cn).kind != "missing":
        raise RemovalConflict


def revoke_client(
    review: Review, typed_cn: str, *, passphrase: str = "", roots: Roots = Roots(),
    refresh: Callable[[str, Roots], Instance] = inspect_named_instance,
) -> Result:
    """Validate twice under the CA writer lock and keep a committed CRL on disconnect failure."""
    cn = review.client.common_name
    if review.renewing or not valid_cn(cn) or cn != typed_cn:
        raise ClientChanged
    ca = review.target.ca
    with issuance_lock(ca):
        if load_pending(ca) is not None:
            raise PendingIssuanceError("recover unfinished CA issuance first")
        checked = _current(review, roots, refresh)
        with management_session(checked.target, roots) as control:
            touch_runtime_operation()
            changes = prepare_revocation(checked.target, cn, checked.client.certificates or (), passphrase)
            _current(checked, roots, refresh)
            control.verify_pid()
            touch_runtime_operation()
            try:
                publish_revocation(changes)
            except (CAError, ManagedFsError, OSError) as error:
                # A partially published revocation must still evict an active session when safe.
                if read_ca_file(changes.crl.path).data == changes.new_crl:
                    try:
                        control.disconnect(cn)
                    finally:
                        raise IncompleteRevocation from error
                raise
            try:
                count = control.disconnect(cn)
                touch_runtime_operation()
                if checked.remove:
                    _remove(checked)
                control.verify_pid()
                live = control.sessions()
                if any(c.common_name == cn for c in live):
                    raise IncompleteRevocation
            except (ManagementError, ManagedFsError, OSError, ValueError, PendingIssuanceError, csv.Error) as error:
                raise IncompleteRevocation from error
    return Result(count, checked.remove)
