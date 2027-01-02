"""Encrypted instance snapshots. Restore data against the live Webmin CA, never over it."""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from libs.JBLibs.archive_backup import create_directory_backup, list_directory_backups, read_encrypted_member
from libs.JBLibs.managed_fs import (
    ManagedPathSnapshot, ensure_managed_directory, ensure_managed_file, restore_managed_path,
)
from libs.app.runtime_lock import touch_runtime_operation

from .client_inventory import CertificateState, certificate_records, current_record
from .client_lifecycle import _bundle_names
from .client_provision import Target, _DEFAULTS, _METADATA, _leases, load_target, valid_cn
from .inventory import Instance, Roots, ServerSettings, _ccd_inventory, _public_certificate, inspect_named_instance
from .issuance_files import issuance_lock, load_pending, snapshot_output, trusted_directory
from .revocation import _client_certificate, _number, _signed_crl
from .webmin_ca import read_ca_file

_FORMAT = "sysapps-openvpn-1"
_MEMBER = "snapshot/manifest.json"
_MAX = 64 * 1024 * 1024
_LIMIT = 16384
_Files = dict[Path, ManagedPathSnapshot]


class BackupError(ValueError):
    """Stable reason for the menu. Never include secret data."""


@dataclass(frozen=True)
class Review:
    archive: Path
    unit: str
    ca_fingerprint: str
    digest: str
    current: str
    count: int
    changes: tuple[str, ...]
    retained: int


@dataclass(frozen=True)
class _State:
    target: Target
    fingerprint: str
    files: _Files = field(repr=False)
    protected: set[Path]
    eligible: set[Path]
    revoked: set[int]


def _snapshot(target: Target, roots: Roots) -> _State:
    ca, server, instance = target.ca, target.server, target.instance
    if load_pending(ca):
        raise BackupError("incomplete")
    if not server.crl or not instance.config or not instance.clients:
        raise BackupError("incomplete")
    files: _Files = {}
    total = 0

    def add(path: Path) -> None:
        nonlocal total
        if path in files:
            return
        if not path.is_relative_to(roots.config) or ".." in path.parts or path.lstat().st_nlink != 1:
            raise BackupError("unsafe")
        snap = read_ca_file(path)
        total += snap.size
        if len(files) >= _LIMIT or total > _MAX * 2 // 3:
            raise BackupError("size")
        files[path] = snap

    for path in (ca.certificate, ca.private_key, ca.index, ca.profile, ca.serial_file, ca.crl_number,
                 server.crl, server.server_certificate, server.server_key, server.tls_key, server.dh_parameters):
        if path is not None:
            add(path)
    attr = ca.index.with_name(ca.index.name + ".attr")
    if snapshot_output(attr).kind != "missing":
        add(attr)
    # Renewal approval and the server binding are authority state. Never
    # silently restore an older restart consent or a superseded server identity.
    for name in (".sysapps-authority.json", ".sysapps-maintenance.json"):
        path = ca.index.parent / name
        if snapshot_output(path).kind != "missing":
            add(path)
    for path in ca.issued_dir.iterdir():
        if re.fullmatch(r"[a-fA-F0-9]{1,40}\.pem", path.name):
            add(path)
    issuer = _public_certificate(ca.certificate)
    now = datetime.now(timezone.utc)
    crl = _signed_crl(files[server.crl].data, issuer)
    records = certificate_records(files[ca.index].data.decode(), now)
    revoked = {int(r.serial, 16) for r in records if r.state is CertificateState.REVOKED}
    if (revoked != {r.serial_number for r in crl} or not crl.next_update_utc
            or not crl.last_update_utc <= now < crl.next_update_utc
            or not issuer.not_valid_before_utc <= now < issuer.not_valid_after_utc):
        raise BackupError("revocation")
    number = _number(crl)
    if (int(files[ca.serial_file].data, 16) <= max((int(r.serial, 16) for r in records), default=0)
            or number is not None and (not ca.crl_number or int(files[ca.crl_number].data, 16) <= number)):
        raise BackupError("counters")
    protected = set(files)
    catalogue = target.ccd.parent / ".sysapps-ccd-routes.json"
    eligible = {instance.config, target.clients / _DEFAULTS, catalogue}
    if snapshot_output(catalogue).kind != "missing":
        from .routes import load_catalogue
        load_catalogue(target)  # Validate the typed catalogue before storing it.
        add(catalogue)
    add(instance.config)
    for path in (target.clients / _DEFAULTS, server.pool_persist):
        if path and snapshot_output(path).kind != "missing":
            add(path)
            if path == server.pool_persist:
                protected.add(path)
    counts, profiles = _ccd_inventory(target.ccd, target.network, instance.topology)
    if counts.duplicate_ips:
        raise BackupError("reservation")
    removed = {row.path.name for row in profiles if row.removed}
    for row in profiles:
        add(row.path)
        if row.removed:
            protected.add(row.path)
    # Only current, non-revoked identities can receive files. A retired CCD is immutable.
    for client in instance.clients.rows:
        cn = client.common_name
        if not valid_cn(cn) or cn.casefold() in {"ca", "default"}:
            if client.ccd:
                protected.add(client.ccd.path)
            continue
        record = current_record(client.certificates)
        active = record and record.state is CertificateState.VALID and cn not in removed
        paths = {ca.index.parent / f"{cn}.{ext}" for ext in ("key", "crt", "csr", "pem")}
        bundle = target.clients / cn
        names = _bundle_names(cn)
        if snapshot_output(bundle).kind != "missing":
            trusted_directory(bundle)
            if any(path.name not in names for path in bundle.iterdir()):
                raise BackupError("unsafe")
        paths.update(bundle / name for name in names)
        for path in paths - protected:
            if snapshot_output(path).kind != "missing":
                add(path)
        if active:
            eligible.update(paths - protected)
            eligible.add(target.ccd / cn)
    return _State(target, issuer.fingerprint(hashes.SHA256()).hex(), files, protected, eligible, revoked)


def _identity(files: _Files) -> str:
    rows = [(str(p), v.sha256, v.mode, v.uid, v.gid) for p, v in sorted(files.items())]
    return sha256(json.dumps(rows).encode()).hexdigest()


def _layout(server: ServerSettings) -> str:
    """Bind restore to the same authority, lease policy and data paths. Allow a listener port repair."""
    settings = asdict(replace(server, port=0))
    return sha256(json.dumps(settings, default=str, sort_keys=True).encode()).hexdigest()


def _manifest(state: _State, root: Path) -> bytes:
    data = {
        "format": _FORMAT, "unit": state.target.instance.unit, "ca": state.fingerprint,
        "layout": _layout(state.target.server),
        "files": [
            {"name": str(path.relative_to(root)), "mode": snap.mode, "uid": snap.uid, "gid": snap.gid,
             "sha256": snap.sha256, "data": base64.b64encode(snap.data).decode("ascii")}
            for path, snap in sorted(state.files.items())
        ],
    }
    packed = json.dumps(data, separators=(",", ":"), sort_keys=True).encode()
    if len(packed) > _MAX:
        raise BackupError("size")
    return packed


def _decode(data: bytes, root: Path, state: _State) -> _Files:
    document = json.loads(data)
    if (not isinstance(document, dict) or document.get("format") != _FORMAT
            or document.get("unit") != state.target.instance.unit or document.get("ca") != state.fingerprint):
        raise BackupError("instance")
    if document.get("layout") != _layout(state.target.server):
        raise BackupError("protected")
    result: _Files = {}
    rows = document.get("files")
    if not isinstance(rows, list) or not 1 <= len(rows) <= _LIMIT:
        raise BackupError("manifest")
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            raise BackupError("manifest")
        name = row["name"]
        path = root / name
        if (not path.is_relative_to(root) or name != str(path.relative_to(root))
                or ".." in path.parts or path in result or not name.isprintable()):
            raise BackupError("unsafe")
        mode, uid, gid = row.get("mode"), row.get("uid"), row.get("gid")
        if (type(mode) is not int or not 0 <= mode <= 0o777 or mode & 0o022 or type(uid) is not int
                or uid != os.geteuid() or type(gid) is not int or gid < 0 or not isinstance(row.get("data"), str)):
            raise BackupError("manifest")
        payload = base64.b64decode(row["data"], validate=True)
        digest = sha256(payload).hexdigest()
        if len(payload) > 2 * 1024 * 1024 or digest != row.get("sha256"):
            raise BackupError("manifest")
        result[path] = ManagedPathSnapshot(path, "file", mode, uid, gid, payload, digest, len(payload))
    return result


def _check_ccd(state: _State, changes: _Files, roots: Roots) -> None:
    target = state.target
    if not any(path.parent == target.ccd for path in changes):
        return
    _, existing = _ccd_inventory(target.ccd, target.network, target.instance.topology)
    current = {row.path.name: row.fixed_ip for row in existing}
    assert target.instance.clients
    leased = _leases(target, roots)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for path, snap in changes.items():
            if path.parent == target.ccd:
                (stage / path.name).write_bytes(snap.data)
        counts, profiles = _ccd_inventory(stage, target.network, target.instance.topology)
        if counts.duplicate_ips:
            raise BackupError("reservation")
        for row in profiles:
            name, address = row.path.name, row.fixed_ip
            if name in current:
                if current[name] != address:
                    raise BackupError("reservation")
                continue
            if address is not None and (address in leased or address in current.values()
                    or target.instance.running and target.instance.sessions is None
                    or any(address in c.addresses and c.common_name != name for c in target.instance.clients.rows)):
                raise BackupError("reservation")


def _check_client_files(state: _State, changes: _Files) -> None:
    """A renewed CN must never receive a superseded certificate or private key."""
    target = state.target
    assert target.instance.clients
    issuer = _public_certificate(target.ca.certificate)
    for client in target.instance.clients.rows:
        cn = client.common_name
        if not valid_cn(cn):
            continue
        bundle = target.clients / cn
        files = [value for path, value in changes.items() if path.parent == bundle
                 or path.parent == target.ca.index.parent and path.stem == cn]
        if not files:
            continue
        record = current_record(client.certificates)
        if record is None or record.state is not CertificateState.VALID:
            raise BackupError("revocation")
        cert = _client_certificate(target, issuer, cn, record)
        if cert.serial_number in state.revoked:
            raise BackupError("revocation")
        for snap in files:
            name = snap.path.name
            if name.endswith((".p12", ".zip")):
                raise BackupError("protected")
            if name == _METADATA:
                metadata = json.loads(snap.data)
                if (not isinstance(metadata, dict) or metadata.get("common_name") != cn
                        or metadata.get("serial") != record.serial):
                    raise BackupError("protected")
            if name in {f"{cn}.crt", f"{cn}.pem", "ca.crt"} or b"BEGIN CERTIFICATE" in snap.data:
                certificates = x509.load_pem_x509_certificates(snap.data)
                expected = issuer if name == "ca.crt" else cert
                if expected not in certificates or any(c not in (issuer, cert) for c in certificates):
                    raise BackupError("revocation")
            if name == f"{cn}.key" or b"PRIVATE KEY-----" in snap.data:
                if snap.mode is None or snap.mode & 0o077:
                    raise BackupError("unsafe")
                keys = re.findall(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                                  snap.data, re.DOTALL)
                if len(keys) != 1:
                    raise BackupError("protected")
                key = serialization.load_pem_private_key(keys[0], password=None)
                if key.public_key() != cert.public_key() or key.public_key() == issuer.public_key():
                    raise BackupError("protected")


def _differences(state: _State, archived: _Files, roots: Roots) -> _Files:
    target = state.target
    index = archived.get(target.ca.index)
    if not index:
        raise BackupError("manifest")
    records = certificate_records(index.data.decode(), datetime.now(timezone.utc))
    if state.revoked - {int(r.serial, 16) for r in records if r.state is CertificateState.REVOKED}:
        raise BackupError("revocation")
    for path in (target.ca.serial_file, target.ca.crl_number):
        if path and archived.get(path) != state.files[path]:
            raise BackupError("counters")
    if any(archived.get(path) != state.files[path] for path in state.protected):
        raise BackupError("protected")
    if target.instance.config not in archived:
        raise BackupError("manifest")
    changes = {p: v for p, v in archived.items() if state.files.get(p) != v}
    if changes.keys() - state.eligible or changes.keys() & state.protected:
        raise BackupError("protected")
    # An active CCD must never be recreated over a removed identity or free another lease.
    _check_client_files(state, changes)
    _check_ccd(state, changes, roots)
    return changes


class InstanceBackups:
    """One local server. A preview contains hashes and names only, never archive data."""

    def __init__(
        self, unit: str, destination: Path, *, roots: Roots = Roots(),
        refresh: Callable[[str, Roots], Instance] = inspect_named_instance,
    ) -> None:
        if not re.fullmatch(r"openvpn[-@][a-zA-Z0-9_.@-]+\.service", unit):
            raise BackupError("instance")
        if (not destination.is_absolute() or ".." in destination.parts
                or (destination / "openvpn").is_relative_to(roots.config)):
            raise BackupError("unsafe")
        self.directory = destination / "openvpn" / unit
        self.unit, self.roots, self.refresh = unit, roots, refresh
        if roots.config.is_relative_to(self.directory):
            raise BackupError("unsafe")

    def _storage(self, *, create: bool) -> bool:
        trusted_directory(self.directory.parent.parent)
        for folder in (self.directory.parent, self.directory):
            if snapshot_output(folder).kind == "missing":
                if not create:
                    return False
                ensure_managed_directory(folder, mode=0o700)
            trusted_directory(folder)
            if snapshot_output(folder).mode != 0o700:
                raise BackupError("unsafe")
        return True

    def archives(self) -> list[Path]:
        if not self._storage(create=False):
            return []
        return [p for p in list_directory_backups(self.directory)
                if re.fullmatch(r"[a-zA-Z0-9_.-]+\.7z", p.name)]

    def _check(self, archive: Path) -> str:
        # Trust a receipt written in the root-only store, not a hash supplied by an archive.
        if archive not in self.archives():
            raise BackupError("unsafe")
        receipt = read_ca_file(archive.with_suffix(".sha256"), 64)
        if (archive.lstat().st_nlink != 1 or archive.lstat().st_uid != os.geteuid()
                or archive.lstat().st_mode & 0o077 or archive.stat().st_size > _MAX + 65536):
            raise BackupError("unsafe")
        digest = sha256()
        with archive.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        if receipt.data != digest.hexdigest().encode():
            raise BackupError("integrity")
        return digest.hexdigest()

    def delete(self, archive: Path, typed: str) -> None:
        if typed != archive.name or archive not in self.archives():
            raise BackupError("confirmation")
        archive.unlink()
        archive.with_suffix(".sha256").unlink(missing_ok=True)

    def _target(self) -> Target:
        return load_target(self.refresh(self.unit, self.roots), self.roots, require_fresh_status=False)

    def _read(self, target: Target) -> _State:
        current = self._target()
        if current.ca != target.ca or current.instance.config != target.instance.config:
            raise BackupError("changed")
        return _snapshot(current, self.roots)

    def _save(self, state: _State, password: str, label: str) -> Path:
        if len(password) < 12:
            raise BackupError("password")
        self._storage(create=True)
        data = _manifest(state, self.roots.config)
        touch_runtime_operation()
        with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
            stage = Path(tmp) / "snapshot"
            stage.mkdir(mode=0o700)
            ensure_managed_file(stage / "manifest.json", data, mode=0o600, max_file_bytes=_MAX)
            result = create_directory_backup(stage, self.directory, archive_label=label, password=password)
        archive = Path(result.path)
        try:
            touch_runtime_operation()
            if read_encrypted_member(archive, _MEMBER, password=password, max_bytes=_MAX) != data:
                raise BackupError("integrity")
            if self._read(state.target).files != state.files:
                raise BackupError("changed")
            digest = sha256(archive.read_bytes()).hexdigest().encode()
            ensure_managed_file(archive.with_suffix(".sha256"), digest, mode=0o600)
            self._check(archive)
        except BaseException:
            archive.unlink(missing_ok=True)
            archive.with_suffix(".sha256").unlink(missing_ok=True)
            raise
        return archive

    def create(self, password: str) -> Path:
        target = self._target()
        with issuance_lock(target.ca):
            return self._save(self._read(target), password, "openvpn")

    def _plan(self, state: _State, archive: Path, password: str) -> tuple[Review, _Files]:
        digest = self._check(archive)
        data = read_encrypted_member(archive, _MEMBER, password=password, max_bytes=_MAX)
        touch_runtime_operation()
        files = _decode(data, self.roots.config, state)
        changes = _differences(state, files, self.roots)
        names = tuple(("* " if path in state.files else "+ ") + str(path.relative_to(self.roots.config))
                      for path in sorted(changes))
        return Review(archive, self.unit, state.fingerprint, digest, _identity(state.files),
                      len(files), names, len(state.files.keys() - files.keys())), changes

    def preview(self, archive: Path, password: str) -> Review:
        target = self._target()
        with issuance_lock(target.ca):
            return self._plan(self._read(target), archive, password)[0]

    def restore(self, review: Review, password: str, typed: str) -> Path:
        if not review.changes or typed != self.unit or review.unit != self.unit:
            raise BackupError("confirmation")
        target = self._target()
        with issuance_lock(target.ca):
            state = self._read(target)
            fresh, changes = self._plan(state, review.archive, password)
            if fresh != review:
                raise BackupError("changed")
            safety = self._save(state, password, "before_restore")
            current = self._read(target)
            if (self._check(review.archive) != fresh.digest or current.files != state.files
                    or _differences(current, state.files | changes, self.roots) != changes):
                raise BackupError("changed")
            touch_runtime_operation()
            self._apply(current, changes)
            return safety

    def _apply(self, state: _State, changes: _Files) -> None:
        previous: list[ManagedPathSnapshot] = []
        target = state.target
        try:
            # Publish keys and profiles before CCD access. Never replace the CA or lease history.
            for path, snap in sorted(changes.items(), key=lambda pair: pair[0].parent == target.ccd):
                if path.is_relative_to(target.clients):
                    for folder in (target.clients_root, target.clients, path.parent):
                        before = snapshot_output(folder)
                        if before.kind == "missing":
                            ensure_managed_directory(folder, mode=0o700)
                            previous.append(before)
                        trusted_directory(folder)
                before = snapshot_output(path)
                if before != state.files.get(path, ManagedPathSnapshot(path, "missing")):
                    raise BackupError("changed")
                previous.append(before)
                ensure_managed_file(path, snap.data, mode=snap.mode, uid=snap.uid, gid=snap.gid)
            final = self._read(target)
            if (final.files != state.files | changes or _layout(final.target.server) != _layout(target.server)
                    or final.target.ccd != target.ccd):
                raise BackupError("changed")
        except BaseException:
            failed = False
            for old in reversed(previous):
                try:
                    restore_managed_path(old)
                except (OSError, RuntimeError, ValueError):
                    failed = True
            if failed:
                raise BackupError("rollback") from None
            raise
