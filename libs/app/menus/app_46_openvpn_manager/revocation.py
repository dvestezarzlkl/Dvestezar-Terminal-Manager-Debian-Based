"""Revoke a Webmin client's complete certificate history without losing earlier revocations."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import re
import tempfile

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from libs.JBLibs.managed_fs import ManagedPathSnapshot, ensure_managed_file
from libs.app.runtime_lock import touch_runtime_operation

from .client_inventory import CertificateRecord, CertificateState, certificate_records
from .client_provision import Target
from .inventory import _public_certificate
from .issuance_files import trusted_directory
from .webmin_ca import CAError, _staged_config, read_ca_file, run_staged_ca


@dataclass(frozen=True)
class RevocationFiles:
    """Before/after images of the public CA state. The signed CRL is the access boundary."""

    index: ManagedPathSnapshot = field(repr=False)
    crl: ManagedPathSnapshot = field(repr=False)
    number: ManagedPathSnapshot | None = field(repr=False)
    new_index: bytes = field(repr=False)
    new_crl: bytes = field(repr=False)
    new_number: bytes | None = field(repr=False)


def _signed_crl(pem: bytes, issuer: x509.Certificate) -> x509.CertificateRevocationList:
    crl = x509.load_pem_x509_crl(pem)
    if (crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key())
            or pem.count(b"-----BEGIN") != 1 or any(ext.critical for ext in crl.extensions)):
        raise CAError("unverified or unsupported CRL")
    return crl


def _number(crl: x509.CertificateRevocationList) -> int | None:
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        return None


def _client_certificate(
    target: Target, issuer: x509.Certificate, cn: str, record: CertificateRecord,
) -> x509.Certificate:
    serial = int(record.serial, 16)
    candidates = (target.ca.issued_dir / f"{record.serial}.pem",
                  target.ca.issued_dir / f"{record.serial.lower()}.pem",
                  target.ca.index.parent / f"{cn}.crt", target.clients / cn / f"{cn}.crt")
    for path in dict.fromkeys(candidates):
        if not path.exists():
            continue
        read_ca_file(path, 256 * 1024)
        cert = _public_certificate(path)
        if cert.serial_number != serial:
            continue
        try:
            cert.verify_directly_issued_by(issuer)
            names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if len(names) != 1 or names[0].value != cn:
                raise CAError("certificate subject does not match the client")
            if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise CAError("cannot revoke a CA")
            try:
                usages = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                if ExtendedKeyUsageOID.CLIENT_AUTH not in usages or ExtendedKeyUsageOID.SERVER_AUTH in usages:
                    raise CAError("certificate is not a dedicated client certificate")
            except x509.ExtensionNotFound:
                # Some older Webmin certificates lack EKU. Only allow a known CCD identity.
                if not (target.ccd / cn).is_file():
                    raise CAError("unverified legacy client identity")
        except (x509.ExtensionNotFound, InvalidSignature, TypeError) as error:
            raise CAError("cannot authenticate the certificate as a client of this CA") from error
        return cert
    raise CAError("client certificate for the selected serial is missing")


def _verified_index(
    previous: bytes, updated: bytes, cn: str, selected: set[int], now: datetime,
) -> set[int]:
    """Only revocation state and date may change, and only for the confirmed serials."""
    old_lines = previous.splitlines()
    new_lines = updated.splitlines()
    records = certificate_records(updated.decode("utf-8"), now)
    if len(old_lines) != len(new_lines) or len(records) != len(new_lines):
        raise CAError("the CA index changed unexpectedly")
    for old, new, record in zip(old_lines, new_lines, records, strict=True):
        if int(record.serial, 16) in selected:
            a, b = old.split(b"\t"), new.split(b"\t")
            if (record.common_name != cn or record.state is not CertificateState.REVOKED
                    or a[1] != b[1] or a[3:] != b[3:] or not b[2]):
                raise CAError("unexpected client revocation record")
        elif old != new:
            raise CAError("another certificate changed during revocation")
    return {int(r.serial, 16) for r in records if r.state is CertificateState.REVOKED}


def prepare_revocation(
    target: Target, cn: str, records: tuple[CertificateRecord, ...], passphrase: str, *, renewing: bool = False,
    refresh_crl: bool = False,
) -> RevocationFiles:
    """Sign in isolation and check the issuer, time, serials and monotonic CRL number."""
    ca, path = target.ca, target.server.crl
    if path is None or not 1 <= ca.crl_days <= 36500:
        raise CAError("a verified file CRL and validity period are required")
    trusted_directory(path.parent)
    issuer = _public_certificate(ca.certificate)
    now = datetime.now(timezone.utc)
    if not issuer.not_valid_before_utc <= now < issuer.not_valid_after_utc:
        raise CAError("CA certificate is outside its validity period")
    crl = read_ca_file(path)
    old = _signed_crl(crl.data, issuer)
    old_number = _number(old)
    number = read_ca_file(ca.crl_number, 128) if ca.crl_number else None
    if number is not None:
        if (number.path.parent != ca.index.parent or number.path in {
            path, ca.index, ca.serial_file, ca.private_key, ca.certificate, ca.profile,
        } or not re.fullmatch(rb"[0-9A-Fa-f]{1,40}", number.data.strip())
                or old_number is not None and int(number.data, 16) <= old_number):
            raise CAError("invalid CRL number file")
    elif old_number is not None:
        raise CAError("the CA profile is missing the CRL number file")
    index = read_ca_file(ca.index)
    current = certificate_records(index.data.decode("utf-8"), now)
    selected = {int(r.serial, 16) for r in records}
    if ((not selected and not refresh_crl) or {r for r in current if r.common_name == cn} != set(records)
            or (refresh_crl and (selected or cn or renewing))):
        raise CAError("client serials changed after preview")
    revoked = {r.serial_number for r in old}
    pending = [r for r in records if r.state is not CertificateState.REVOKED]
    indexed = {int(r.serial, 16) for r in current if r.state is CertificateState.REVOKED}
    if refresh_crl and revoked != indexed:
        raise CAError("CRL refresh cannot reconcile divergent revocation history")
    if renewing and (revoked != indexed or not pending):
        raise CAError("renewal cannot restore revoked access or reconcile divergent revocations")
    if not revoked <= indexed | selected:
        raise CAError("CRL contains other revocations missing from the CA index")
    if not refresh_crl and not pending and revoked == indexed and old.next_update_utc and old.last_update_utc <= now < old.next_update_utc:
        return RevocationFiles(index, crl, number, index.data, crl.data, number.data if number else None)

    with tempfile.TemporaryDirectory(prefix="sysapps-openvpn-revoke-") as directory:
        stage = Path(directory)
        (stage / "index.txt").write_bytes(index.data)
        (stage / "issuer.crt").write_bytes(issuer.public_bytes(serialization.Encoding.PEM))
        (stage / "issuer.cnf").write_text(_staged_config(ca), encoding="utf-8")
        (stage / "issued").mkdir(mode=0o700)
        if number is not None:
            (stage / "crlnumber").write_bytes(number.data)
        for record in pending:
            cert = _client_certificate(target, issuer, cn, record)
            (stage / "client.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            reason = "superseded" if renewing else "cessationOfOperation"
            run_staged_ca(ca, stage, passphrase, "-revoke", "client.crt", "-crl_reason", reason)
            touch_runtime_operation()
        run_staged_ca(ca, stage, passphrase, "-gencrl", "-out", "new.crl")
        new_index = (stage / "index.txt").read_bytes()
        new_crl = (stage / "new.crl").read_bytes()
        new_number = (stage / "crlnumber").read_bytes() if number is not None else None

    expected = _verified_index(index.data, new_index, cn, selected, now)
    signed = _signed_crl(new_crl, issuer)
    moment = datetime.now(timezone.utc)
    if (not selected <= expected or not revoked <= expected or {r.serial_number for r in signed} != expected
            or signed.next_update_utc is None or not signed.last_update_utc <= moment < signed.next_update_utc):
        raise CAError("the signed CRL does not cover the expected revocations")
    if number is not None and (new_number is None or _number(signed) != int(number.data, 16)
                               or int(new_number, 16) != int(number.data, 16) + 1):
        raise CAError("the signed CRL number changed unexpectedly")
    return RevocationFiles(index, crl, number, new_index, new_crl, new_number)


def publish_revocation(files: RevocationFiles) -> None:
    """Publish monotonically. A retry reconciles the index with a previously published CRL."""
    updates = [(files.crl, files.new_crl), (files.index, files.new_index)]
    if files.number is not None and files.new_number is not None:
        updates.insert(0, (files.number, files.new_number))
    if any(read_ca_file(old.path) != old for old, _ in updates):
        raise CAError("the CA files changed during signing")
    # Advancing the counter first allows a gap on failure but never reuses a signed number.
    # After publishing a CRL, restoring the old CRL would grant access again.
    for original, content in updates:
        if read_ca_file(original.path) != original:
            raise CAError("a CA file changed before publication")
        if original.data != content:
            ensure_managed_file(original.path, content, mode=original.mode, uid=original.uid, gid=original.gid)
        if read_ca_file(original.path).data != content:
            raise CAError("the CA update did not verify")
