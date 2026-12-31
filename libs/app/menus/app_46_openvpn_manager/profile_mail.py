"""One confirmed, current OpenVPN client profile via the application SMTP transport."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from typing import Callable

from cryptography.hazmat.primitives import serialization

from libs.JBLibs.mail import MailAttachment, is_valid_mail_address
from libs.app import mail_hlp

from .client_inventory import CertificateState, Client, current_record
from .client_lifecycle import ClientChanged
from .client_provision import Target, _profile_contents, _tls_material, load_target, valid_cn, validate_profile
from .inventory import Instance, Roots, _public_certificate, inspect_named_instance
from .issuance_files import PendingIssuanceError, issuance_lock, load_pending
from .renewal import existing_profile
from .revocation import _client_certificate, _signed_crl
from .webmin_ca import read_ca_file


@dataclass(frozen=True)
class Delivery:
    unit: str
    cn: str
    serial: str
    remote: str
    recipient: str
    digest: str

    @property
    def filename(self) -> str:
        return f"{self.cn}-inline.ovpn"


def _profile(target: Target, client: Client, recipient: str) -> tuple[Delivery, bytes]:
    """Rebuild only from verified components, never attach arbitrary files or use the CA key."""
    cn = client.common_name
    record = current_record(client.certificates)
    if (not valid_cn(cn) or cn.casefold() in {"ca", "default"} or not target.instance.clients
            or client not in target.instance.clients.rows or record is None
            or record.state is not CertificateState.VALID or not is_valid_mail_address(recipient)
            or len(recipient) > 254 or not recipient.isprintable() or recipient.strip() != recipient):
        raise ClientChanged
    if load_pending(target.ca) is not None:
        raise PendingIssuanceError("unfinished issuance")
    draft = existing_profile(target, client)
    validate_profile(target, draft)
    issuer = _public_certificate(target.ca.certificate)
    cert = _client_certificate(target, issuer, cn, record)
    if (target.server.server_certificate and
            cert.serial_number == _public_certificate(target.server.server_certificate).serial_number):
        raise ClientChanged
    now = datetime.now(timezone.utc)
    if (not issuer.not_valid_before_utc <= now < issuer.not_valid_after_utc
            or not cert.not_valid_before_utc <= now < cert.not_valid_after_utc
            or cert.not_valid_after_utc != record.expires or target.server.crl is None):
        raise ClientChanged
    crl = _signed_crl(read_ca_file(target.server.crl).data, issuer)
    if (not crl.next_update_utc or not crl.last_update_utc <= now < crl.next_update_utc
            or crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None):
        raise ClientChanged
    folder = target.clients / cn
    path = folder / f"{cn}.key"
    if not path.exists():
        path = target.ca.index.parent / f"{cn}.key"
    if path in {target.ca.private_key, target.server.server_key, target.server.tls_key}:
        raise ClientChanged
    snapshot = read_ca_file(path, 64 * 1024)
    if snapshot.mode is None or snapshot.mode & 0o077 or path.lstat().st_nlink != 1:
        raise ClientChanged
    key = serialization.load_pem_private_key(snapshot.data, password=None)
    der = serialization.Encoding.DER
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    if (key.public_key().public_bytes(der, spki) != cert.public_key().public_bytes(der, spki)
            or cert.public_key().public_bytes(der, spki) == issuer.public_key().public_bytes(der, spki)):
        raise ClientChanged
    pem = serialization.Encoding.PEM
    _, profile = _profile_contents(
        target, draft, issuer.public_bytes(pem), cert.public_bytes(pem),
        key.private_bytes(pem, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()),
        *_tls_material(target),
    )
    inline = folder / f"{cn}-inline.ovpn"
    if inline.exists() and read_ca_file(inline, 512 * 1024).data != profile:
        raise ClientChanged
    remote = f"{draft.server_host} · {target.server.port}/{target.server.protocol}"
    return Delivery(target.instance.unit, cn, record.serial, remote, recipient.lower(),
                    hashlib.sha256(profile).hexdigest()), profile


def preview_delivery(
    instance: Instance, client: Client, recipient: str, *, roots: Roots = Roots(), configured_host: str = "",
) -> Delivery:
    target = load_target(instance, roots, configured_host, require_fresh_status=False)
    return _profile(target, client, recipient)[0]


def send_profile(
    preview: Delivery, subject: str, body: str, *, roots: Roots = Roots(), configured_host: str = "",
    refresh: Callable[[str, Roots], Instance] = inspect_named_instance,
) -> bool:
    """Bind the final check to the approved digest, identity and single recipient."""
    target = load_target(refresh(preview.unit, roots), roots, configured_host, require_fresh_status=False)
    with issuance_lock(target.ca):
        fresh = load_target(refresh(preview.unit, roots), roots, configured_host, require_fresh_status=False)
        if fresh.ca != target.ca or fresh.instance.clients is None:
            raise ClientChanged
        client = next((c for c in fresh.instance.clients.rows if c.common_name == preview.cn), None)
        if client is None:
            raise ClientChanged
        delivery, data = _profile(fresh, client, preview.recipient)
        if delivery != preview:
            raise ClientChanged
        attachment = MailAttachment.from_bytes(delivery.filename, data, "application/x-openvpn-profile")
        sent, _ = mail_hlp.send_mail([delivery.recipient], subject, body, attachments=[attachment])
        return sent
