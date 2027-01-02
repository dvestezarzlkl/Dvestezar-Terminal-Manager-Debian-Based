"""Resolve and use the existing Webmin OpenSSL CA without writing its live database."""

from __future__ import annotations

from configparser import ConfigParser, Error as ConfigError
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from itertools import islice
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from libs.JBLibs.managed_fs import ManagedFsError, ManagedPathSnapshot, snapshot_managed_path

from .client_inventory import CertificateState, certificate_records
from .inventory import Instance, Roots, _public_certificate, _under_roots


class CAError(ValueError):
    """The selected CA could not produce a verified client certificate."""


@dataclass(frozen=True)
class WebminCA:
    profile: Path
    certificate: Path
    private_key: Path
    index: Path
    serial_file: Path
    issued_dir: Path
    policy: tuple[tuple[str, str], ...]
    digest: str
    unique_subject: bool
    crl_number: Path | None
    crl_days: int


@dataclass(frozen=True)
class IssuedClient:
    serial: str
    serial_filename: str
    certificate: bytes = field(repr=False)
    private_key: bytes = field(repr=False)
    csr: bytes = field(repr=False)
    issuer: bytes = field(repr=False)
    index: bytes = field(repr=False)
    next_serial: bytes = field(repr=False)


_VARIABLE = re.compile(r"\$(?:\{([a-zA-Z0-9_:]+)\}|([a-zA-Z0-9_:]+))")
_FIELD_OIDS: dict[str, ObjectIdentifier] = {
    "countryName": NameOID.COUNTRY_NAME,
    "stateOrProvinceName": NameOID.STATE_OR_PROVINCE_NAME,
    "localityName": NameOID.LOCALITY_NAME,
    "organizationName": NameOID.ORGANIZATION_NAME,
    "organizationalUnitName": NameOID.ORGANIZATIONAL_UNIT_NAME,
    "commonName": NameOID.COMMON_NAME,
    "emailAddress": NameOID.EMAIL_ADDRESS,
    "serialNumber": NameOID.SERIAL_NUMBER,
}


def read_ca_file(path: Path, limit: int = 2 * 1024 * 1024) -> ManagedPathSnapshot:
    """Snapshot a CA file with the shared no-follow file helper."""
    snapshot = snapshot_managed_path(path, max_file_bytes=limit)
    if snapshot.kind != "file" or snapshot.uid != os.geteuid() or snapshot.mode is None or snapshot.mode & 0o022:
        raise CAError("CA file is missing or writable by another account")
    return snapshot


def _openssl_path(
    parser: ConfigParser, section: str, key: str, cwd: Path, directory: Path, roots: Roots,
) -> Path:
    def lookup(selected: str, name: str, chain: tuple[tuple[str, str], ...] = ()) -> str:
        identifier = selected, name
        if identifier in chain or len(chain) > 10:
            raise CAError("recursive OpenSSL variable")
        if selected == "ENV":
            if name != "KEY_DIR":
                raise CAError("unsupported OpenSSL environment reference")
            return str(directory)
        value = parser.get(selected, name).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]

        def expand(match: re.Match[str]) -> str:
            reference = match[1] or match[2]
            group, separator, field_name = reference.partition("::")
            return lookup(group if separator else selected, field_name if separator else reference,
                          (*chain, identifier))

        return _VARIABLE.sub(expand, value)

    return _under_roots(cwd, lookup(section, key), (roots.config,))


def _read_profile(profile: Path, instance: Instance, roots: Roots) -> WebminCA | None:
    certificate, cwd = instance.ca_certificate, instance.working_directory
    assert certificate is not None and cwd is not None
    data = read_ca_file(profile, 128 * 1024).data.decode("utf-8")
    parser = ConfigParser(interpolation=None, delimiters=("=",), inline_comment_prefixes=("#",))
    parser.optionxform = str
    # OpenSSL permits global assignments before the first named section.
    # OpenSSL configuration examples traditionally pad section names with spaces.
    data = re.sub(r"(?m)^[ \t]*\[[ \t]*([A-Za-z0-9_.-]+)[ \t]*\]", r"[\1]", data)
    parser.read_string("[sysapps_global]\n" + data)
    section = parser.get("ca", "default_ca")
    dir_path = certificate.parent

    def option(name: str) -> Path:
        return _openssl_path(parser, section, name, cwd, dir_path, roots)

    if option("certificate") != certificate:
        return None
    index = option("database")
    if index != instance.ca_index or index.parent != dir_path:
        raise CAError("CA database does not match the VPN instance")
    serial, issued, private = option("serial"), option("new_certs_dir"), option("private_key")
    if not issued.is_relative_to(dir_path) or serial.parent != dir_path or private.parent != dir_path:
        raise CAError("Webmin CA paths do not belong to one CA directory")
    if len({index, serial, private, certificate}) != 4:
        raise CAError("Webmin CA file paths overlap")

    field_section = parser.get(section, "policy")
    policy = tuple(parser.items(field_section))
    if (dict(policy).get("commonName") != "supplied" or
            any(name not in _FIELD_OIDS or rule not in {"match", "supplied", "optional"} for name, rule in policy)):
        raise CAError("unsupported CA subject policy")
    digest = parser.get(section, "default_md", fallback="sha256").lower()
    if digest not in {"sha256", "sha384", "sha512", "default"}:
        raise CAError("unsupported CA signing digest")
    subject_option = parser.get(section, "unique_subject", fallback="yes")
    attr = index.with_name(index.name + ".attr")
    if attr.exists():
        attr_data = read_ca_file(attr, 4096).data.decode("ascii")
        attr_match = re.search(r"(?m)^\s*unique_subject\s*=\s*(yes|no)\s*$", attr_data)
        if attr_match is None:
            raise CAError("unverified CA index attributes")
        subject_option = attr_match[1]
    if subject_option not in {"yes", "no"}:
        raise CAError("unverified CA subject uniqueness")
    if not issued.is_dir():
        raise CAError("CA certificate output directory is missing")
    meta = private.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or
            stat.S_IMODE(meta.st_mode) & 0o077):
        raise CAError("CA private key is not protected")
    read_ca_file(index)
    read_ca_file(serial, 128)
    number = option("crlnumber") if parser.has_option(section, "crlnumber") else None
    days = parser.getint(section, "default_crl_days", fallback=30)
    return WebminCA(profile, certificate, private, index, serial, issued, policy,
                    "sha256" if digest == "default" else digest, subject_option == "yes", number, days)


def find_webmin_ca(instance: Instance, roots: Roots = Roots()) -> WebminCA:
    """Require one existing CA configuration which matches the server certificate and index."""
    if instance.ca_certificate is None or instance.ca_index is None or instance.working_directory is None:
        raise CAError("instance CA certificate or database is unavailable")
    binding_path = instance.ca_certificate.parent / ".sysapps-authority.json"
    if binding_path.exists():
        try:
            binding = json.loads(read_ca_file(binding_path, 4096).data)
            server_path = instance.server.server_certificate if instance.server else None
            if instance.config is None or server_path is None:
                raise ValueError("server identity is missing")
            ca = _public_certificate(instance.ca_certificate)
            server = _public_certificate(server_path)
            expected = {
                "version": 1, "instance": instance.config.stem,
                "ca_sha256": hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest(),
                "server_sha256": hashlib.sha256(server.public_bytes(serialization.Encoding.DER)).hexdigest(),
            }
            if binding != expected:
                raise ValueError("CA binding mismatch")
            server.verify_directly_issued_by(ca)
        except (ValueError, KeyError, TypeError, InvalidSignature) as error:
            raise CAError("the managed server or its dedicated CA identity changed") from error
    candidates = set(islice(roots.config.glob("*.cnf"), 129))
    candidates.update(islice(instance.ca_certificate.parent.glob("*.cnf"), 129))
    if len(candidates) > 128:
        raise CAError("too many OpenSSL configuration candidates")
    matches: list[WebminCA] = []
    for path in sorted(candidates):
        try:
            if (candidate := _read_profile(path, instance, roots)) is not None:
                matches.append(candidate)
        except (ConfigError, ManagedFsError, OSError, ValueError):
            continue
    if len(matches) != 1:
        raise CAError("no unique, verified Webmin CA profile")
    return matches[0]


def _subject(ca: WebminCA, issuer: x509.Certificate, cn: str) -> x509.Name:
    attributes: list[x509.NameAttribute] = []
    for name, rule in ca.policy:
        oid = _FIELD_OIDS[name]
        if name == "commonName":
            attributes.append(x509.NameAttribute(oid, cn))
            continue
        defaults = issuer.subject.get_attributes_for_oid(oid)
        if len(defaults) == 1:
            attributes.append(defaults[0])
        elif rule != "optional":
            raise CAError("CA does not provide a required subject default")
    return x509.Name(attributes)


def _staged_config(ca: WebminCA, *, server: bool = False) -> str:
    subject = "yes" if ca.unique_subject else "no"
    policy = "\n".join(f"{name} = {value}" for name, value in ca.policy)
    return f"""[ca]
default_ca = issuer

[issuer]
database = index.txt
serial = serial
new_certs_dir = issued
certificate = issuer.crt
default_md = {ca.digest}
default_days = 365
default_crl_days = {ca.crl_days}
{"crlnumber = crlnumber" if ca.crl_number else ""}
policy = webmin_subject
unique_subject = {subject}
copy_extensions = none
x509_extensions = vpn_client

[webmin_subject]
{policy}

[vpn_client]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = {"serverAuth" if server else "clientAuth"}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
"""


def run_staged_ca(ca: WebminCA, stage: Path, passphrase: str, *arguments: str) -> None:
    """Run one OpenSSL CA command in the private workspace using the verified key descriptor."""
    if "\n" in passphrase or "\r" in passphrase:
        raise CAError("invalid CA passphrase")
    executable = shutil.which("openssl", path=os.defpath)
    if executable is None:
        raise CAError("OpenSSL command is unavailable")

    flags = os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(ca.private_key, flags)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
            raise CAError("CA private key is not protected")
        # Pass the certificate authority key by descriptor. Its value and any
        # passphrase never go into the config, arguments, or application log.
        options = [executable, "ca", "-batch", "-notext", "-config", "issuer.cnf",
                   "-keyfile", f"/proc/self/fd/{fd}", "-passin", "stdin", *arguments]
        result = subprocess.run(options, input=(passphrase + "\n").encode("utf-8"),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=stage,
                                env={"LC_ALL": "C", "PATH": os.defpath}, pass_fds=(fd,), timeout=25, check=False)
    except subprocess.TimeoutExpired as error:
        raise CAError("OpenSSL operation timed out") from error
    finally:
        os.close(fd)
    if result.returncode:
        raise CAError("OpenSSL rejected the CA operation")


def issue_staged(
    ca: WebminCA, stage: Path, cn: str, validity_days: int,
    index: ManagedPathSnapshot, serial: ManagedPathSnapshot, passphrase: str = "",
    *, replacing_serial: str | None = None,
    server_certificate: x509.Certificate | None = None, server_private_key: bytes | None = None,
) -> IssuedClient:
    """Sign using the existing CA key. OpenSSL writes only in the private staging directory."""
    if index.path != ca.index or serial.path != ca.serial_file or not re.fullmatch(rb"[0-9a-fA-F]{1,40}", serial.data.strip()):
        raise CAError("invalid or unmatched CA serial")
    expected = int(serial.data.strip(), 16)
    if expected <= 0 or expected.bit_length() > 159:
        raise CAError("invalid CA serial range")
    server = server_certificate is not None
    if server != (server_private_key is not None):
        raise CAError("server renewal requires both the existing certificate and key")
    valid_duration = 30 <= validity_days <= 1095 if server else validity_days in {365, 730, 3650}
    if not valid_duration or "\n" in passphrase or "\r" in passphrase:
        raise CAError("invalid certificate validity or passphrase")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", cn):
        raise CAError("invalid client common name")
    issuer = _public_certificate(ca.certificate)
    now = datetime.now(timezone.utc)
    if not issuer.not_valid_before_utc <= now or now + timedelta(days=validity_days, minutes=1) > issuer.not_valid_after_utc:
        raise CAError("CA expires before the selected client validity")
    try:
        if not issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise CAError("configured certificate is not a CA")
    except x509.ExtensionNotFound as error:
        raise CAError("configured certificate is not a verified CA") from error

    old_records = certificate_records(index.data.decode("utf-8"), now)
    history = [r for r in old_records if r.common_name and r.common_name.casefold() == cn.casefold()]
    if server:
        assert server_certificate is not None
        server_certificate.verify_directly_issued_by(issuer)
        names = server_certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if (server_private_key is None or ca.unique_subject or replacing_serial is not None
                or len(names) != 1 or names[0].value != cn
                or not isinstance(server_certificate.public_key(), rsa.RSAPublicKey)
                or server_certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or list(server_certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
                != [ExtendedKeyUsageOID.SERVER_AUTH]
                or not any(int(row.serial, 16) == server_certificate.serial_number
                           and row.state is not CertificateState.REVOKED and row.common_name == cn for row in history)):
            raise CAError("server renewal requires its verified non-revoked identity and non-unique CA subjects")
    elif replacing_serial is None:
        if history:
            raise CAError("client common name already has a certificate history")
    elif (not any(r.serial == replacing_serial for r in history)
          or any(r.common_name != cn or r.state is not CertificateState.REVOKED for r in history)):
        raise CAError("renewal requires an exact, staged revocation")
    if any(int(record.serial, 16) == expected for record in old_records):
        raise CAError("CA serial already exists")
    key = (serialization.load_pem_private_key(server_private_key, None) if server_private_key is not None
           else rsa.generate_private_key(public_exponent=65537, key_size=2048))
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CAError("unsupported certificate key type")
    if server_certificate is not None and key.public_key().public_numbers() != server_certificate.public_key().public_numbers():
        raise CAError("server certificate and private key differ")
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    subject = server_certificate.subject if server_certificate is not None else _subject(ca, issuer, cn)
    csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
    csr_pem = csr.public_bytes(serialization.Encoding.PEM)
    issuer_pem = issuer.public_bytes(serialization.Encoding.PEM)
    (stage / "index.txt").write_bytes(index.data)
    (stage / "serial").write_bytes(serial.data)
    (stage / "issuer.crt").write_bytes(issuer_pem)
    (stage / "request.csr").write_bytes(csr_pem)
    (stage / "issuer.cnf").write_text(_staged_config(ca, server=server), encoding="utf-8")
    (stage / "issued").mkdir(mode=0o700)

    run_staged_ca(ca, stage, passphrase, "-days", str(validity_days), "-in", "request.csr", "-out", "client.crt")

    created = (stage / "client.crt").read_bytes()
    signed = x509.load_pem_x509_certificate(created)
    try:
        signed.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError, TypeError) as error:
        raise CAError("client certificate signature could not be verified") from error
    def public_key_bytes(certificate_key: object) -> bytes:
        if not isinstance(certificate_key, rsa.RSAPublicKey):
            raise CAError("issued certificate key type differs from the client key")
        return certificate_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    if (signed.serial_number != expected or signed.subject != csr.subject
            or public_key_bytes(signed.public_key()) != public_key_bytes(key.public_key())
            or signed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or list(signed.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
            != [ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]):
        raise CAError("issued certificate does not match the approved client")

    files = list((stage / "issued").iterdir())
    if (len(files) != 1 or not re.fullmatch(r"[0-9a-fA-F]{1,40}\.pem", files[0].name)
            or int(files[0].stem, 16) != expected or files[0].read_bytes() != created):
        raise CAError("OpenSSL did not produce the expected serial copy")
    staged_index = (stage / "index.txt").read_bytes()
    next_serial = (stage / "serial").read_bytes()
    new_rows = certificate_records(staged_index.decode("utf-8"), now)
    if (not staged_index.startswith(index.data) or new_rows[:-1] != old_records or len(new_rows) != len(old_records) + 1
            or new_rows[-1].common_name != cn or int(new_rows[-1].serial, 16) != expected
            or int(next_serial.strip(), 16) != expected + 1):
        raise CAError("OpenSSL CA index or next serial does not match the approved operation")
    return IssuedClient(new_rows[-1].serial, files[0].name, created, key_pem, csr_pem,
                        issuer_pem, staged_index, next_serial)
