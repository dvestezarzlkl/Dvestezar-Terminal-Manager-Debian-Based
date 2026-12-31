"""Rotate a Webmin client identity without allocating, writing or releasing its CCD."""

from __future__ import annotations

from dataclasses import replace
import hashlib
from ipaddress import IPv4Address
import json
from pathlib import Path
import tempfile
from typing import Callable

from libs.app.runtime_lock import touch_runtime_operation

from .client_inventory import Client, current_record
from .client_lifecycle import ClientChanged, Review, _current
from .client_provision import (
    ClientDraft, IssuanceResult, ProvisionError, Target, _DEFAULTS, _METADATA, _allowed_paths,
    _plan_files, _tls_material, validate_profile, validity_options,
)
from .inventory import Instance, Roots, inspect_named_instance
from .issuance_files import (
    Change, PendingIssuance, PendingIssuanceError, commit_issuance, issuance_lock, load_pending,
    recover_issuance, snapshot_output,
)
from .management import management_session
from .revocation import prepare_revocation
from .webmin_ca import issue_staged, read_ca_file


def _fixed_address(target: Target, client: Client) -> IPv4Address:
    overview, ccd = target.instance.clients, client.ccd
    if (not overview or not ccd or ccd.removed or ccd.path != target.ccd / client.common_name
            or not ccd.fixed_ip or ccd.fixed_ip not in target.network or ccd.fixed_ip == target.network[1]):
        raise ClientChanged
    for other in overview.rows:
        if other.common_name == client.common_name:
            if any(isinstance(ip, IPv4Address) and ip != ccd.fixed_ip for ip in other.addresses):
                raise ClientChanged
        elif (other.ccd and other.ccd.fixed_ip == ccd.fixed_ip) or ccd.fixed_ip in other.addresses:
            raise ClientChanged
    return ccd.fixed_ip


def existing_profile(target: Target, client: Client) -> ClientDraft:
    """Preserve per-client settings, including the previous duration. Support pre-SysApps CCDs."""
    cn = client.common_name
    current = current_record(client.certificates)
    if current is None:
        raise ClientChanged
    address = _fixed_address(target, client)
    path = target.clients / cn / _METADATA
    if snapshot_output(path).kind == "missing":
        return ClientDraft(cn, cn, address, target.host, 365)
    try:
        meta = json.loads(read_ca_file(path, 8192).data)
        if (meta["version"] != 1 or meta["common_name"] != cn or meta["serial"] != current.serial
                or meta["fixed_ip"] != str(address) or meta["zip"] is not False
                or meta["validity_days"] not in (365, 730, 3650)
                or not all(isinstance(meta[key], str) for key in ("name", "branch", "description", "server_host"))):
            raise ClientChanged
        draft = ClientDraft(meta["name"], cn, address, meta["server_host"], meta["validity_days"],
                            meta["branch"], meta["description"])
        validate_profile(target, draft)
        return draft
    except (TypeError, KeyError, ValueError) as error:
        raise ClientChanged from error


def renew_client(
    review: Review, draft: ClientDraft, typed_cn: str, *, passphrase: str = "", roots: Roots = Roots(),
    refresh: Callable[[str, Roots], Instance] = inspect_named_instance,
) -> IssuanceResult:
    """Sign against the isolated revoked index. Publish the CRL only after all other writes verify."""
    cn, ca = review.client.common_name, review.target.ca
    current = current_record(review.client.certificates)
    if (not review.renewing or review.remove or cn != typed_cn or current is None or not review.ccd
            or draft.common_name != cn or draft.validity_days not in validity_options(review.target)):
        raise ClientChanged
    validate_profile(review.target, draft)
    with issuance_lock(ca):
        if load_pending(ca) is not None:
            raise PendingIssuanceError("recover unfinished CA issuance first")
        checked = _current(review, roots, refresh)
        target = checked.target
        original = existing_profile(target, checked.client)
        if draft != replace(original, validity_days=draft.validity_days, server_host=draft.server_host):
            raise ClientChanged
        tls = _tls_material(target)
        serial = read_ca_file(ca.serial_file, 128)
        with management_session(target, roots) as control:
            touch_runtime_operation()
            revoke = prepare_revocation(target, cn, checked.client.certificates or (), passphrase, renewing=True)
            index = replace(revoke.index, data=revoke.new_index, size=len(revoke.new_index),
                            sha256=hashlib.sha256(revoke.new_index).hexdigest())
            with tempfile.TemporaryDirectory(prefix="sysapps-openvpn-renew-") as directory:
                issued = issue_staged(ca, Path(directory), cn, draft.validity_days, index, serial, passphrase,
                                      replacing_serial=current.serial)
            touch_runtime_operation()
            fresh = _current(checked, roots, refresh)
            if _fixed_address(fresh.target, fresh.client) != draft.address or _tls_material(target) != tls:
                raise ClientChanged
            changes = _plan_files(fresh.target, draft, issued, revoke.index, serial, *tls, replacing=fresh.files)
            if revoke.number is not None and revoke.new_number is not None:
                changes += (Change(revoke.number, revoke.number.mode or 0o600, revoke.new_number),)

            def verify_identity() -> None:
                control.verify_pid()
                if (read_ca_file(target.ccd / cn, 32768) != checked.ccd
                        or read_ca_file(ca.certificate).sha256 != checked.ca_sha
                        or not target.instance.config or read_ca_file(target.instance.config).sha256 != checked.config_sha
                        or _tls_material(target) != tls):
                    raise ClientChanged
                instance = refresh(target.instance.unit, roots)
                if (instance.pid != target.instance.pid or not instance.clients or not instance.clients.ccd_verified
                        or not instance.clients.links_by_cn or instance.server != target.server):
                    raise ClientChanged
                latest = next((row for row in instance.clients.rows if row.common_name == cn), None)
                if (not latest or latest.ccd != checked.client.ccd
                        or _fixed_address(replace(target, instance=instance), latest) != draft.address):
                    raise ClientChanged
                for peer in control.sessions():
                    if peer.common_name != cn and draft.address in peer.addresses:
                        raise ClientChanged

            def finish() -> None:
                touch_runtime_operation()
                control.disconnect(cn)
                verify_identity()

            commit_issuance(ca, target.instance.unit, cn, issued.serial_filename, changes,
                            crl=Change(revoke.crl, revoke.crl.mode or 0o600, revoke.new_crl),
                            before_publish=verify_identity, finish=finish)
    folder = target.clients / cn
    return IssuanceResult(draft, folder / f"{cn}.ovpn", folder / f"{cn}-inline.ovpn", issued.serial)


def recover_renewal(target: Target, pending: PendingIssuance, typed_cn: str, roots: Roots = Roots()) -> bool:
    """An interrupted renewal may roll back only while the original CRL is still in place."""
    cn, ca, crl = pending.common_name, target.ca, target.server.crl
    if (not pending.renewal or pending.unit != target.instance.unit or crl is None
            or pending.changes[-1].before.path != crl or pending.changes[-1].before.kind != "file"):
        raise ProvisionError("unverified renewal record")
    paths = _allowed_paths(target, cn, pending.serial_filename) - {target.ccd / cn, target.clients / _DEFAULTS}
    paths.add(crl)
    if ca.crl_number is not None:
        paths.add(ca.crl_number)
    paths.difference_update(p for p in (ca.private_key, ca.certificate, ca.profile, target.server.tls_key,
                                        target.server.server_certificate, target.server.server_key) if p is not None)

    def finish() -> None:
        with management_session(target, roots) as control:
            control.disconnect(cn)

    return recover_issuance(ca, pending, typed_cn, paths, finish=finish)
