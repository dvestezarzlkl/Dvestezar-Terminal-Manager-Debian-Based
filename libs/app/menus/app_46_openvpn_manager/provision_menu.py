"""Local c_menu dialogs for reviewing and issuing an OpenVPN client."""

from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address
import os

from cryptography.exceptions import UnsupportedAlgorithm

from libs.JBLibs.c_menu import c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import confirm, get_input, get_pwd, select, select_item
from libs.JBLibs.managed_fs import ManagedFsError
from libs.JBLibs.term import en_color, text_color
from libs.app import cfg, mail_hlp
from libs.app.runtime_lock import runtime_operation

from .client_provision import (
    AvailableAddresses, ClientDraft, ProvisionError, add_client, available_addresses, load_target,
    recover_client, suggested_cn, valid_cn, valid_host, validity_options,
)
from .client_inventory import Client, current_record
from .profile_mail import preview_delivery, send_profile
from .renewal import existing_profile, recover_renewal, renew_client
from .client_lifecycle import ClientChanged, IncompleteRevocation, RemovalConflict, review_client, revoke_client
from .management import ManagementError
from .inventory import Instance, inspect_named_instance
from .issuance_files import PendingIssuanceError, load_pending
from .webmin_ca import CAError
from .operations_menu import pick_routes
from .lng.default import *


loadLng()
_EXPECTED_ERRORS = (CAError, ManagedFsError, PendingIssuanceError, ProvisionError, OSError, ValueError)


def configuration_fields(instance: Instance) -> list[tuple[str, str]]:
    """Expose the effective server and client settings without credential contents."""
    server = instance.server
    fields = [
        (TXT_VPN_CONFIG, str(instance.config or TXT_VPN_UNKNOWN)),
        (TXT_VPN_TOPOLOGY, instance.topology or TXT_VPN_UNKNOWN),
        (TXT_VPN_CCD, str(instance.ccd_directory or TXT_VPN_UNKNOWN)),
        (TXT_VPN_CA_INDEX, str(instance.ca_index or TXT_VPN_UNKNOWN)),
        (TXT_VPN_STATUS_FILE, str(instance.status_file or TXT_VPN_UNKNOWN)),
        (TXT_VPN_CRL, str(server.crl) if server and server.crl else TXT_VPN_UNKNOWN),
        (TXT_VPN_ZIP_EXPORT, TXT_VPN_ZIP_OFF),
    ]
    if server is not None:
        fields.extend((
            (TXT_VPN_VPN_NETWORK, str(server.network or TXT_VPN_UNKNOWN)),
            (TXT_VPN_DEVICE, server.device or TXT_VPN_UNKNOWN),
            (TXT_VPN_TRANSPORT, server.protocol),
            (TXT_VPN_PORT, str(server.port)),
            (TXT_VPN_LISTEN_ADDRESS, server.bind_host or TXT_VPN_ALL_ADDRESSES),
            (TXT_VPN_ADDRESS_RESERVATIONS, str(server.pool_persist or "—")),
        ))
    try:
        target = load_target(instance, configured_host=str(cfg.SERVER_URL or ""), require_fresh_status=False)
        fields.append((TXT_VPN_CLIENT_REMOTE, target.host or TXT_VPN_UNKNOWN))
        fields.append((TXT_VPN_CA_PROFILE, str(target.ca.profile)))
    except _EXPECTED_ERRORS:
        fields.append((TXT_VPN_CLIENT_REMOTE, str(cfg.SERVER_URL or (server.bind_host if server else "") or TXT_VPN_UNKNOWN)))
        fields.append((TXT_VPN_CA_PROFILE, TXT_VPN_UNKNOWN))
    return fields


def _pick_address(available: AvailableAddresses, context: str) -> IPv4Address | None:
    options: list[c_menu_item | select_item | None] = [
        select_item(text_color(f"{address} · {TXT_VPN_FIRST_FREE}", en_color.BRIGHT_GREEN)
                    if number == 1 else str(address), str(number), address)
        for number, address in enumerate(available.examples(), 1)
    ]
    options.append(select_item(TXT_VPN_IP_ENTER, "m", still=True))
    title = c_menu_block_items([context, text_color(TXT_VPN_IP_CHOOSE, en_color.BRIGHT_CYAN)])
    selected = select(None, options, title=title, itemsOnPage=14, processingText="")
    if selected.item is None:
        return None
    if isinstance(selected.item.data, IPv4Address):
        return selected.item.data

    def valid(value: str) -> bool:
        try:
            return available.accepts(IPv4Address(value))
        except ValueError:
            return False

    entered = get_input(TXT_VPN_IP_ENTER, maxLen=15, rgx=valid, errTx=TXT_VPN_IP_UNAVAILABLE,
                        titleNote=context, clearScreen=True)
    return IPv4Address(entered) if entered is not None else None


def _prompt_text(label: str, maximum: int, context: str, *, optional: bool = False) -> str | None:
    return get_input(label, accept_empty=optional, maxLen=maximum, rgx=lambda value: value.isprintable(),
                     clearScreen=True, titleNote=context + ("\n" + TXT_VPN_OPTIONAL if optional else ""))


def _ca_password_needed(private_key: os.PathLike[str]) -> bool:
    fd = os.open(private_key, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        header = os.read(fd, 192)
    finally:
        os.close(fd)
    return b"BEGIN ENCRYPTED PRIVATE KEY" in header or b"Proc-Type: 4,ENCRYPTED" in header


def _ca_password(private_key: os.PathLike[str]) -> str | None:
    if not _ca_password_needed(private_key):
        return ""
    return get_pwd(TXT_VPN_CA_KEY_PASSWORD, regExpStr=r"^[^\r\n]+$", minLen=4, maxLen=256)


def client_action_dialog(instance: Instance, client: Client, *, remove: bool) -> onSelReturn:
    """Preview and bind each destructive action to the exact, case-sensitive CN."""
    cn = client.common_name
    try:
        review = review_client(instance, client, remove=remove)
        serials = ", ".join(r.serial for r in client.certificates or ())
        note = "\n".join((
            text_color(TXT_VPN_REMOVE_PREVIEW if remove else TXT_VPN_REVOKE_PREVIEW,
                       en_color.BRIGHT_RED if remove else en_color.BRIGHT_YELLOW),
            f"{instance.unit} / CN {cn}",
            f"CCD  {client.ccd.fixed_ip if client.ccd and client.ccd.fixed_ip else '—'}",
            f"{TXT_VPN_CERT_SERIAL}  {serials}",
            TXT_VPN_KEEP_IP,
        ))
        typed = get_input(TXT_VPN_RECOVER_NAME, rgx=lambda value: value == cn, maxLen=63,
                          titleNote=note, clearScreen=True, errTx=TXT_VPN_RECOVER_EXACT)
        if typed is None:
            return onSelReturn()
        password = _ca_password(review.target.ca.private_key)
        if password is None:
            return onSelReturn()
        with runtime_operation("openvpn-remove-client" if remove else "openvpn-revoke-client"):
            result = revoke_client(review, typed, passphrase=password)
        message = TXT_VPN_REMOVED if result.removed else TXT_VPN_REVOKED
        return onSelReturn(ok=message.format(cn=cn, count=result.disconnected), data=result)
    except IncompleteRevocation:
        return onSelReturn(err=TXT_VPN_REVOKE_PARTIAL)
    except ManagementError:
        return onSelReturn(err=TXT_VPN_MANAGEMENT_UNVERIFIED)
    except ClientChanged:
        return onSelReturn(err=TXT_VPN_CLIENT_CHANGED)
    except RemovalConflict:
        return onSelReturn(err=TXT_VPN_REMOVE_CONFLICT)
    except PendingIssuanceError:
        return onSelReturn(err=TXT_VPN_CA_BUSY)
    except _EXPECTED_ERRORS:
        return onSelReturn(err=TXT_VPN_REVOKE_FAILED)


_YEARS = {365: 1, 730: 2, 3650: 10}


def _duration(durations: tuple[int, ...], summary: list[str], previous: int | None = None) -> int | None:
    options: list[c_menu_item | select_item | None] = []
    for days in sorted(durations, key=lambda days: days != previous):
        label = TXT_VPN_VALID_YEARS.format(years=_YEARS[days])
        if days == previous:
            label = text_color(f"{label} · {TXT_VPN_PREVIOUS}", en_color.BRIGHT_GREEN)
        elif days == 365 and previous not in durations:
            label = text_color(TXT_VPN_YEAR_DEFAULT, en_color.BRIGHT_GREEN)
        options.append(select_item(label, str(_YEARS[days]), days))
    chosen = select(None, options, title=c_menu_block_items(
        [*summary, text_color(TXT_VPN_CLIENT_VALIDITY, en_color.BRIGHT_CYAN)]), processingText="")
    value = chosen.item.data if chosen.item is not None else None
    return value if isinstance(value, int) and value in durations else None


def _remote(context: str, address: IPv4Address, default: str) -> str | None:
    host = get_input(TXT_VPN_CLIENT_REMOTE, accept_empty=bool(default), rgx=valid_host, maxLen=253,
                     clearScreen=True, titleNote=f"{context}\nIP  {address}\n" +
                     TXT_VPN_REMOTE_DEFAULT.format(host=default or TXT_VPN_UNKNOWN))
    return None if host is None else host or default


def renew_dialog(instance: Instance, client: Client) -> onSelReturn:
    """Rotate the reviewed client only after the user retypes the exact CN."""
    cn = client.common_name
    try:
        record = current_record(client.certificates)
        if record is None:
            return onSelReturn(err=TXT_VPN_RENEW_UNAVAILABLE)
        review = review_client(instance, client, remove=False, renewing=True)
        target = review.target
        if load_pending(target.ca):
            return onSelReturn(err=TXT_VPN_CA_BUSY)
        previous = existing_profile(target, client)
        durations = validity_options(target)
        if not durations:
            return onSelReturn(err=TXT_VPN_CA_EXPIRES)
        heading = text_color(TXT_VPN_RENEW, en_color.BRIGHT_CYAN)
        identity = f"{instance.unit} · CN {cn}"
        host = _remote(f"{heading}\n{identity}", previous.address, previous.server_host)
        if host is None:
            return onSelReturn()
        summary = [
            heading, identity, f"{TXT_VPN_CERT_SERIAL}  {record.serial} · {record.expires:%Y-%m-%d %H:%M UTC}",
            f"CCD  {previous.address} · {TXT_VPN_KEEP_CCD}",
            f"{TXT_VPN_CLIENT_REMOTE}  {host} · {target.server.port}/{target.server.protocol}",
        ]
        days = _duration(durations, summary, previous.validity_days)
        if days is None:
            return onSelReturn()
        summary.extend((TXT_VPN_VALID_YEARS.format(years=_YEARS[days]),
                        text_color(TXT_VPN_RENEW_IMPACT, en_color.BRIGHT_YELLOW)))
        typed = get_input(TXT_VPN_RECOVER_NAME, rgx=lambda value: value == cn, maxLen=63,
                          clearScreen=True, titleNote="\n".join(summary), errTx=TXT_VPN_RECOVER_EXACT)
        if typed is None:
            return onSelReturn()
        password = _ca_password(target.ca.private_key)
        if password is None:
            return onSelReturn()
        with runtime_operation("openvpn-renew-client"):
            issued = renew_client(review, replace(previous, server_host=host, validity_days=days),
                                  typed, passphrase=password)
        return onSelReturn(ok=TXT_VPN_RENEWED.format(cn=cn, old=record.serial, new=issued.serial,
                                                     ip=previous.address, path=issued.inline_profile_path),
                           data=issued)
    except ManagementError:
        return onSelReturn(err=TXT_VPN_MANAGEMENT_UNVERIFIED)
    except RemovalConflict:
        return onSelReturn(err=TXT_VPN_REMOVE_CONFLICT)
    except PendingIssuanceError:
        return onSelReturn(err=TXT_VPN_CA_BUSY)
    except _EXPECTED_ERRORS:
        return onSelReturn(err=TXT_VPN_RENEW_UNAVAILABLE)


def mail_dialog(instance: Instance, client: Client) -> onSelReturn:
    """Choose one recipient for this send only. Never send automatically after issuance."""
    if not mail_hlp.isConfigured():
        return onSelReturn(err=TXT_VPN_MAIL_CONFIG)
    cn = client.common_name
    identity = f"{instance.unit} · CN {cn}"
    admin = mail_hlp.get_fallback_admin_mail()
    options: list[c_menu_item | select_item | None] = []
    if mail_hlp.is_valid_mail_address(admin):
        options.append(select_item(f"{TXT_VPN_MAIL_ADMIN} · {admin}", "a", admin))
    options.append(select_item(TXT_VPN_MAIL_CUSTOM, "m"))
    chosen = select(None, options, title=c_menu_block_items([TXT_VPN_MAIL, identity]), processingText="")
    if chosen.item is None:
        return onSelReturn()
    recipient = admin if chosen.item.choice == "a" else get_input(
        TXT_VPN_MAIL_CUSTOM, maxLen=254, titleNote=identity, clearScreen=True,
        rgx=mail_hlp.is_valid_mail_address, errTx=TXT_VPN_MAIL_INVALID)
    if not recipient:
        return onSelReturn()
    try:
        host = str(cfg.SERVER_URL or "")
        preview = preview_delivery(instance, client, recipient.strip(), configured_host=host)
        prompt = "\n".join((identity, f"{TXT_VPN_CERT_SERIAL}  {preview.serial}",
                            f"{TXT_VPN_CLIENT_REMOTE}  {preview.remote}", preview.filename,
                            text_color(TXT_VPN_MAIL_SECRET, en_color.BRIGHT_YELLOW),
                            TXT_VPN_MAIL_CONFIRM.format(recipient=preview.recipient)))
        if not confirm(prompt, make_cls=True):
            return onSelReturn()
        with runtime_operation("openvpn-send-profile"):
            sent = send_profile(preview, TXT_VPN_MAIL_SUBJECT.format(cn=cn), TXT_VPN_MAIL_BODY,
                                configured_host=host)
        if sent:
            return onSelReturn(ok=TXT_VPN_MAIL_SENT.format(recipient=preview.recipient))
        return onSelReturn(err=TXT_VPN_MAIL_FAILED)
    except PendingIssuanceError:
        return onSelReturn(err=TXT_VPN_CA_BUSY)
    except (*_EXPECTED_ERRORS, TypeError, UnsupportedAlgorithm):
        return onSelReturn(err=TXT_VPN_MAIL_UNAVAILABLE)


def add_client_dialog(unit: str) -> onSelReturn:
    try:
        target = load_target(inspect_named_instance(unit), configured_host=str(cfg.SERVER_URL or ""),
                             require_fresh_status=False)
        pending = load_pending(target.ca)
        if pending is not None:
            if pending.unit != unit:
                return onSelReturn(err=TXT_VPN_RECOVER_OTHER_INSTANCE.format(unit=pending.unit))
            prompt = TXT_VPN_RECOVER_RENEW if pending.renewal else TXT_VPN_RECOVER_PROMPT
            name = get_input(TXT_VPN_RECOVER_NAME, rgx=lambda value: value == pending.common_name,
                             maxLen=63, titleNote=prompt.format(cn=pending.common_name),
                             errTx=TXT_VPN_RECOVER_EXACT)
            if name is None:
                return onSelReturn()
            with runtime_operation("openvpn-client-recovery"):
                if pending.renewal:
                    finished = recover_renewal(target, pending, name)
                    message = TXT_VPN_RENEW_FINISHED if finished else TXT_VPN_RENEW_RESTORED
                    return onSelReturn(ok=message.format(cn=name))
                recover_client(target, pending, name)
            return onSelReturn(ok=TXT_VPN_RECOVERED.format(cn=name))

        available = available_addresses(target)
        durations = validity_options(target)
        if not available.examples():
            return onSelReturn(err=TXT_VPN_NO_FREE_IP)
        if not durations:
            return onSelReturn(err=TXT_VPN_CA_EXPIRES)

        server = f"{unit} · {target.server.network}"
        name = _prompt_text(TXT_VPN_CLIENT_NAME, 64, server)
        if name is None:
            return onSelReturn()
        default_cn = suggested_cn(name)
        hint = TXT_VPN_CN_DEFAULT.format(cn=default_cn) if default_cn else TXT_VPN_CN_INSTRUCTIONS
        cn = get_input(TXT_VPN_CLIENT_CN, accept_empty=bool(default_cn), rgx=valid_cn, maxLen=63,
                       titleNote=f"{server}\n{TXT_VPN_CLIENT_NAME}  {name}\n{hint}", clearScreen=True)
        if cn is None:
            return onSelReturn()
        common_name = cn or default_cn
        client = f"{server} · CN {common_name}"
        address = _pick_address(available, client)
        if address is None:
            return onSelReturn()
        host = _remote(client, address, target.host)
        if host is None:
            return onSelReturn()
        route = f"{address} → {host} · {target.server.port}/{target.server.protocol}"
        branch = _prompt_text(TXT_VPN_BRANCH, 120, f"{client}\n{route}", optional=True)
        if branch is None:
            return onSelReturn()
        summary = [server, f"{name} · CN {common_name}", route, f"{TXT_VPN_BRANCH}  {branch or '—'}"]
        description = _prompt_text(TXT_VPN_DESCRIPTION, 160, "\n".join(summary), optional=True)
        if description is None:
            return onSelReturn()
        summary.append(f"{TXT_VPN_DESCRIPTION}  {description or '—'}")
        days = _duration(durations, summary)
        if days is None:
            return onSelReturn()
        routes = pick_routes(target)
        if routes is None:
            return onSelReturn()
        draft = ClientDraft(name, common_name, address, host, days, branch, description, routes)
        preview = "\n".join((
            text_color(TXT_VPN_APPLY_HEADING, en_color.BRIGHT_CYAN),
            server,
            f"{TXT_VPN_CLIENT_NAME}  {draft.name}",
            f"{TXT_VPN_BRANCH}  {draft.branch or '—'}",
            f"{TXT_VPN_DESCRIPTION}  {draft.description or '—'}",
            f"CN  {draft.common_name}",
            f"{TXT_VPN_FIXED_IPS}  {draft.address}",
            f"{TXT_VPN_CLIENT_REMOTE}  {draft.server_host} / {target.server.port} / {target.server.protocol}",
            f"{TXT_VPN_CA_PROFILE}  {target.ca.profile}",
            f"{TXT_VPN_CLIENT_VALIDITY}  {TXT_VPN_VALID_YEARS.format(years=_YEARS[draft.validity_days])}",
            f"{TXT_VPN_ZIP_EXPORT}  {TXT_VPN_ZIP_OFF}",
            f"{TXT_VPN_ROUTES_PICK}  " + (", ".join(f"{row.name} {row.network} ({row.kind.value})" for row in routes) or "—"),
        ))
        if not confirm(preview, make_cls=True):
            return onSelReturn()
        password = _ca_password(target.ca.private_key)
        if password is None:
            return onSelReturn()
        with runtime_operation("openvpn-add-client"):
            issued = add_client(target, draft, passphrase=password)
        return onSelReturn(ok=TXT_VPN_CLIENT_ADDED.format(
            cn=issued.client.common_name, serial=issued.serial,
            profile=issued.profile_path, inline=issued.inline_profile_path,
        ))
    except ManagementError:
        return onSelReturn(err=TXT_VPN_MANAGEMENT_UNVERIFIED)
    except (CAError, ProvisionError, PendingIssuanceError) as error:
        return onSelReturn(err=TXT_VPN_ADD_DETAIL.format(reason=str(error)))
    except _EXPECTED_ERRORS:
        return onSelReturn(err=TXT_VPN_ADD_FAILED)
