"""Read-only sync of locally edited Firewall Manager rules to SysApps Hub.

Local editor rules are always host-targeted and origin=host_local in the DB.
This collector does not read or apply central group/all policies.
"""
from __future__ import annotations

from libs.app.hub.models import HubContext, HubFirewallRule, HubProviderSnapshot
from libs.app.menus.app_40_firewall.config import load_config
from libs.app.menus.app_40_firewall.effective_config import resolve_local_firewall_config

HUB_PROVIDER_KEY = "firewall_rules"


def hub_collect(context: HubContext) -> HubProviderSnapshot:
    cfg = resolve_local_firewall_config(load_config())
    items = tuple(
        HubFirewallRule(
            rule_uid=rule.rule_id,
            rule_type=rule.kind,
            enabled=rule.enabled,
            vpn_server_uid=rule.vpn_server_id,
            name=rule.name,
            direction=rule.direction,
            action=rule.action,
            protocol=rule.protocol,
            source=rule.source,
            destination=rule.destination,
            destination_invert=rule.destination_invert,
            port_from=rule.port_from,
            port_to=rule.port_to,
            src_ports=rule.src_ports,
            dst_ports=rule.dst_ports,
            interface_name=rule.interface,
            ban_to=rule.ban_to or None,
        )
        # The existing concrete-rule dataset cannot represent disabled
        # unresolved references; keep their desired definition on the host.
        for rule in cfg.rules if not (
            rule.source_lists
            or rule.destination_lists
            or rule.source_port_lists
            or rule.destination_port_lists
        )
    )
    return HubProviderSnapshot(
        source_key=HUB_PROVIDER_KEY,
        dataset="firewall_rules",
        items=items,
        min_schema_version=8,
    )
