"""Read-only materialization of local firewall source policies.

The stored configuration owns references; only the effective projection owns
concrete rules. One shared catalog snapshot feeds ordinary rules and Node-RED.
"""
from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
from ipaddress import ip_network

from libs.app.network_lists import NetworkListError, NetworkLists, load as load_network_lists

from .config import _MAX_RULES, FirewallConfig, FirewallConfigError, normalize_config
from .node_red_access import NodeRedInstance, resolve_node_red_access


def resolve_local_firewall_config(
    config: FirewallConfig,
    *,
    network_lists: NetworkLists | None = None,
    instances: tuple[NodeRedInstance, ...] | None = None,
) -> FirewallConfig:
    """Resolve named sources before preview, guarded Apply and Hub reporting."""
    cfg = normalize_config(config)
    referenced = any(
        item.enabled and item.source_lists
        for item in (*cfg.rules, *cfg.node_red_access)
    )
    if referenced and network_lists is None:
        try:
            network_lists = load_network_lists()
        except NetworkListError as exc:
            raise FirewallConfigError(str(exc)) from exc

    reserved = {rule.rule_id for rule in cfg.rules}
    generated: set[str] = set()
    rules = []
    for rule in cfg.rules:
        if not rule.enabled or not rule.source_lists:
            rules.append(rule)
            if len(rules) > _MAX_RULES:
                raise FirewallConfigError("Too many effective firewall rules.")
            continue
        if network_lists is None:
            raise FirewallConfigError("Missing firewall network-list catalog.")
        try:
            sources = network_lists.resolve_restricted(
                refs=rule.source_lists, direct=(rule.source,) if rule.source else (),
            )
        except NetworkListError as exc:
            raise FirewallConfigError(str(exc)) from exc

        if rule.destination and any(
            ip_network(source).version != ip_network(rule.destination).version
            for source in sources
        ):
            raise FirewallConfigError(
                f"Rule {rule.rule_id} mixes source-list and destination IP families."
            )
        # Preserve the original ID for the first concrete rule. This retains
        # the established local/central logical-ID collision check. Remaining
        # entries get deterministic IDs and preserve the original rule order.
        if len(rules) + len(sources) > _MAX_RULES:
            raise FirewallConfigError("Too many effective firewall rules.")
        for index, source in enumerate(sources):
            if index == 0:
                rule_id = rule.rule_id
            else:
                seed = f"firewall-network-source\0{rule.rule_id}\0{source}"
                rule_id = sha256(seed.encode("utf-8")).hexdigest()[:32]
                if rule_id in reserved or rule_id in generated:
                    raise FirewallConfigError("Generated firewall source rule ID collision.")
                generated.add(rule_id)
            rules.append(replace(
                rule, rule_id=rule_id, source=source, source_lists=(),
            ))

    materialized = normalize_config(replace(cfg, rules=tuple(rules)))
    return resolve_node_red_access(
        materialized, instances=instances, network_lists=network_lists,
    )
