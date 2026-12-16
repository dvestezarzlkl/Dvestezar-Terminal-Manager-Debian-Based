"""Read-only materialization of local firewall source policies.

The stored configuration owns references; only the effective projection owns
concrete rules. One shared catalog snapshot feeds ordinary rules and Node-RED.
"""
from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
from ipaddress import ip_network
from typing import TYPE_CHECKING, Any

from libs.app.network_lists import NetworkListError, NetworkLists, load as load_network_lists
from libs.app.port_lists import PortListError, PortLists, load as load_port_lists

from .config import _MAX_RULES, FirewallConfig, FirewallConfigError, normalize_config

if TYPE_CHECKING:
    from .node_red_access import NodeRedInstance


def get_ssh_ports() -> tuple[int, ...]:
    """Read effective sshd ports lazily through the shared JBLibs helper."""
    try:
        from libs.JBLibs.ssh_security import get_ssh_ports as read_ssh_ports
    except (ImportError, OSError):
        return ()
    return read_ssh_ports()


def resolve_local_firewall_config(
    config: FirewallConfig,
    *,
    network_lists: NetworkLists | None = None,
    port_lists: PortLists | None = None,
    ssh_ports: tuple[int, ...] | None = None,
    instances: tuple[Any, ...] | None = None,
) -> FirewallConfig:
    """Resolve local named network/port policies before preview or reporting.

    The stored config remains reference-based.  This function owns the single
    read-only snapshot and produces concrete rules for the compiler and Hub.
    """
    cfg = normalize_config(config)
    network_referenced = any(
        item.enabled and (item.source_lists or item.destination_lists)
        for item in cfg.rules
    ) or any(item.enabled and item.source_lists for item in cfg.node_red_access)
    port_referenced = any(
        item.enabled and (item.source_port_lists or item.destination_port_lists)
        for item in cfg.rules
    )
    if network_referenced and network_lists is None:
        try:
            network_lists = load_network_lists()
        except NetworkListError as exc:
            raise FirewallConfigError(str(exc)) from exc
    if port_referenced and port_lists is None:
        try:
            port_lists = load_port_lists()
        except PortListError as exc:
            raise FirewallConfigError(str(exc)) from exc

    if port_referenced and any(
        "ssh_cfg" in refs
        for rule in cfg.rules if rule.enabled
        for refs in (rule.source_port_lists, rule.destination_port_lists)
    ) and ssh_ports is None:
        # Keep the Linux-only SSH inspection module lazy so pure config and
        # Hub tests remain importable on development hosts without pwd/grp.
        ssh_ports = get_ssh_ports()
    effective_ssh_ports = ssh_ports or ()

    def resolve_networks(
        refs: tuple[str, ...],
        direct: str,
        label: str,
    ) -> tuple[str, ...]:
        if not refs:
            return (direct,) if direct else ("",)
        if network_lists is None:
            raise FirewallConfigError("Missing firewall network-list catalog.")
        try:
            return network_lists.resolve_restricted(
                refs=refs,
                direct=(direct,) if direct else (),
            )
        except NetworkListError as exc:
            raise FirewallConfigError(
                f"Rule network-list {label} policy: {exc}"
            ) from exc

    def resolve_ports(
        refs: tuple[str, ...],
        direct: str,
        label: str,
    ) -> str:
        if not refs:
            return direct
        if port_lists is None:
            raise FirewallConfigError("Missing firewall port-list catalog.")
        try:
            terms = port_lists.resolve_restricted(
                refs=refs,
                direct=(direct,) if direct else (),
                ssh_ports=effective_ssh_ports,
            )
        except PortListError as exc:
            raise FirewallConfigError(
                f"Rule port-list {label} policy: {exc}"
            ) from exc
        return ",".join(terms)

    def pairs_for(
        rule: object,
        sources: tuple[str, ...],
        destinations: tuple[str, ...],
    ) -> tuple[tuple[str, str], ...]:
        source_versions = {
            ip_network(value, strict=False).version
            for value in sources if value
        }
        destination_versions = {
            ip_network(value, strict=False).version
            for value in destinations if value
        }
        if source_versions and destination_versions and (
            source_versions != destination_versions
        ):
            raise FirewallConfigError(
                f"Rule {rule.rule_id} mixes source and destination IP families."
            )
        pairs = tuple(
            (source, destination)
            for source in sources
            for destination in destinations
            if not source or not destination
            or ip_network(source, strict=False).version
            == ip_network(destination, strict=False).version
        )
        if not pairs:
            raise FirewallConfigError(
                f"Rule {rule.rule_id} has no same-family source/destination pair."
            )
        return pairs

    reserved = {rule.rule_id for rule in cfg.rules}
    generated: set[str] = set()
    rules = []
    for rule in cfg.rules:
        has_network_refs = bool(rule.source_lists or rule.destination_lists)
        has_port_refs = bool(
            rule.source_port_lists or rule.destination_port_lists
        )
        if not rule.enabled or not (has_network_refs or has_port_refs):
            rules.append(rule)
            if len(rules) > _MAX_RULES:
                raise FirewallConfigError("Too many effective firewall rules.")
            continue
        sources = resolve_networks(rule.source_lists, rule.source, "source")
        destinations = resolve_networks(
            rule.destination_lists, rule.destination, "destination"
        )
        pairs = pairs_for(rule, sources, destinations)
        src_ports = resolve_ports(
            rule.source_port_lists, rule.src_ports, "source"
        )
        dst_ports = resolve_ports(
            rule.destination_port_lists, rule.dst_ports, "destination"
        )
        # Preserve the original ID for the first concrete rule. This retains
        # the established local/central logical-ID collision check. Remaining
        # entries get deterministic IDs and preserve the original rule order.
        if len(rules) + len(pairs) > _MAX_RULES:
            raise FirewallConfigError("Too many effective firewall rules.")
        for index, (source, destination) in enumerate(pairs):
            if index == 0:
                rule_id = rule.rule_id
            else:
                if rule.source_lists and rule.destination_lists:
                    seed = (
                        f"firewall-network-member\0{rule.rule_id}\0"
                        f"{source}\0{destination}"
                    )
                elif rule.destination_lists:
                    seed = (
                        f"firewall-network-destination\0{rule.rule_id}\0"
                        f"{destination}"
                    )
                else:
                    # Preserve the established source-only ID algorithm.
                    seed = f"firewall-network-source\0{rule.rule_id}\0{source}"
                rule_id = sha256(seed.encode("utf-8")).hexdigest()[:32]
                if rule_id in reserved or rule_id in generated:
                    raise FirewallConfigError(
                        "Generated firewall network rule ID collision."
                    )
                generated.add(rule_id)
            rules.append(replace(
                rule,
                rule_id=rule_id,
                source=source,
                destination=destination,
                source_lists=(),
                destination_lists=(),
                src_ports=src_ports,
                dst_ports=dst_ports,
                source_port_lists=(),
                destination_port_lists=(),
            ))

    materialized = normalize_config(replace(cfg, rules=tuple(rules)))
    if not any(item.enabled for item in materialized.node_red_access):
        return materialized
    from .node_red_access import resolve_node_red_access
    return resolve_node_red_access(
        materialized, instances=instances, network_lists=network_lists,
    )
