"""Node-RED service bindings resolved into ordinary Firewall Manager rules."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
from ipaddress import ip_network

from libs.app.appHelper import getSysUsers
from libs.app.c_cfg import cfg_data
from libs.app.network_lists import NetworkListError, NetworkLists, load as load_network_lists

from .config import (
    _MAX_NODE_RED_SOURCES,
    FirewallConfig,
    FirewallConfigError,
    FirewallNodeRedAccess,
    FirewallRule,
    normalize_config,
)


@dataclass(frozen=True)
class NodeRedInstance:
    system_user: str
    title: str
    port: int


def discover_node_red_instances() -> tuple[NodeRedInstance, ...]:
    items: list[NodeRedInstance] = []
    seen: set[str] = set()
    for _, system_user in getSysUsers():
        user = str(system_user or "").strip()
        if not user or user in seen:
            raise FirewallConfigError("Invalid or duplicate Node-RED system user.")
        node_cfg = cfg_data(user)
        if node_cfg.err:
            raise FirewallConfigError(
                f"Node-RED instance {user}: {node_cfg.err}"
            )
        try:
            port = int(node_cfg.port)
        except (TypeError, ValueError) as exc:
            raise FirewallConfigError(
                f"Node-RED instance {user} has an invalid port."
            ) from exc
        if not 1 <= port <= 65535:
            raise FirewallConfigError(
                f"Node-RED instance {user} has an invalid port."
            )
        title = str(node_cfg.title or "").strip() or user
        items.append(NodeRedInstance(user, title, port))
        seen.add(user)
    items.sort(key=lambda item: item.system_user)
    return tuple(items)


def node_red_instance(system_user: str) -> NodeRedInstance | None:
    user = str(system_user or "").strip()
    return next(
        (
            item for item in discover_node_red_instances()
            if item.system_user == user
        ),
        None,
    )


def node_red_access(
    config: FirewallConfig,
    system_user: str,
) -> FirewallNodeRedAccess | None:
    user = str(system_user or "").strip()
    cfg = normalize_config(config)
    return next(
        (
            item for item in cfg.node_red_access
            if item.system_user == user
        ),
        None,
    )


def _rule_id(system_user: str, source: str) -> str:
    seed = f"node-red-firewall\0{system_user}\0{source or '*'}"
    return sha256(seed.encode("utf-8")).hexdigest()[:32]


def resolve_node_red_access(
    config: FirewallConfig,
    *,
    instances: tuple[NodeRedInstance, ...] | None = None,
    network_lists: NetworkLists | None = None,
) -> FirewallConfig:
    """Materialize enabled Node-RED bindings into standard TCP rules.

    The stored binding owns only the stable Node-RED system-user identity and
    source policy. Destination port is always read from the current instance.
    """
    cfg = normalize_config(config)
    enabled = tuple(item for item in cfg.node_red_access if item.enabled)
    if not enabled:
        return cfg

    # Read the shared SSH/Firewall catalog once per materialization. A missing
    # or corrupt catalog matters only when an enabled binding references it.
    if any(item.source_lists for item in enabled):
        try:
            network_lists = load_network_lists() if network_lists is None else network_lists
        except NetworkListError as exc:
            raise FirewallConfigError(str(exc)) from exc

    current = discover_node_red_instances() if instances is None else tuple(instances)
    instance_map: dict[str, NodeRedInstance] = {}
    for item in current:
        if item.system_user in instance_map:
            raise FirewallConfigError(
                f"Duplicate Node-RED instance identity: {item.system_user}."
            )
        if not 1 <= int(item.port) <= 65535:
            raise FirewallConfigError(
                f"Node-RED instance {item.system_user} has an invalid port."
            )
        instance_map[item.system_user] = item

    existing_ids = {rule.rule_id for rule in cfg.rules}
    generated: list[FirewallRule] = []
    generated_ids: set[str] = set()

    for access in enabled:
        instance = instance_map.get(access.system_user)
        if instance is None:
            raise FirewallConfigError(
                "Enabled Node-RED firewall binding references a missing "
                f"instance: {access.system_user}."
            )
        if access.allow_any:
            sources = ("",)
        elif access.source_lists:
            if network_lists is None:
                raise FirewallConfigError("Node-RED network-list catalog is missing.")
            try:
                sources = network_lists.resolve(
                    refs=access.source_lists, direct=access.sources
                )
            except NetworkListError as exc:
                raise FirewallConfigError(str(exc)) from exc
            # A reference must not turn a restricted policy into ANY.
            if any(ip_network(source).prefixlen == 0 for source in sources):
                raise FirewallConfigError(
                    "Node-RED network-list sources must not contain /0; use explicit ANY."
                )
            if len(sources) > _MAX_NODE_RED_SOURCES:
                raise FirewallConfigError("Too many resolved Node-RED source networks.")
        else:
            sources = access.sources
        if not sources:
            raise FirewallConfigError(
                f"Enabled Node-RED firewall binding {access.system_user} "
                "has no source policy."
            )
        for source in sources:
            rule_id = _rule_id(access.system_user, source)
            if rule_id in existing_ids or rule_id in generated_ids:
                raise FirewallConfigError(
                    "Node-RED generated firewall rule ID collision."
                )
            generated_ids.add(rule_id)
            name = (
                f"Node-RED {instance.title} [{access.system_user}]"
            )[:255]
            generated.append(FirewallRule(
                rule_id=rule_id,
                kind="standard",
                enabled=True,
                name=name,
                source=source,
                direction="input",
                action="allow",
                protocol="tcp",
                dst_ports=str(instance.port),
            ))

    return normalize_config({
        **asdict(cfg),
        "rules": [
            *(asdict(item) for item in cfg.rules),
            *(asdict(item) for item in generated),
        ],
    })
