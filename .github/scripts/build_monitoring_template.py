"""Build the importable Zabbix 7.0 template; no API/host credentials or writes.

Run from the repository root. Stable UUIDs preserve history across re-imports.
The live integration test additionally imports the result into Zabbix 7.0.33.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import uuid

import yaml

NAME = "SysApps by Zabbix agent"
MASTER = "vfs.file.contents[{$SYSAPPS.STATUS.FILE}]"


def uid(label: str) -> str:
    # Stable namespaced IDs with Zabbix's required UUID version/variant bits.
    return uuid.UUID(bytes=hashlib.sha256(("sysapps-status-v1/" + label).encode()).digest()[:16], version=4).hex


def preprocessing(kind: str, value: str, *, discard: bool = True) -> list[dict[str, object]]:
    row: dict[str, object] = {"type": kind, "parameters": [value]}
    if discard:
        row.update(error_handler="DISCARD_VALUE")
    return [row]


def dependent(key: str, name: str, path: str, *, text: bool = False) -> dict[str, object]:
    steps = preprocessing("JSONPATH", path)
    if not text:
        steps += preprocessing("JAVASCRIPT", "if(value==='null'||!/^\\d+$/.test(value)) throw 'Observation unknown'; return value;")
    return {"uuid": uid(key), "name": name, "type": "DEPENDENT", "key": key, "delay": "0",
            "history": "1d" if text else "7d", "trends": "0" if text else "90d",
            "value_type": "CHAR" if text else "UNSIGNED", "master_item": {"key": MASTER},
            "preprocessing": steps,
            "tags": [{"tag": "component", "value": "sysapps"}]}


def trigger(label: str, expression: str, name: str, *, priority: str = "WARNING") -> dict[str, object]:
    return {"uuid": uid("trigger/" + label), "expression": expression,
            "name": name, "priority": priority, "tags": [{"tag": "scope", "value": "availability"}]}


def build() -> dict[str, object]:
    master: dict[str, object] = {
        "uuid": uid(MASTER), "name": "SysApps: Public status JSON", "key": MASTER,
        "delay": "{$SYSAPPS.INTERVAL}", "value_type": "TEXT", "history": "0",
        "description": "Read-only sanitized root-owned cache. Agent requires no sudo/UserParameter/system.run. "
                       "Enable with sys_apps status --enable. Unknown is never interpreted as an empty inventory.",
        "preprocessing": preprocessing("JAVASCRIPT", "var d=JSON.parse(value); if(d.schema_version!==1) "
                                       "throw 'Unsupported SysApps status schema'; return value;", discard=False),
    }
    items = [master]
    for key, name, path in (
        ("generated_at", "Snapshot timestamp", "$.generated_at"),
        ("collection.ok", "Complete collection", "$.collection_ok"),
        ("samba.installed", "SMB service installed", "$.samba.service.installed"),
        ("samba.running", "SMB service running", "$.samba.service.running"),
        ("samba.enabled", "SMB service enabled at boot", "$.samba.service.enabled"),
        ("samba.tcp", "SMB TCP/445 reachable", "$.samba.tcp_open"),
        ("samba.healthy", "SMB available", "$.samba.healthy"),
        ("cifs.configured", "Configured managed CIFS mounts", "$.cifs.configured_count"),
        ("cifs.mounted", "Mounted managed CIFS mounts", "$.cifs.mounted_count"),
        ("cifs.missing", "Missing managed CIFS mounts", "$.cifs.missing_count"),
        ("cifs.unexpected", "Unexpected managed CIFS mounts", "$.cifs.unexpected_count"),
        ("cifs.healthy", "Complete managed CIFS invariant", "$.cifs.healthy"),
    ):
        items.append(dependent("sysapps." + key, "SysApps: " + name, path))
    items.append(dependent("sysapps.version", "SysApps: Version", "$.sysapps_version", text=True))
    items.append(dependent("sysapps.host_id", "SysApps: Stable host identity", "$.host_id", text=True))

    rules = []
    for section, array, prefix, fields, metrics in (
        ("cifs", "mounts", "CIFS", {"ID": "id", "SOURCE": "source", "TARGET": "target"},
         (("expected", "Configured", "expected"), ("mounted", "Mounted", "mounted"))),
        ("node_red", "instances", "NODE", {"ID": "id", "TITLE": "title", "USER": "system_user"},
         (("port", "TCP port", "port"), ("running", "Service running", "service.running"),
          ("enabled", "Enabled at boot", "service.enabled"), ("tcp", "TCP reachable", "tcp_open"),
          ("healthy", "Available", "healthy"))),
    ):
        key = "sysapps." + section + ".discovery"
        rule = {"uuid": uid(key), "name": "SysApps: " + ("Managed CIFS mount discovery" if section == "cifs" else "Node-RED instance discovery"),
                "type": "DEPENDENT", "key": key, "delay": "0", "lifetime": "7d",
                "enabled_lifetime_type": "DISABLE_IMMEDIATELY", "master_item": {"key": MASTER},
                "preprocessing": preprocessing("JAVASCRIPT", "var d=JSON.parse(value)." + section + "; "
                    "if(d.collection_state==='unknown') throw 'Inventory not verified'; "
                    "return JSON.stringify(d." + array + ");"),
                "lld_macro_paths": [{"lld_macro": "{#" + prefix + "." + label + "}", "path": "$." + path}
                                    for label, path in fields.items()], "item_prototypes": []}
        prototypes = rule["item_prototypes"]
        for suffix, title, field in metrics:
            item_key = "sysapps." + section + "." + suffix + "[{#" + prefix + ".ID}]"
            path = "$." + section + "." + array + '[?(@.id=="{#' + prefix + '.ID}")].' + field + ".first()"
            label = "{#CIFS.TARGET}" if section == "cifs" else "{#NODE.TITLE} ({#NODE.USER})"
            prototype = dependent(item_key, "SysApps: " + label + ": " + title, path)
            prototype["tags"] = [{"tag": "component", "value": section}]
            if suffix == "mounted":
                prototype["trigger_prototypes"] = [trigger("cifs-missing", "last(/" + NAME + "/sysapps.cifs.expected[{#CIFS.ID}])=1 and max(/" + NAME + "/" + item_key + ",{$SYSAPPS.FAIL.WINDOW})=0", "SysApps: Managed CIFS mount unavailable: {#CIFS.TARGET}")]
            if suffix == "healthy":
                prototype["trigger_prototypes"] = [trigger("node-unavailable", "last(/" + NAME + "/sysapps.node_red.enabled[{#NODE.ID}])=1 and max(/" + NAME + "/" + item_key + ",{$SYSAPPS.FAIL.WINDOW})=0", "SysApps: Node-RED instance unavailable: {#NODE.USER}")]
            prototypes.append(prototype)
        rules.append(rule)

    triggers = [
        trigger("stale", "nodata(/" + NAME + "/sysapps.generated_at,{$SYSAPPS.MAX.AGE})=1 or fuzzytime(/" + NAME + "/sysapps.generated_at,{$SYSAPPS.MAX.AGE})=0", "SysApps: Monitoring snapshot missing or stale"),
        trigger("unknown", "max(/" + NAME + "/sysapps.collection.ok,{$SYSAPPS.FAIL.WINDOW})=0", "SysApps: Collection incomplete (state unknown)"),
        trigger("cifs-extra", "min(/" + NAME + "/sysapps.cifs.unexpected,{$SYSAPPS.FAIL.WINDOW})>0", "SysApps: Unexpected managed CIFS mount"),
        trigger("smb-down", "max(/" + NAME + "/sysapps.samba.healthy,{$SYSAPPS.FAIL.WINDOW})=0 and (last(/" + NAME + "/sysapps.samba.enabled)=1 or last(/" + NAME + "/sysapps.cifs.configured)>0)", "SysApps: SMB service unavailable"),
    ]
    template = {"uuid": uid("template"), "template": NAME, "name": NAME,
                "description": "SysApps status schema 1. SambaVault/SMB, the complete managed CIFS set, and Node-RED. "
                               "No configuration changes or credentials are exposed. A disabled instance is not expected to run. "
                               "TCP reachability does not assert Node-RED flow functionality. See docs/zabbix-monitoring.md.",
                "groups": [{"name": "Templates/SysApps"}], "items": items, "discovery_rules": rules,
                "macros": [{"macro": "{$SYSAPPS.STATUS.FILE}", "value": "/var/lib/sysapps-monitoring/status.json"},
                           {"macro": "{$SYSAPPS.INTERVAL}", "value": "1m"},
                           {"macro": "{$SYSAPPS.MAX.AGE}", "value": "5m"},
                           {"macro": "{$SYSAPPS.FAIL.WINDOW}", "value": "2m"}]}
    return {"zabbix_export": {"version": "7.0", "template_groups": [{"uuid": uid("group"), "name": "Templates/SysApps"}],
                              "templates": [template], "triggers": triggers}}


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    path = root / "assets/zabbix/template_sysapps_7.0.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(build(), allow_unicode=True, sort_keys=False), encoding="utf-8")
    print(path)
