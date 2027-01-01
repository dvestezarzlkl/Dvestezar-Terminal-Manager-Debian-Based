from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
from datetime import date, datetime, timezone
from ipaddress import IPv4Address, ip_address, ip_network
import json
import re
from typing import TYPE_CHECKING, Any, Iterator

if TYPE_CHECKING:
    from libs.app.scheduler_outcome import UpdateOutcome

from libs.app.break_glass import (
    BreakGlassScope,
    build_grant,
    grant_to_document,
)
from libs.app.php_manager.extension_templates import ExtensionCatalog, ExtensionTemplate, encode_catalog, update_catalog

from .models import (
    HubBreakGlassObservation,
    HubBreakGlassUpdate,
    HubCentralFirewallRule,
    HubCentralFirewallVpnServer,
    HubDisk,
    HubDiskNameUpdate,
    HubFirewallPolicyHostState,
    HubFirewallPolicyStatus,
    HubFirewallPolicyUpdate,
    HubFirewallRule,
    HubFirewallVpnServer,
    HubHostSnapshot,
    HubManagedUserProfileDesired,
    HubManagedUserProfileObservation,
    HubManagedUserProfilesUpdate,
    HubNetworkListsStatus,
    HubNetworkListsUpdate,
    HubNodeRedInstance,
    HubOpenVpnObservation,
    HubPhpCatalogStatus,
    HubPhpHostInventory,
    HubPhpInventory,
    HubProviderSnapshot,
    HubProviderSyncResult,
    HubService,
    HubSshSecurityAccount,
    HubSshSecurityAccountRecord,
    HubState,
    HubStatus,
)
from .firewall_policy_store import (
    acknowledge_policy_delivery,
    current_policy_revision,
    list_policy_host_states,
    load_effective_central_policy,
    sync_policy_host_state,
)
from .managed_user_profiles import (
    OWNERSHIP_TEMPLATE_AUDIT,
    OWNERSHIP_TEMPLATE_SYNC,
    load_profile_revision,
)
from .network_lists_store import (
    load_network_lists_update,
    network_lists_hash,
    replace_network_lists as replace_shared_network_lists,
)
from .policy_decisions import list_policy_decisions, sync_policy_decision
from .php_store import load_php_catalog, parse_php_inventory, php_inventory_json
from .schema import HubSchemaManager, table_identifier
from .settings import HubSettings


_PTUUID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_DEVICE_NAME_RE = re.compile(r"^[A-Za-z0-9._:+-]{1,128}$")
_SERVICE_SOURCE_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_SSH_USERNAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*[$]?$")
_SSH_SECURITY_RISKS = frozenset({"OK+", "OK", "WARN", "CRIT", "UNK"})
_FIREWALL_RULE_UID_RE = re.compile(r"^[0-9a-f]{32}$")
_FIREWALL_INTERFACE_RE = re.compile(r"^[a-zA-Z0-9_.+-]{0,15}$")
_BREAK_GLASS_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_BREAK_GLASS_ERROR_RE = re.compile(r"^[A-Za-z0-9._-]{0,128}$")
_BREAK_GLASS_STATUSES = frozenset({"pending", "applying", "active", "revoked", "rejected_expired"})
_CORE_SERVICE_KEYS = ("ssh", "webmin", "ispconfig")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _utc_naive(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, datetime):
        raise TypeError("Expected a datetime value.")
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _utc_aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _optional_bool(value: Any) -> Any:
    if value is None:
        return None
    return 1 if bool(value) else 0


class HubDatabase:
    def __init__(self, settings: HubSettings):
        self.settings = settings

    def _pymysql(self):
        try:
            import pymysql
        except ImportError as exc:
            raise RuntimeError(
                "PyMySQL is not installed. Run the sys_apps setup/update step."
            ) from exc
        return pymysql

    @contextmanager
    def connect(self, include_database: bool = True) -> Iterator[Any]:
        ok, error = self.settings.validate()
        if not ok:
            raise ValueError(error)
        pymysql = self._pymysql()
        kwargs = {
            "host": self.settings.host,
            "port": self.settings.port,
            "user": self.settings.user,
            "password": self.settings.password,
            "charset": "utf8mb4",
            "connect_timeout": self.settings.connect_timeout,
            "read_timeout": max(3, self.settings.connect_timeout),
            "write_timeout": max(3, self.settings.connect_timeout),
            "autocommit": False,
        }
        if include_database:
            kwargs["database"] = self.settings.database
        connection = pymysql.connect(**kwargs)
        try:
            yield connection
        finally:
            connection.close()

    def check_status(self) -> HubStatus:
        checked_at = datetime.now().astimezone()
        if not self.settings.enabled:
            return HubStatus(HubState.DISABLED, "disabled", checked_at)
        ok, error = self.settings.validate(require_enabled=True)
        if not ok:
            return HubStatus(HubState.NOT_CONFIGURED, error, checked_at)

        try:
            with self.connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT VERSION()")
                    row = cursor.fetchone()
                    server_version = str(row[0]) if row else ""
                check = HubSchemaManager(self.settings).check(connection)
        except Exception as exc:
            pymysql = None
            try:
                pymysql = self._pymysql()
            except Exception:
                pass
            if pymysql is not None and isinstance(exc, pymysql.err.OperationalError):
                code = int(exc.args[0]) if exc.args else 0
                if code == 1049:
                    return HubStatus(
                        HubState.DATABASE_MISSING,
                        "database does not exist",
                        checked_at,
                    )
            return HubStatus(
                HubState.OFFLINE,
                self.settings.redact_error(exc),
                checked_at,
            )

        if check.error:
            return HubStatus(
                HubState.ERROR,
                check.error,
                checked_at,
                server_version,
                check.current_version,
                check.latest_version,
            )
        if not check.exists:
            return HubStatus(
                HubState.SCHEMA_MISSING,
                "schema is not initialized",
                checked_at,
                server_version,
                0,
                check.latest_version,
            )
        if not check.current:
            return HubStatus(
                HubState.SCHEMA_OUTDATED,
                f"schema {check.current_version}, expected {check.latest_version}",
                checked_at,
                server_version,
                check.current_version,
                check.latest_version,
            )
        return HubStatus(
            HubState.READY,
            "ready",
            checked_at,
            server_version,
            check.current_version,
            check.latest_version,
        )

    def initialize_or_upgrade_schema(self) -> int:
        ok, error = self.settings.validate(require_enabled=True)
        if not ok:
            raise ValueError(error)
        database_identifier = f"`{self.settings.database}`"
        with self.connect(include_database=False) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"CREATE DATABASE IF NOT EXISTS {database_identifier} "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                )
            connection.commit()
        with self.connect() as connection:
            return HubSchemaManager(self.settings).apply(connection)

    def _host_id(self, cursor: Any, machine_id: str) -> int:
        hosts = table_identifier(self.settings, "hosts")
        cursor.execute(
            f"SELECT id FROM {hosts} WHERE machine_id=%s LIMIT 1",
            (machine_id,),
        )
        row = cursor.fetchone()
        if not row:
            raise RuntimeError("Hub host record is missing.")
        return int(row[0])

    def _upsert_source(
        self,
        cursor: Any,
        host_id: int,
        source_key: str,
        status: str,
        item_count: int,
        error_text: str = "",
    ) -> None:
        sources = table_identifier(self.settings, "sync_sources")
        cursor.execute(
            f"INSERT INTO {sources} "
            "(host_id, source_key, status, item_count, error_text, synced_at) "
            "VALUES (%s, %s, %s, %s, %s, %s) "
            "ON DUPLICATE KEY UPDATE "
            "status=VALUES(status), item_count=VALUES(item_count), "
            "error_text=VALUES(error_text), synced_at=VALUES(synced_at)",
            (
                host_id,
                source_key,
                status,
                max(0, int(item_count)),
                str(error_text or "")[:1024],
                _utc_now(),
            ),
        )

    def record_update_outcome(self, machine_id: str, outcome: "UpdateOutcome") -> None:
        """Write an immutable event and latest result using the schema 016 sources table."""
        from dataclasses import asdict

        if not outcome.valid():
            raise ValueError("Invalid scheduler update outcome.")
        event_key = "scheduler_update_" + outcome.token
        payload = json.dumps(asdict(outcome), separators=(",", ":"), sort_keys=True)
        sources = table_identifier(self.settings, "sync_sources")
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    cursor.execute(
                        f"INSERT INTO {sources} "
                        "(host_id,source_key,status,item_count,error_text,synced_at) "
                        "VALUES (%s,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE id=id",
                        (host_id, event_key, outcome.result, 1, payload, _utc_now()),
                    )
                    if cursor.rowcount == 1:
                        self._upsert_source(cursor, host_id, "scheduler_update", outcome.result, 1, payload)
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def sync_core(self, snapshot: HubHostSnapshot) -> int:
        if not snapshot.machine_id:
            raise ValueError("Machine ID is required for SysApps Hub synchronization.")
        hosts = table_identifier(self.settings, "hosts")
        addresses = table_identifier(self.settings, "host_addresses")
        services = table_identifier(self.settings, "host_services")
        now = _utc_now()

        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"INSERT INTO {hosts} "
                        "(machine_id, hostname, fqdn, service_host, operating_system, kernel, "
                        "architecture, hardware_vendor, hardware_model, "
                        "sys_apps_version, jblibs_version, auto_sync_enabled, "
                        "first_seen_at, last_seen_at) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                        "ON DUPLICATE KEY UPDATE "
                        "hostname=VALUES(hostname), fqdn=VALUES(fqdn), "
                        "service_host=VALUES(service_host), "
                        "operating_system=VALUES(operating_system), kernel=VALUES(kernel), "
                        "architecture=VALUES(architecture), "
                        "hardware_vendor=VALUES(hardware_vendor), "
                        "hardware_model=VALUES(hardware_model), "
                        "sys_apps_version=VALUES(sys_apps_version), "
                        "jblibs_version=VALUES(jblibs_version), "
                        "auto_sync_enabled=COALESCE(VALUES(auto_sync_enabled), auto_sync_enabled), "
                        "last_seen_at=VALUES(last_seen_at)",
                        (
                            snapshot.machine_id,
                            snapshot.hostname,
                            snapshot.fqdn,
                            snapshot.service_host,
                            snapshot.operating_system,
                            snapshot.kernel,
                            snapshot.architecture,
                            snapshot.hardware_vendor,
                            snapshot.hardware_model,
                            snapshot.sys_apps_version,
                            snapshot.jblibs_version,
                            _optional_bool(snapshot.auto_sync_enabled),
                            now,
                            now,
                        ),
                    )
                    host_id = self._host_id(cursor, snapshot.machine_id)

                    cursor.execute(f"DELETE FROM {addresses} WHERE host_id=%s", (host_id,))
                    if snapshot.addresses:
                        cursor.executemany(
                            f"INSERT INTO {addresses} "
                            "(host_id, interface_name, family, address, netmask, "
                            "prefix_length, mac, scope, last_seen_at) "
                            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                            [
                                (
                                    host_id,
                                    item.interface_name,
                                    item.family,
                                    item.address,
                                    item.netmask,
                                    item.prefix_length,
                                    item.mac,
                                    item.scope,
                                    now,
                                )
                                for item in snapshot.addresses
                            ],
                        )

                    # Only core-owned service keys may be replaced here.
                    # Drop-in Hub collectors own their own keys and must survive
                    # the next core host inventory synchronization.
                    cursor.execute(
                        f"DELETE FROM {services} "
                        "WHERE host_id=%s AND service_key IN (%s, %s, %s)",
                        (host_id, *_CORE_SERVICE_KEYS),
                    )
                    if snapshot.services:
                        if any(item.service_key not in _CORE_SERVICE_KEYS for item in snapshot.services):
                            raise ValueError("Core host snapshot contains a non-core service key.")
                        cursor.executemany(
                            f"INSERT INTO {services} "
                            "(host_id, service_key, detected, port, url, status, "
                            "version, last_seen_at) "
                            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                            [
                                (
                                    host_id,
                                    item.service_key,
                                    1 if item.detected else 0,
                                    item.port,
                                    item.url,
                                    item.status,
                                    item.version,
                                    now,
                                )
                                for item in snapshot.services
                            ],
                        )

                    self._upsert_source(
                        cursor,
                        host_id,
                        "core",
                        "ok",
                        len(snapshot.addresses) + len(snapshot.services),
                    )
                connection.commit()
                return host_id
            except Exception:
                connection.rollback()
                raise

    def sync_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        if snapshot.dataset == "node_red_instances":
            return self._sync_node_red_provider(machine_id, snapshot)
        if snapshot.dataset == "disks":
            return self._sync_disk_provider(machine_id, snapshot)
        if snapshot.dataset == "service":
            return self._sync_service_provider(machine_id, snapshot)
        if snapshot.dataset == "ssh_security_accounts":
            return self._sync_ssh_security_accounts_provider(machine_id, snapshot)
        if snapshot.dataset == "firewall_rules":
            return self._sync_firewall_rules_provider(machine_id, snapshot)
        if snapshot.dataset == "firewall_vpn_servers":
            return self._sync_firewall_vpn_servers_provider(machine_id, snapshot)
        if snapshot.dataset == "firewall_central_policy":
            return self._sync_firewall_central_policy_provider(machine_id, snapshot)
        if snapshot.dataset == "network_lists":
            return self._sync_network_lists_provider(machine_id, snapshot)
        if snapshot.dataset == "managed_user_profiles":
            return self._sync_managed_user_profiles_provider(machine_id, snapshot)
        if snapshot.dataset == "break_glass":
            return self._sync_break_glass_provider(machine_id, snapshot)
        if snapshot.dataset == "openvpn_inventory":
            return self._sync_openvpn_provider(machine_id, snapshot)
        if snapshot.dataset in {"php_inventory", "php_extension_templates"}:
            return self._sync_php_provider(machine_id, snapshot)
        raise ValueError(f"Unsupported Hub dataset: {snapshot.dataset}")

    def _sync_openvpn_provider(
        self, machine_id: str, snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        from .openvpn_store import replace_inventory

        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    count = replace_inventory(cursor, self.settings, host_id, snapshot)
                    self._upsert_source(cursor, host_id, snapshot.source_key, "ok", count)
                connection.commit()
            except Exception:
                connection.rollback()
                raise RuntimeError("OpenVPN Hub inventory transaction failed.") from None
        return HubProviderSyncResult(count)

    def list_openvpn_inventory(self) -> tuple[HubOpenVpnObservation, ...]:
        from .openvpn_store import read_inventory

        try:
            with self.connect() as connection, connection.cursor() as cursor:
                return read_inventory(cursor, self.settings)
        except Exception:
            raise RuntimeError("Cannot read OpenVPN Hub inventory.") from None

    def _sync_php_provider(self, machine_id: str, snapshot: HubProviderSnapshot) -> HubProviderSyncResult:
        if snapshot.dataset != snapshot.source_key or len(snapshot.items) != 1:
            raise ValueError("Invalid PHP Hub snapshot.")
        item = snapshot.items[0]
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    if snapshot.dataset == "php_inventory" and isinstance(item, HubPhpInventory):
                        table = table_identifier(self.settings, "host_php_inventory")
                        now = _utc_now()
                        cursor.execute(
                            f"INSERT INTO {table} (host_id,inventory,observed_at) VALUES (%s,%s,%s) "
                            "ON DUPLICATE KEY UPDATE inventory=VALUES(inventory),observed_at=VALUES(observed_at)",
                            (host_id, php_inventory_json(item), now),
                        )
                        result = HubProviderSyncResult(len(item.runtimes))
                    elif snapshot.dataset == "php_extension_templates" and isinstance(item, HubPhpCatalogStatus):
                        catalog = load_php_catalog(cursor, self.settings)
                        if item.revision > catalog.revision:
                            raise ValueError("Hub PHP extension catalog is older than the local cache.")
                        updates = (catalog,) if item.revision < catalog.revision else ()
                        result = HubProviderSyncResult(len(catalog.templates), updates)
                    else:
                        raise ValueError("Invalid PHP Hub snapshot item.")
                    self._upsert_source(cursor, host_id, snapshot.source_key, "ok", result.item_count)
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return result

    def list_php_inventory(self) -> tuple[HubPhpHostInventory, ...]:
        hosts = table_identifier(self.settings, "hosts")
        try:
            table = table_identifier(self.settings, "host_php_inventory")
            with self.connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"SELECT COALESCE(NULLIF(h.name,''),NULLIF(h.fqdn,''),h.hostname),p.observed_at,p.inventory "
                        f"FROM {table} p JOIN {hosts} h ON h.id=p.host_id ORDER BY 1,h.id"
                    )
                    return tuple(HubPhpHostInventory(
                        str(name), _utc_aware(observed_at), parse_php_inventory(raw),
                    ) for name, observed_at, raw in cursor.fetchall())
        except Exception as exc:
            raise RuntimeError(self.settings.redact_error(exc)) from exc

    def publish_php_extension_template(
        self, template: ExtensionTemplate, *, expected_revision: int, machine_id: str,
        previous_name: str | None = None, create_only: bool = False,
    ) -> ExtensionCatalog:
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    self._host_id(cursor, machine_id)
                    current = load_php_catalog(cursor, self.settings, for_update=True)
                    if current.revision != expected_revision:
                        raise ValueError(
                            f"PHP template revision conflict: expected {expected_revision}, Hub {current.revision}."
                        )
                    updated = update_catalog(
                        current, template, previous_name=previous_name, create_only=create_only,
                    )
                    if updated == current:
                        return current
                    table = table_identifier(self.settings, "php_extension_catalog")
                    cursor.execute(
                        f"UPDATE {table} SET revision=%s,catalog=%s,updated_at=%s,updated_by=%s WHERE id=1",
                        (updated.revision, encode_catalog(updated), _utc_now(), f"host:{machine_id}"),
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return updated

    def _sync_break_glass_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        """Record sanitized host state and return full active desired grant set."""
        if snapshot.source_key != "break_glass":
            raise ValueError("Invalid break-glass provider key.")

        observations: dict[str, HubBreakGlassObservation] = {}
        for item in snapshot.items:
            if not isinstance(item, HubBreakGlassObservation):
                raise TypeError("Invalid break-glass observation.")
            if not _BREAK_GLASS_ID_RE.fullmatch(item.grant_id):
                raise ValueError("Invalid break-glass grant_id.")
            if item.grant_id in observations:
                raise ValueError("Duplicate break-glass grant observation.")
            if not _SSH_USERNAME_RE.fullmatch(item.username):
                raise ValueError("Invalid break-glass username.")
            if item.status not in _BREAK_GLASS_STATUSES:
                raise ValueError("Invalid break-glass reported status.")
            if not item.key_fingerprint or len(item.key_fingerprint) > 128:
                raise ValueError("Invalid break-glass key fingerprint.")
            if not _BREAK_GLASS_ERROR_RE.fullmatch(item.last_error):
                raise ValueError("Invalid break-glass last_error.")
            if not isinstance(item.expires_at, datetime):
                raise ValueError("Invalid break-glass expiration timestamp.")
            if item.expires_at.tzinfo is None or item.expires_at.utcoffset() is None:
                raise ValueError("Break-glass expiration timestamp must be timezone-aware.")
            for label, value in (
                ("applied_at", item.applied_at),
                ("completed_at", item.completed_at),
            ):
                if value is not None and (
                    not isinstance(value, datetime)
                    or value.tzinfo is None
                    or value.utcoffset() is None
                ):
                    raise ValueError(
                        f"Break-glass {label} must be timezone-aware datetime/null."
                    )
            if item.status in {"pending", "applying"} and (
                item.applied_at is not None or item.completed_at is not None
            ):
                raise ValueError(
                    "Pending/applying break-glass observation cannot be completed."
                )
            if item.status == "active":
                if item.applied_at is None or item.completed_at is not None:
                    raise ValueError(
                        "Active break-glass observation requires applied_at only."
                    )
                if item.applied_at >= item.expires_at:
                    raise ValueError(
                        "Active break-glass observation cannot start after expiry."
                    )
            if item.status == "revoked" and item.completed_at is None:
                raise ValueError(
                    "Revoked break-glass observation requires completed_at."
                )
            if item.status == "rejected_expired" and (
                item.applied_at is not None or item.completed_at is None
            ):
                raise ValueError(
                    "Rejected-expired break-glass observation has invalid timestamps."
                )
            observations[item.grant_id] = item

        grants = table_identifier(self.settings, "break_glass_grants")
        targets = table_identifier(self.settings, "break_glass_grant_targets")
        now = _utc_now()
        desired_docs: list[dict[str, Any]] = []

        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)

                    for grant_id, item in observations.items():
                        cursor.execute(
                            f"SELECT g.username,g.key_fingerprint,g.expires_at "
                            f"FROM {grants} g JOIN {targets} t "
                            "ON t.grant_id=g.grant_id "
                            "WHERE g.grant_id=%s AND t.machine_id=%s",
                            (grant_id, machine_id),
                        )
                        row = cursor.fetchone()
                        if row is None:
                            raise ValueError(
                                "Host reported unknown break-glass grant."
                            )
                        if str(row[0]) != item.username:
                            raise ValueError(
                                "Break-glass observation username mismatch."
                            )
                        if str(row[1]) != item.key_fingerprint:
                            raise ValueError(
                                "Break-glass observation fingerprint mismatch."
                            )
                        if _utc_naive(item.expires_at) != _utc_naive(row[2]):
                            raise ValueError(
                                "Break-glass observation expiry mismatch."
                            )
                        cursor.execute(
                            f"UPDATE {targets} SET reported_status=%s,"
                            "applied_at=%s,completed_at=%s,last_error=%s,"
                            "reported_at=%s WHERE grant_id=%s AND machine_id=%s",
                            (
                                item.status,
                                _utc_naive(item.applied_at),
                                _utc_naive(item.completed_at),
                                item.last_error,
                                now,
                                grant_id,
                                machine_id,
                            ),
                        )

                    cursor.execute(
                        f"SELECT g.grant_id,g.username,g.scope_kind,g.scope_ref,"
                        "g.public_key,g.key_fingerprint,g.source_cidrs_json,"
                        "g.requested_by,g.reason,g.created_at,g.expires_at "
                        f"FROM {grants} g JOIN {targets} t "
                        "ON t.grant_id=g.grant_id "
                        "WHERE t.machine_id=%s AND g.revoked_at IS NULL "
                        "AND g.expires_at>%s ORDER BY g.grant_id",
                        (machine_id, now),
                    )
                    for row in cursor.fetchall():
                        kind = str(row[2])
                        ref = str(row[3] or "")
                        scope = (
                            BreakGlassScope("host", machine_id=ref)
                            if kind == "host"
                            else BreakGlassScope("group", group_code=ref)
                            if kind == "group"
                            else BreakGlassScope("all")
                        )
                        try:
                            source_cidrs = json.loads(str(row[6]))
                        except json.JSONDecodeError as exc:
                            raise RuntimeError(
                                "Stored break-glass CIDR JSON is invalid."
                            ) from exc
                        grant = build_grant(
                            grant_id=str(row[0]),
                            scope=scope,
                            public_key=str(row[4]),
                            source_cidrs=source_cidrs,
                            requested_by=str(row[7]),
                            reason=str(row[8]),
                            created_at=_utc_aware(row[9]),
                            expires_at=_utc_aware(row[10]),
                        )
                        if grant.username != str(row[1]):
                            raise RuntimeError(
                                "Stored break-glass username mismatch."
                            )
                        if grant.key_fingerprint != str(row[5]):
                            raise RuntimeError(
                                "Stored break-glass fingerprint mismatch."
                            )
                        desired_docs.append(dict(grant_to_document(grant)))

                    self._upsert_source(
                        cursor,
                        host_id,
                        snapshot.source_key,
                        "ok",
                        len(observations),
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

        update = HubBreakGlassUpdate(
            machine_id=machine_id,
            generated_at=_utc_aware(now),
            grants=tuple(desired_docs),
        )
        return HubProviderSyncResult(
            len(observations),
            (update,),
        )

    def _sync_managed_user_profiles_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        """Report live identity drift and deliver audit-only desired cache."""
        if snapshot.source_key != "managed_user_profiles":
            raise ValueError("Invalid managed user profile provider key.")

        observations: dict[str, HubManagedUserProfileObservation] = {}
        for item in snapshot.items:
            if not isinstance(item, HubManagedUserProfileObservation):
                raise TypeError("Invalid managed user profile observation.")
            if not _SSH_USERNAME_RE.fullmatch(item.username) or item.username in observations:
                raise ValueError("Invalid or duplicate managed user profile username.")
            for digest in (
                item.cached_sha256,
                item.observed_sha256,
            ):
                if digest and (
                    len(digest) != 64
                    or any(ch not in "0123456789abcdef" for ch in digest)
                ):
                    raise ValueError("Invalid managed user profile SHA-256.")
            if item.cached_revision < 0 or item.last_applied_revision < 0:
                raise ValueError("Invalid managed user profile revision.")
            if not isinstance(item.detach_requested, bool):
                raise ValueError("Invalid managed user profile detach request.")
            if len(item.cached_profile_key) > 63 or len(item.audit_error) > 255:
                raise ValueError("Managed user profile observation exceeds limits.")
            observations[item.username] = item

        assignments = table_identifier(self.settings, "managed_user_profile_hosts")
        now = _utc_now()
        desired_items: list[HubManagedUserProfileDesired] = []
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)

                    cursor.execute(
                        f"SELECT username FROM {assignments} WHERE host_id=%s",
                        (host_id,),
                    )
                    known_users = {str(row[0]) for row in cursor.fetchall()}
                    unknown = sorted(set(observations) - known_users)
                    if unknown:
                        raise ValueError(
                            "Host reported unmanaged profile username(s): "
                            + ", ".join(unknown)
                        )

                    for username, item in observations.items():
                        if item.detach_requested:
                            cursor.execute(
                                f"UPDATE {assignments} SET ownership_mode='LOCAL',"
                                "sync_enabled=0,detached_at=COALESCE(detached_at,%s) "
                                "WHERE host_id=%s AND username=%s",
                                (now, host_id, username),
                            )
                            if cursor.rowcount != 1:
                                raise ValueError(
                                    "Managed user profile detach target is missing."
                                )
                        cursor.execute(
                            f"UPDATE {assignments} SET cached_profile_key=%s,"
                            "cached_revision=%s,cached_sha256=%s,"
                            "observed_sha256=%s,audit_error=%s,"
                            "last_applied_revision=%s,reported_at=%s "
                            "WHERE host_id=%s AND username=%s",
                            (
                                item.cached_profile_key,
                                int(item.cached_revision),
                                item.cached_sha256,
                                item.observed_sha256,
                                item.audit_error[:255],
                                int(item.last_applied_revision),
                                now,
                                host_id,
                                username,
                            ),
                        )

                    cursor.execute(
                        f"SELECT username,ownership_mode,profile_key,desired_revision "
                        f"FROM {assignments} WHERE host_id=%s AND ownership_mode IN (%s,%s) "
                        "ORDER BY username",
                        (
                            host_id,
                            OWNERSHIP_TEMPLATE_AUDIT,
                            OWNERSHIP_TEMPLATE_SYNC,
                        ),
                    )
                    desired_rows = cursor.fetchall()
                    for username, mode, profile_key, revision in desired_rows:
                        desired = load_profile_revision(
                            cursor,
                            self.settings,
                            profile_key=str(profile_key),
                            revision=int(revision),
                        )
                        if desired is None:
                            raise RuntimeError(
                                "Assigned managed user profile revision is missing."
                            )
                        if desired.username != str(username):
                            raise RuntimeError(
                                "Assigned managed user profile username mismatch."
                            )
                        desired_items.append(HubManagedUserProfileDesired(
                            username=desired.username,
                            ownership_mode=str(mode),
                            profile_key=desired.profile_key,
                            revision=desired.revision,
                            state_sha256=desired.state_sha256,
                            document=desired.document,
                        ))

                    self._upsert_source(
                        cursor,
                        host_id,
                        snapshot.source_key,
                        "ok",
                        len(observations),
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

        desired_by_user = {item.username: item for item in desired_items}
        cache_matches = set(observations) == set(desired_by_user)
        if cache_matches:
            for username, desired in desired_by_user.items():
                reported = observations[username]
                if (
                    reported.cached_profile_key != desired.profile_key
                    or reported.cached_revision != desired.revision
                    or reported.cached_sha256 != desired.state_sha256
                ):
                    cache_matches = False
                    break

        updates: tuple[HubManagedUserProfilesUpdate, ...] = ()
        if not cache_matches:
            updates = (
                HubManagedUserProfilesUpdate(
                    machine_id=machine_id,
                    generated_at=_utc_aware(now),
                    assignments=tuple(desired_items),
                ),
            )
        return HubProviderSyncResult(len(observations), updates)

    def _sync_firewall_vpn_servers_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        """Replace only this host's locally-owned VPN server catalog."""
        if snapshot.source_key != "firewall_vpn_servers":
            raise ValueError("Invalid firewall VPN server provider key.")
        normalized: list[HubFirewallVpnServer] = []
        seen: set[str] = set()
        for item in snapshot.items:
            if not isinstance(item, HubFirewallVpnServer):
                raise TypeError("Invalid firewall VPN server provider item.")
            if (
                not _FIREWALL_RULE_UID_RE.fullmatch(item.server_uid)
                or item.server_uid in seen
            ):
                raise ValueError("Invalid or duplicate VPN server UID.")
            seen.add(item.server_uid)
            if not item.name or len(item.name) > 128:
                raise ValueError("Invalid VPN server name.")
            try:
                parsed_ip = ip_address(item.server_ip)
            except ValueError as exc:
                raise ValueError("Invalid VPN server IP.") from exc
            if not isinstance(parsed_ip, IPv4Address):
                raise ValueError("VPN server IP must be IPv4.")
            if type(item.server_mask) is not int or not 0 <= item.server_mask <= 32:
                raise ValueError("Invalid VPN server mask.")
            if not item.interface_name or not _FIREWALL_INTERFACE_RE.fullmatch(
                item.interface_name
            ):
                raise ValueError("Invalid VPN server interface.")
            normalized.append(item)

        table = table_identifier(self.settings, "firewall_vpn_servers")
        now = _utc_now()
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    cursor.execute(
                        f"DELETE FROM {table} "
                        "WHERE host_id=%s AND origin=%s AND target_kind=%s",
                        (host_id, "host_local", "host"),
                    )
                    if normalized:
                        cursor.executemany(
                            f"INSERT INTO {table} "
                            "(server_uid, origin, target_kind, host_id, group_id, "
                            "name, server_ip, server_mask, interface_name, last_seen_at) "
                            "VALUES (%s,%s,%s,%s,NULL,%s,%s,%s,%s,%s)",
                            [
                                (
                                    item.server_uid,
                                    "host_local",
                                    "host",
                                    host_id,
                                    item.name,
                                    item.server_ip,
                                    item.server_mask,
                                    item.interface_name,
                                    now,
                                )
                                for item in normalized
                            ],
                        )
                    self._upsert_source(
                        cursor, host_id, snapshot.source_key, "ok", len(normalized)
                    )
                connection.commit()
                return HubProviderSyncResult(len(normalized))
            except Exception:
                connection.rollback()
                raise

    def _sync_firewall_rules_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        """Replace only this host's locally-owned firewall rules.

        Central host/group/all rules use a different origin and are never
        deleted or overwritten by a host collector.
        """
        if snapshot.source_key != "firewall_rules":
            raise ValueError("Invalid firewall rule provider key.")
        normalized: list[HubFirewallRule] = []
        seen: set[str] = set()
        for item in snapshot.items:
            if not isinstance(item, HubFirewallRule):
                raise TypeError("Invalid firewall Hub provider item.")
            if not _FIREWALL_RULE_UID_RE.fullmatch(item.rule_uid) or item.rule_uid in seen:
                raise ValueError("Invalid or duplicate firewall rule UID.")
            seen.add(item.rule_uid)
            if item.rule_type not in {"vpn_ban", "standard"}:
                raise ValueError("Unsupported firewall rule type.")
            if item.vpn_server_uid:
                if not _FIREWALL_RULE_UID_RE.fullmatch(item.vpn_server_uid):
                    raise ValueError("Invalid firewall VPN server UID.")
            elif item.rule_type == "vpn_ban":
                raise ValueError("VPN BAN rule requires a VPN server UID.")
            if item.direction not in {"input", "forward", "output"}:
                raise ValueError("Unsupported firewall rule direction.")
            if item.action not in {"allow", "deny", "reject"}:
                raise ValueError("Unsupported firewall rule action.")
            if item.protocol not in {"any", "tcp", "udp", "icmp"}:
                raise ValueError("Unsupported firewall protocol.")
            if len(item.name) > 255 or len(item.source) > 128 or len(item.destination) > 128:
                raise ValueError("Firewall rule text exceeds column limits.")
            if not _FIREWALL_INTERFACE_RE.fullmatch(item.interface_name):
                raise ValueError("Invalid firewall interface.")
            for address in (item.source, item.destination):
                if address:
                    try:
                        ip_network(address, strict=False)
                    except ValueError as exc:
                        raise ValueError("Invalid firewall IP/network.") from exc
            if item.destination_invert and not item.destination:
                raise ValueError("Inverted firewall destination requires a destination.")
            if (item.port_from is None) != (item.port_to is None):
                raise ValueError("Firewall port range is incomplete.")
            if item.port_from is not None:
                if (
                    isinstance(item.port_from, bool) or isinstance(item.port_to, bool)
                    or not 1 <= int(item.port_from) <= int(item.port_to) <= 65535
                    or item.protocol not in {"tcp", "udp"}
                ):
                    raise ValueError("Invalid firewall port range.")
            from libs.app.menus.app_40_firewall.config import normalize_port_spec
            if item.src_ports != normalize_port_spec(item.src_ports, "source ports"):
                raise ValueError("Source ports must be normalized.")
            if item.dst_ports != normalize_port_spec(item.dst_ports, "destination ports"):
                raise ValueError("Destination ports must be normalized.")
            if item.protocol not in {"tcp", "udp"} and (item.src_ports or item.dst_ports):
                raise ValueError("Firewall ports require TCP or UDP.")
            if item.ban_to:
                try:
                    parsed = date.fromisoformat(item.ban_to)
                except ValueError as exc:
                    raise ValueError("Invalid firewall BAN date.") from exc
                if parsed.isoformat() != item.ban_to:
                    raise ValueError("Invalid firewall BAN date.")
            normalized.append(item)

        table = table_identifier(self.settings, "firewall_rules")
        now = _utc_now()
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    cursor.execute(
                        f"DELETE FROM {table} "
                        "WHERE host_id=%s AND origin=%s AND target_kind=%s",
                        (host_id, "host_local", "host"),
                    )
                    if normalized:
                        cursor.executemany(
                            f"INSERT INTO {table} "
                            "(rule_uid, origin, target_kind, host_id, group_id, "
                            "rule_type, vpn_server_uid, enabled, name, direction, "
                            "action, protocol, source, destination, destination_invert, "
                            "port_from, port_to, src_ports, dst_ports, interface_name, "
                            "ban_to, last_seen_at) "
                            "VALUES (%s,%s,%s,%s,NULL,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            [
                                (
                                    item.rule_uid, "host_local", "host", host_id,
                                    item.rule_type, item.vpn_server_uid or None,
                                    1 if item.enabled else 0,
                                    item.name, item.direction, item.action,
                                    item.protocol, item.source, item.destination,
                                    1 if item.destination_invert else 0,
                                    item.port_from, item.port_to, item.src_ports, item.dst_ports,
                                    item.interface_name,
                                    item.ban_to, now,
                                )
                                for item in normalized
                            ],
                        )
                    self._upsert_source(
                        cursor, host_id, snapshot.source_key, "ok", len(normalized)
                    )
                connection.commit()
                return HubProviderSyncResult(len(normalized))
            except Exception:
                connection.rollback()
                raise

    def _sync_network_lists_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        """Return central network lists when the local cache is stale."""
        if snapshot.source_key != "network_lists":
            raise ValueError("Invalid network-list provider key.")
        if len(snapshot.items) != 1 or not isinstance(
            snapshot.items[0], HubNetworkListsStatus
        ):
            raise ValueError("Network-list provider requires exactly one status item.")

        now = _utc_now()
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    update = load_network_lists_update(
                        cursor,
                        self.settings,
                        generated_at=_utc_aware(now),
                    )
                    status = snapshot.items[0]
                    if status.local_hash != network_lists_hash(status.lists):
                        raise ValueError("Network-list provider local hash mismatch.")

                    if status.dirty:
                        if update.revision > 0 and status.local_hash == update.policy_hash:
                            remote_updates = (update,)
                        else:
                            if status.hub_revision != update.revision:
                                raise RuntimeError(
                                    "Network-list revision conflict: local base "
                                    f"{status.hub_revision}, Hub {update.revision}."
                                )
                            update = replace_shared_network_lists(
                                cursor,
                                self.settings,
                                expected_revision=status.hub_revision,
                                lists=status.lists,
                                updated_by=f"host:{machine_id}",
                                now=now,
                            )
                            remote_updates = (update,)
                    elif status.untracked:
                        # A pre-2.21 local cache is never silently published or
                        # overwritten by normal background synchronization.
                        if update.revision == 0:
                            remote_updates = ()
                        elif status.local_hash == update.policy_hash:
                            remote_updates = (update,)
                        else:
                            raise RuntimeError(
                                "Legacy local network lists differ from Hub; "
                                "use explicit network-list Sync now to reconcile."
                            )
                    else:
                        remote_updates = ()
                        if update.revision > 0 and (
                            status.hub_revision != update.revision
                            or status.hub_hash != update.policy_hash
                            or status.local_hash != update.policy_hash
                        ):
                            remote_updates = (update,)
                    self._upsert_source(
                        cursor,
                        host_id,
                        snapshot.source_key,
                        "ok",
                        len(update.lists),
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return HubProviderSyncResult(len(update.lists), remote_updates)

    def get_shared_network_lists(self) -> HubNetworkListsUpdate:
        with self.connect() as connection:
            with connection.cursor() as cursor:
                return load_network_lists_update(
                    cursor,
                    self.settings,
                    generated_at=datetime.now(timezone.utc),
                )

    def replace_shared_network_lists(
        self,
        *,
        expected_revision: int,
        lists,
        updated_by: str,
    ) -> HubNetworkListsUpdate:
        now = _utc_now()
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    update = replace_shared_network_lists(
                        cursor,
                        self.settings,
                        expected_revision=expected_revision,
                        lists=lists,
                        updated_by=updated_by,
                        now=now,
                    )
                connection.commit()
                return update
            except Exception:
                connection.rollback()
                raise

    def _sync_firewall_central_policy_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        """Deliver central desired-state and record host-reported policy state."""
        if snapshot.source_key != "firewall_central_policy":
            raise ValueError("Invalid central firewall policy provider key.")
        if len(snapshot.items) != 1 or not isinstance(
            snapshot.items[0], HubFirewallPolicyStatus
        ):
            raise ValueError(
                "Central firewall policy provider requires exactly one status item."
            )

        hosts = table_identifier(self.settings, "hosts")
        now = _utc_now()
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    current_policy_revision(cursor, self.settings, lock=True)
                    host_id = self._host_id(cursor, machine_id)
                    cursor.execute(
                        f"SELECT group_id FROM {hosts} WHERE id=%s",
                        (host_id,),
                    )
                    row = cursor.fetchone()
                    if row is None:
                        raise RuntimeError("Cannot resolve Hub host group.")
                    group_id = int(row[0]) if row[0] is not None else None

                    update = load_effective_central_policy(
                        cursor,
                        self.settings,
                        host_id=host_id,
                        machine_id=machine_id,
                        group_id=group_id,
                        generated_at=_utc_aware(now),
                    )
                    reported = snapshot.items[0]
                    sync_policy_host_state(
                        cursor,
                        self.settings,
                        host_id=host_id,
                        update=update,
                        reported=reported,
                        now=now,
                    )
                    sync_policy_decision(
                        cursor,
                        self.settings,
                        host_id=host_id,
                        policy_key="firewall",
                        status=reported.decision_status,
                        policy_hash=reported.decision_hash,
                        policy_revision=reported.decision_revision,
                        reason=reported.decision_reason,
                        decided_at=reported.decision_at,
                        now=now,
                    )
                    count = len(update.vpn_servers) + len(update.rules)
                    self._upsert_source(
                        cursor, host_id, snapshot.source_key, "ok", count
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

        return HubProviderSyncResult(count, (update,))

    def ack_remote_updates(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
        updates: tuple,
    ) -> None:
        """Acknowledge delivery only after the local provider applier succeeds."""
        if not updates:
            return

        if snapshot.dataset == "break_glass":
            if len(updates) != 1 or not isinstance(
                updates[0], HubBreakGlassUpdate
            ):
                raise ValueError(
                    "Invalid break-glass delivery acknowledgement."
                )
            update = updates[0]
            if update.machine_id != machine_id:
                raise ValueError(
                    "Break-glass delivery belongs to another machine."
                )
            targets = table_identifier(
                self.settings, "break_glass_grant_targets"
            )
            now = _utc_now()
            with self.connect() as connection:
                try:
                    with connection.cursor() as cursor:
                        host_id = self._host_id(cursor, machine_id)
                        cursor.execute(
                            f"UPDATE {targets} SET delivered_at=%s "
                            "WHERE machine_id=%s",
                            (now, machine_id),
                        )
                        self._upsert_source(
                            cursor,
                            host_id,
                            snapshot.source_key,
                            "ok",
                            len(update.grants),
                        )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
            return

        if snapshot.dataset == "managed_user_profiles":
            if len(updates) != 1 or not isinstance(
                updates[0], HubManagedUserProfilesUpdate
            ):
                raise ValueError(
                    "Invalid managed user profile cache acknowledgement."
                )
            update = updates[0]
            if update.machine_id != machine_id:
                raise ValueError(
                    "Managed user profile cache belongs to another machine."
                )
            assignments = table_identifier(
                self.settings, "managed_user_profile_hosts"
            )
            now = _utc_now()
            with self.connect() as connection:
                try:
                    with connection.cursor() as cursor:
                        host_id = self._host_id(cursor, machine_id)
                        cursor.execute(
                            f"UPDATE {assignments} SET cached_profile_key='',"
                            "cached_revision=0,cached_sha256='' "
                            "WHERE host_id=%s",
                            (host_id,),
                        )
                        for item in update.assignments:
                            cursor.execute(
                                f"UPDATE {assignments} SET cached_profile_key=%s,"
                                "cached_revision=%s,cached_sha256=%s "
                                "WHERE host_id=%s AND username=%s",
                                (
                                    item.profile_key,
                                    item.revision,
                                    item.state_sha256,
                                    host_id,
                                    item.username,
                                ),
                            )
                            if cursor.rowcount != 1:
                                raise ValueError(
                                    "Managed user profile cache ACK target is missing."
                                )
                        self._upsert_source(
                            cursor,
                            host_id,
                            snapshot.source_key,
                            "ok",
                            len(update.assignments),
                        )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
            return

        if snapshot.dataset != "firewall_central_policy":
            return
        if len(updates) != 1 or not isinstance(updates[0], HubFirewallPolicyUpdate):
            raise ValueError("Invalid central firewall delivery acknowledgement.")
        update = updates[0]
        if update.machine_id != machine_id:
            raise ValueError("Central firewall delivery belongs to another machine.")

        now = _utc_now()
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    acknowledge_policy_delivery(
                        cursor,
                        self.settings,
                        host_id=host_id,
                        update=update,
                        now=now,
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def list_firewall_policy_states(
        self,
    ) -> tuple[HubFirewallPolicyHostState, ...]:
        """Read-only host status surface intended for central UI/API."""
        with self.connect() as connection:
            with connection.cursor() as cursor:
                states = list_policy_host_states(cursor, self.settings)
                decisions = list_policy_decisions(
                    cursor,
                    self.settings,
                    policy_key="firewall",
                )
        result: list[HubFirewallPolicyHostState] = []
        for state in states:
            decision = decisions.get(state.machine_id)
            if decision is None:
                result.append(state)
                continue
            status, digest, revision, reason, decided_at = decision
            result.append(replace(
                state,
                decision_status=status,
                decision_hash=digest,
                decision_revision=revision,
                decision_reason=reason,
                decision_at=_utc_aware(decided_at) if decided_at is not None else None,
            ))
        return tuple(result)


    def _sync_ssh_security_accounts_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        """Replace the sanitized effective SSH administrator inventory for one host."""
        if snapshot.source_key != "ssh_security_accounts":
            raise ValueError("Invalid SSH security provider key.")
        normalized: list[HubSshSecurityAccount] = []
        seen: set[str] = set()
        for item in snapshot.items:
            if not isinstance(item, HubSshSecurityAccount):
                raise TypeError("Invalid SSH security Hub provider item.")
            if not _SSH_USERNAME_RE.fullmatch(item.username) or item.username in seen:
                raise ValueError("Invalid or duplicate SSH security username.")
            seen.add(item.username)
            if item.role not in {"UID0", "SUDO", "ADMIN"}:
                raise ValueError("Invalid SSH security role.")
            if (
                isinstance(item.authorized_keys, bool)
                or not isinstance(item.authorized_keys, int)
                or not 0 <= item.authorized_keys <= 65535
            ):
                raise ValueError("Invalid SSH authorized-key count.")
            if item.password_state not in {"LOCK", "SET", "NONE", "N/A"}:
                raise ValueError("Invalid SSH password state.")
            if item.totp_state not in {"OFF", "NONE", "UNSAFE", "PAMOFF", "READY", "ON"}:
                raise ValueError("Invalid SSH TOTP state.")
            for value in (
                item.pubkey_auth,
                item.password_auth,
                item.kbd_interactive_auth,
            ):
                if value not in {"yes", "no", "unknown"}:
                    raise ValueError("Invalid effective SSH authentication state.")
            if len(item.authentication_methods) > 128:
                raise ValueError("SSH AuthenticationMethods exceeds column limit.")
            if len(item.permit_root_login) > 32:
                raise ValueError("SSH PermitRootLogin exceeds column limit.")
            if item.risk not in _SSH_SECURITY_RISKS:
                raise ValueError("Invalid SSH security risk.")
            if len(item.risk_reason) > 255:
                raise ValueError("SSH security risk reason exceeds column limit.")
            normalized.append(item)

        table = table_identifier(self.settings, "ssh_security_accounts")
        now = _utc_now()
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    cursor.execute(
                        f"DELETE FROM {table} WHERE host_id=%s",
                        (host_id,),
                    )
                    if normalized:
                        cursor.executemany(
                            f"INSERT INTO {table} "
                            "(host_id, username, role, authorized_keys, password_state, "
                            "totp_state, pubkey_auth, password_auth, "
                            "kbd_interactive_auth, authentication_methods, "
                            "permit_root_login, sudo_nopasswd, risk, risk_reason, "
                            "last_seen_at) "
                            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            [
                                (
                                    host_id,
                                    item.username,
                                    item.role,
                                    item.authorized_keys,
                                    item.password_state,
                                    item.totp_state,
                                    item.pubkey_auth,
                                    item.password_auth,
                                    item.kbd_interactive_auth,
                                    item.authentication_methods,
                                    item.permit_root_login,
                                    1 if item.sudo_nopasswd else 0,
                                    item.risk,
                                    item.risk_reason,
                                    now,
                                )
                                for item in normalized
                            ],
                        )
                    self._upsert_source(
                        cursor, host_id, snapshot.source_key, "ok", len(normalized)
                    )
                connection.commit()
                return HubProviderSyncResult(len(normalized))
            except Exception:
                connection.rollback()
                raise

    def list_ssh_security_accounts(
        self,
        risk: str = "",
    ) -> tuple[HubSshSecurityAccountRecord, ...]:
        """Read-only central inventory surface for future Hub UI/API."""
        normalized_risk = str(risk or "").strip().upper()
        if normalized_risk and normalized_risk not in _SSH_SECURITY_RISKS:
            raise ValueError("Invalid SSH security risk filter.")
        accounts = table_identifier(self.settings, "ssh_security_accounts")
        hosts = table_identifier(self.settings, "hosts")
        where = ""
        params: tuple = ()
        if normalized_risk:
            where = " WHERE a.risk=%s"
            params = (normalized_risk,)
        sql = (
            "SELECT h.machine_id,h.hostname,h.fqdn,h.service_host,"
            "a.username,a.role,a.authorized_keys,a.password_state,a.totp_state,"
            "a.pubkey_auth,a.password_auth,a.kbd_interactive_auth,"
            "a.authentication_methods,a.permit_root_login,a.sudo_nopasswd,"
            "a.risk,a.risk_reason,a.last_seen_at "
            f"FROM {accounts} a JOIN {hosts} h ON h.id=a.host_id" + where +
            " ORDER BY CASE a.risk WHEN 'CRIT' THEN 0 WHEN 'WARN' THEN 1 "
            "WHEN 'UNK' THEN 2 WHEN 'OK' THEN 3 WHEN 'OK+' THEN 4 ELSE 5 END,"
            "h.hostname,a.username"
        )
        result: list[HubSshSecurityAccountRecord] = []
        with self.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(sql, params)
                for row in cursor.fetchall():
                    account = HubSshSecurityAccount(
                        username=str(row[4]),
                        role=str(row[5]),
                        authorized_keys=int(row[6]),
                        password_state=str(row[7]),
                        totp_state=str(row[8]),
                        pubkey_auth=str(row[9]),
                        password_auth=str(row[10]),
                        kbd_interactive_auth=str(row[11]),
                        authentication_methods=str(row[12] or ""),
                        permit_root_login=str(row[13] or ""),
                        sudo_nopasswd=bool(row[14]),
                        risk=str(row[15]),
                        risk_reason=str(row[16] or ""),
                    )
                    result.append(HubSshSecurityAccountRecord(
                        machine_id=str(row[0]),
                        hostname=str(row[1]),
                        fqdn=str(row[2] or ""),
                        service_host=str(row[3] or ""),
                        account=account,
                        last_seen_at=row[17],
                    ))
        return tuple(result)

    def _sync_service_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        """Synchronize one service per trusted, stable collector key.

        Schema 004 remains unchanged. The single-service contract lets a new
        sys_hub_plg/*.py report presence/version/state without any SQL changes.
        Unlike core sync, this writer touches only its own service_key.
        """
        key = str(snapshot.source_key or "")
        if not _SERVICE_SOURCE_KEY_RE.fullmatch(key) or key in _CORE_SERVICE_KEYS:
            raise ValueError("Invalid or reserved Hub service collector key.")
        if len(snapshot.items) > 1:
            raise ValueError("A Hub service collector must return at most one item.")
        record = snapshot.items[0] if snapshot.items else None
        if record is not None:
            if not isinstance(record, HubService) or record.service_key != key:
                raise ValueError("Hub service item must match its collector key.")
            if record.port is not None and (
                isinstance(record.port, bool)
                or not isinstance(record.port, int)
                or not 1 <= record.port <= 65535
            ):
                raise ValueError("Invalid Hub service port.")
            if any((
                len(str(record.status)) > 64,
                len(str(record.version)) > 128,
                len(str(record.url)) > 512,
            )):
                raise ValueError("Hub service metadata exceeds column limits.")

        services = table_identifier(self.settings, "host_services")
        now = _utc_now()
        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    cursor.execute(
                        f"DELETE FROM {services} WHERE host_id=%s AND service_key=%s",
                        (host_id, key),
                    )
                    if record is not None:
                        cursor.execute(
                            f"INSERT INTO {services} "
                            "(host_id, service_key, detected, port, url, status, "
                            "version, last_seen_at) VALUES (%s, %s, %s, %s, "
                            "%s, %s, %s, %s)",
                            (
                                host_id, key, 1 if record.detected else 0,
                                record.port, record.url, record.status,
                                record.version, now,
                            ),
                        )
                    self._upsert_source(
                        cursor, host_id, key, "ok", 1 if record is not None else 0
                    )
                connection.commit()
                return HubProviderSyncResult(1 if record is not None else 0)
            except Exception:
                connection.rollback()
                raise

    def _sync_node_red_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        instances = table_identifier(self.settings, "node_red_instances")
        editor_users = table_identifier(self.settings, "node_red_editor_users")
        now = _utc_now()

        with self.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    active_users: list[str] = []
                    for item in snapshot.items:
                        if not isinstance(item, HubNodeRedInstance):
                            raise TypeError("Invalid Node-RED Hub provider item.")
                        if not item.system_user or not 1 <= int(item.port) <= 65535:
                            raise ValueError("Invalid Node-RED Hub provider record.")
                        active_users.append(item.system_user)
                        cursor.execute(
                            f"INSERT INTO {instances} "
                            "(host_id, system_user, title, service_name, port, url, "
                            "node_red_version, node_js_version, node_js_global, "
                            "project_name, git_remote, service_running, "
                            "service_enabled, last_seen_at) "
                            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, "
                            "%s, %s, %s, %s) "
                            "ON DUPLICATE KEY UPDATE "
                            "title=VALUES(title), service_name=VALUES(service_name), "
                            "port=VALUES(port), url=VALUES(url), "
                            "node_red_version=VALUES(node_red_version), "
                            "node_js_version=VALUES(node_js_version), "
                            "node_js_global=VALUES(node_js_global), "
                            "project_name=VALUES(project_name), "
                            "git_remote=VALUES(git_remote), "
                            "service_running=VALUES(service_running), "
                            "service_enabled=VALUES(service_enabled), "
                            "last_seen_at=VALUES(last_seen_at)",
                            (
                                host_id,
                                item.system_user,
                                item.title,
                                item.service_name,
                                int(item.port),
                                item.url,
                                item.node_red_version,
                                item.node_js_version,
                                _optional_bool(item.node_js_global),
                                item.project_name,
                                item.git_remote,
                                _optional_bool(item.service_running),
                                _optional_bool(item.service_enabled),
                                now,
                            ),
                        )
                        cursor.execute(
                            f"SELECT id FROM {instances} "
                            "WHERE host_id=%s AND system_user=%s LIMIT 1",
                            (host_id, item.system_user),
                        )
                        row = cursor.fetchone()
                        if not row:
                            raise RuntimeError("Cannot resolve synchronized Node-RED instance.")
                        instance_id = int(row[0])
                        cursor.execute(
                            f"DELETE FROM {editor_users} WHERE instance_id=%s",
                            (instance_id,),
                        )
                        if item.editor_users:
                            cursor.executemany(
                                f"INSERT INTO {editor_users} "
                                "(instance_id, username, access_level) "
                                "VALUES (%s, %s, %s)",
                                [
                                    (instance_id, user.username, user.access)
                                    for user in item.editor_users
                                ],
                            )

                    if active_users:
                        placeholders = ",".join(["%s"] * len(active_users))
                        cursor.execute(
                            f"DELETE FROM {instances} WHERE host_id=%s "
                            f"AND system_user NOT IN ({placeholders})",
                            (host_id, *active_users),
                        )
                    else:
                        cursor.execute(
                            f"DELETE FROM {instances} WHERE host_id=%s", (host_id,)
                        )

                    self._upsert_source(
                        cursor,
                        host_id,
                        snapshot.source_key,
                        "ok",
                        len(snapshot.items),
                    )
                connection.commit()
                return HubProviderSyncResult(len(snapshot.items))
            except Exception:
                connection.rollback()
                raise

    def _sync_disk_provider(
        self,
        machine_id: str,
        snapshot: HubProviderSnapshot,
    ) -> HubProviderSyncResult:
        disks = table_identifier(self.settings, "disks")
        host_disks = table_identifier(self.settings, "host_disks")
        now = _utc_now()

        normalized_items: list[HubDisk] = []
        seen_ptuuids: set[str] = set()
        seen_devices: set[str] = set()
        for raw_item in snapshot.items:
            if not isinstance(raw_item, HubDisk):
                raise TypeError("Invalid disk Hub provider item.")
            ptuuid = str(raw_item.ptuuid or "").strip().lower()
            device_name = str(raw_item.device_name or "").strip()
            attached = bool(raw_item.attached)
            if not _PTUUID_RE.fullmatch(ptuuid):
                raise ValueError(f"Invalid disk PTUUID: {ptuuid or '<empty>'}")
            if attached and not _DEVICE_NAME_RE.fullmatch(device_name):
                raise ValueError(f"Invalid disk device name: {device_name or '<empty>'}")
            if not attached and device_name:
                raise ValueError(
                    f"Catalog-only disk {ptuuid} must not contain a device name."
                )
            if ptuuid in seen_ptuuids:
                raise ValueError(
                    f"Duplicate PTUUID {ptuuid} detected on one host. "
                    "Check cloned disks before synchronizing."
                )
            if attached and device_name in seen_devices:
                raise ValueError(f"Duplicate disk device name: {device_name}")
            if len(str(raw_item.display_name or "")) > 64:
                raise ValueError(f"Disk name is too long for PTUUID {ptuuid}.")
            if int(raw_item.size_bytes) < 0:
                raise ValueError(f"Invalid disk size for PTUUID {ptuuid}.")
            seen_ptuuids.add(ptuuid)
            if attached:
                seen_devices.add(device_name)
            normalized_items.append(
                HubDisk(
                    ptuuid=ptuuid,
                    device_name=device_name,
                    device_path=str(raw_item.device_path or "")[:255],
                    display_name=str(raw_item.display_name or ""),
                    name_updated_at=raw_item.name_updated_at,
                    size_bytes=int(raw_item.size_bytes),
                    device_type=str(raw_item.device_type or "disk")[:32],
                    partition_count=max(0, int(raw_item.partition_count)),
                    mountpoint_count=max(0, int(raw_item.mountpoint_count)),
                    is_system_disk=bool(raw_item.is_system_disk),
                    attached=attached,
                )
            )

        with self.connect() as connection:
            try:
                remote_updates: list[HubDiskNameUpdate] = []
                active_disk_ids: list[int] = []
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    for item in normalized_items:
                        if item.attached:
                            cursor.execute(
                                f"INSERT INTO {disks} "
                                "(ptuuid, display_name, name_updated_at, size_bytes, "
                                "first_seen_at, last_seen_at) "
                                "VALUES (%s, '', NULL, %s, %s, %s) "
                                "ON DUPLICATE KEY UPDATE "
                                "size_bytes=VALUES(size_bytes), "
                                "last_seen_at=VALUES(last_seen_at)",
                                (item.ptuuid, item.size_bytes, now, now),
                            )
                        else:
                            catalog_seen_at = _utc_naive(item.name_updated_at) or now
                            cursor.execute(
                                f"INSERT INTO {disks} "
                                "(ptuuid, display_name, name_updated_at, size_bytes, "
                                "first_seen_at, last_seen_at) "
                                "VALUES (%s, '', NULL, 0, %s, %s) "
                                "ON DUPLICATE KEY UPDATE ptuuid=VALUES(ptuuid)",
                                (item.ptuuid, catalog_seen_at, catalog_seen_at),
                            )
                        cursor.execute(
                            f"SELECT id, display_name, name_updated_at FROM {disks} "
                            "WHERE ptuuid=%s LIMIT 1",
                            (item.ptuuid,),
                        )
                        row = cursor.fetchone()
                        if not row:
                            raise RuntimeError(
                                f"Cannot resolve synchronized disk {item.ptuuid}."
                            )
                        disk_id = int(row[0])
                        central_name = str(row[1] or "")
                        central_updated_at = row[2]
                        local_updated_at = _utc_naive(item.name_updated_at)

                        if local_updated_at is not None:
                            if (
                                central_updated_at is None
                                or local_updated_at > central_updated_at
                            ):
                                cursor.execute(
                                    f"UPDATE {disks} SET display_name=%s, "
                                    "name_updated_at=%s WHERE id=%s",
                                    (item.display_name, local_updated_at, disk_id),
                                )
                                central_name = item.display_name
                                central_updated_at = local_updated_at
                            elif central_name != item.display_name:
                                remote_updates.append(
                                    HubDiskNameUpdate(
                                        item.ptuuid,
                                        central_name,
                                        _utc_aware(central_updated_at),
                                    )
                                )
                        elif central_updated_at is not None:
                            if central_name != item.display_name:
                                remote_updates.append(
                                    HubDiskNameUpdate(
                                        item.ptuuid,
                                        central_name,
                                        _utc_aware(central_updated_at),
                                    )
                                )
                        elif item.display_name:
                            cursor.execute(
                                f"UPDATE {disks} SET display_name=%s, "
                                "name_updated_at=%s WHERE id=%s",
                                (item.display_name, now, disk_id),
                            )

                        if item.attached:
                            cursor.execute(
                                f"DELETE FROM {host_disks} WHERE disk_id=%s "
                                "OR (host_id=%s AND device_name=%s)",
                                (disk_id, host_id, item.device_name),
                            )
                            cursor.execute(
                                f"INSERT INTO {host_disks} "
                                "(host_id, disk_id, device_name, device_path, size_bytes, "
                                "device_type, partition_count, mountpoint_count, "
                                "is_system_disk, last_seen_at) "
                                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                                (
                                    host_id,
                                    disk_id,
                                    item.device_name,
                                    item.device_path,
                                    item.size_bytes,
                                    item.device_type,
                                    item.partition_count,
                                    item.mountpoint_count,
                                    1 if item.is_system_disk else 0,
                                    now,
                                ),
                            )
                            active_disk_ids.append(disk_id)

                    if active_disk_ids:
                        placeholders = ",".join(["%s"] * len(active_disk_ids))
                        cursor.execute(
                            f"DELETE FROM {host_disks} WHERE host_id=%s "
                            f"AND disk_id NOT IN ({placeholders})",
                            (host_id, *active_disk_ids),
                        )
                    else:
                        cursor.execute(
                            f"DELETE FROM {host_disks} WHERE host_id=%s", (host_id,)
                        )

                    self._upsert_source(
                        cursor,
                        host_id,
                        snapshot.source_key,
                        "ok",
                        len(normalized_items),
                    )
                connection.commit()
                return HubProviderSyncResult(
                    len(normalized_items), tuple(remote_updates)
                )
            except Exception:
                connection.rollback()
                raise

    def record_source_error(
        self,
        machine_id: str,
        source_key: str,
        error_text: str,
    ) -> None:
        try:
            with self.connect() as connection:
                with connection.cursor() as cursor:
                    host_id = self._host_id(cursor, machine_id)
                    self._upsert_source(
                        cursor,
                        host_id,
                        source_key,
                        "error",
                        0,
                        error_text,
                    )
                connection.commit()
        except Exception:
            return
