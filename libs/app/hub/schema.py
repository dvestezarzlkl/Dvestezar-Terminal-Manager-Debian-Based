from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from .settings import HubSettings


_MIGRATION_FILE_RE = re.compile(r"^(\d{3})_[a-z0-9_]+\.sql$")
_PLACEHOLDER_RE = re.compile(r"\{\{[A-Z0-9_]+\}\}")
_ALLOWED_TABLES = frozenset({
    "schema_migrations",
    "hosts",
    "host_addresses",
    "host_services",
    "sync_sources",
    "node_red_instances",
    "node_red_editor_users",
    "disks",
    "host_disks",
    "host_groups",
    "host_group_memberships",
    "firewall_rules",
    "firewall_vpn_servers",
    "firewall_policy_meta",
    "firewall_policy_host_state",
    "policy_host_decisions",
    "network_lists_meta",
    "network_lists",
    "ssh_security_accounts",
    "managed_user_profiles",
    "managed_user_profile_revisions",
    "managed_user_profile_hosts",
    "break_glass_grants",
    "break_glass_grant_targets",
    "host_php_inventory",
    "openvpn_servers",
    "openvpn_clients",
    "openvpn_certificates",
    "php_extension_catalog",
})

# This versioned policy is also readable directly from a candidate Git commit.
# Optional migrations permit old compatible Hub schemas without running DDL.
SCHEMA_POLICY_NAME = "schema_policy.json"


@dataclass(frozen=True)
class Migration:
    version: int
    filename: str
    template: str
    checksum: str

    def render(self, prefix: str) -> tuple[str, ...]:
        placeholders = set(_PLACEHOLDER_RE.findall(self.template))
        if placeholders - {"{{PREFIX}}"}:
            raise ValueError(
                f"Migration {self.filename} contains unsupported placeholders."
            )
        rendered = self.template.replace("{{PREFIX}}", prefix)
        return split_migration_statements(rendered)


@dataclass(frozen=True)
class SchemaCheck:
    exists: bool
    current: bool
    current_version: int
    latest_version: int
    error: str = ""


def table_identifier(settings: HubSettings, suffix: str) -> str:
    if suffix not in _ALLOWED_TABLES:
        raise ValueError(f"Unsupported Hub table suffix: {suffix}")
    ok, error = settings.validate()
    if not ok:
        raise ValueError(error)
    return f"`{settings.prefix}{suffix}`"


def split_migration_statements(sql_text: str) -> tuple[str, ...]:
    statements: list[str] = []
    current: list[str] = []
    for line in sql_text.splitlines():
        if line.strip() == "-- statement":
            statement = "\n".join(current).strip()
            if statement:
                statements.append(statement)
            current = []
            continue
        if line.lstrip().startswith("--") and not current:
            continue
        current.append(line)
    statement = "\n".join(current).strip()
    if statement:
        statements.append(statement)
    if not statements:
        raise ValueError("Migration does not contain any statements.")
    return tuple(statements)


def parse_migration_sources(sources: dict[str, str]) -> tuple[Migration, ...]:
    """Parse local or exact-release migration text without executing SQL."""
    migrations: list[Migration] = []
    versions: set[int] = set()
    for filename, template in sorted(sources.items()):
        match = _MIGRATION_FILE_RE.fullmatch(filename)
        if not match:
            raise ValueError(f"Invalid migration filename: {filename}")
        version = int(match.group(1))
        if version in versions or version <= 0:
            raise ValueError(f"Duplicate or invalid migration version: {version}")
        versions.add(version)
        checksum = hashlib.sha256(template.encode("utf-8")).hexdigest()
        migration = Migration(version, filename, template, checksum)
        migration.render("sysapps_")
        migrations.append(migration)
    if not migrations:
        raise ValueError("No SysApps Hub migrations were found.")
    if versions != set(range(1, max(versions) + 1)):
        raise ValueError("Migration versions must form a contiguous sequence.")
    return tuple(migrations)


def load_migrations() -> tuple[Migration, ...]:
    root = Path(__file__).with_name("migrations")
    return parse_migration_sources({
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(root.glob("*.sql"))
    })


@dataclass(frozen=True)
class HubSchemaContract:
    """Same compatibility rules for the running and candidate releases."""

    migrations: tuple[Migration, ...]
    optional_versions: frozenset[int]

    @classmethod
    def from_policy(
        cls, migrations: tuple[Migration, ...], policy_text: str,
    ) -> "HubSchemaContract":
        policy = json.loads(policy_text)
        if (
            not isinstance(policy, dict)
            or set(policy) != {"format", "required", "optional"}
            or type(policy["format"]) is not int or policy["format"] != 1
        ):
            raise ValueError("Unknown or invalid Hub schema policy format.")
        classified: dict[str, set[int]] = {}
        for key in ("required", "optional"):
            values = policy[key]
            if (
                not isinstance(values, list)
                or any(type(value) is not int or value <= 0 for value in values)
                or len(set(values)) != len(values)
            ):
                raise ValueError("Invalid Hub migration classification.")
            classified[key] = set(values)
        known = {migration.version for migration in migrations}
        if (
            not known or 1 not in classified["required"]
            or classified["required"] & classified["optional"]
            or classified["required"] | classified["optional"] != known
        ):
            raise ValueError("Every Hub migration needs one explicit classification.")
        return cls(migrations, frozenset(classified["optional"]))

    @property
    def latest_version(self) -> int:
        return self.migrations[-1].version

    def check_applied(self, applied: dict[int, str] | None) -> SchemaCheck:
        """Read-only comparison, never a request to initialize or migrate."""
        latest = self.latest_version
        if applied is None:
            return SchemaCheck(False, False, 0, latest)
        current = max(applied, default=0)
        known = {migration.version for migration in self.migrations}
        unknown = sorted(set(applied) - known)
        if unknown:
            return SchemaCheck(
                True, False, current, latest,
                f"Unsupported schema migrations: {unknown}. "
                "Update SysApps before using this database.",
            )
        # Providers use the highest installed version to select a dataset.
        # A hole below that version is never a valid optional pending suffix.
        if set(applied) != set(range(1, current + 1)):
            return SchemaCheck(
                True, False, current, latest,
                "Non-contiguous applied schema migrations.",
            )
        missing: list[int] = []
        for migration in self.migrations:
            if migration.version not in applied:
                missing.append(migration.version)
                continue
            if applied[migration.version] != migration.checksum:
                return SchemaCheck(
                    True, False, current, latest,
                    f"Checksum mismatch for migration {migration.filename}.",
                )
        compatible = all(version in self.optional_versions for version in missing)
        return SchemaCheck(True, compatible, current, latest)


def load_schema_contract() -> HubSchemaContract:
    return HubSchemaContract.from_policy(
        load_migrations(),
        Path(__file__).with_name(SCHEMA_POLICY_NAME).read_text(encoding="utf-8"),
    )


class HubSchemaManager:
    def __init__(
        self, settings: HubSettings, *, contract: HubSchemaContract | None = None,
    ):
        self.settings = settings
        self.contract = contract if contract is not None else load_schema_contract()

    @property
    def migrations(self) -> tuple[Migration, ...]:
        return self.contract.migrations

    @property
    def latest_version(self) -> int:
        return self.contract.latest_version

    def _migration_table_exists(self, cursor: Any) -> bool:
        cursor.execute(
            "SELECT 1 FROM information_schema.tables "
            "WHERE table_schema=%s AND table_name=%s LIMIT 1",
            (self.settings.database, f"{self.settings.prefix}schema_migrations"),
        )
        return cursor.fetchone() is not None

    def read_applied(self, connection: Any) -> dict[int, str] | None:
        """Read only the existing migration ledger; never create a table."""
        with connection.cursor() as cursor:
            if not self._migration_table_exists(cursor):
                return None
            table = table_identifier(self.settings, "schema_migrations")
            cursor.execute(
                f"SELECT version, checksum_sha256 FROM {table} ORDER BY version"
            )
            return {int(row[0]): str(row[1]) for row in cursor.fetchall()}

    def check(self, connection: Any) -> SchemaCheck:
        return self.contract.check_applied(self.read_applied(connection))

    def check_candidate(
        self, connection: Any, contract: HubSchemaContract,
    ) -> SchemaCheck:
        """Check candidate compatibility using the same read-only ledger."""
        return contract.check_applied(self.read_applied(connection))

    def apply(self, connection: Any) -> int:
        lock_name = (
            f"sysapps-hub:{self.settings.database}:{self.settings.prefix}:migrate"
        )[:64]
        migration_table = table_identifier(self.settings, "schema_migrations")
        with connection.cursor() as cursor:
            cursor.execute("SELECT GET_LOCK(%s, %s)", (lock_name, 10))
            row = cursor.fetchone()
            if not row or int(row[0]) != 1:
                raise RuntimeError("Cannot acquire SysApps Hub migration lock.")

        try:
            check = self.check(connection)
            if check.error:
                raise RuntimeError(check.error)

            applied_versions: set[int] = set()
            if check.exists:
                with connection.cursor() as cursor:
                    cursor.execute(f"SELECT version FROM {migration_table}")
                    applied_versions = {int(row[0]) for row in cursor.fetchall()}

            for migration in self.migrations:
                if migration.version in applied_versions:
                    continue
                with connection.cursor() as cursor:
                    for statement in migration.render(self.settings.prefix):
                        cursor.execute(statement)
                    cursor.execute(
                        f"INSERT INTO {migration_table} "
                        "(version, filename, checksum_sha256, applied_at) "
                        "VALUES (%s, %s, %s, UTC_TIMESTAMP(6))",
                        (
                            migration.version,
                            migration.filename,
                            migration.checksum,
                        ),
                    )
                connection.commit()
            return self.latest_version
        finally:
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT RELEASE_LOCK(%s)", (lock_name,))
            finally:
                connection.commit()
