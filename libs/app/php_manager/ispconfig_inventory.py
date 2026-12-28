"""Local read-only ISPConfig catalog for the configured web server."""

from collections import Counter
from dataclasses import dataclass, replace
import subprocess

from .ispconfig_registration import (
    Registration, _FIELDS, _WEBSITE_TYPES, _ispconfig_client, _local_server_id, _read_ispconfig,
    _registration_row,
)


@dataclass(frozen=True)
class Website:
    """One ISPConfig virtual host and its configured PHP selection."""

    id: int
    domain: str
    kind: str
    active: bool
    php: str
    registration_id: int


@dataclass(frozen=True)
class WebsiteDatabase:
    """A database associated with the website by ISPConfig, possibly on another DB server."""

    id: int
    website_id: int
    server_id: int
    name: str
    active: bool


@dataclass(frozen=True)
class ISPConfigInventory:
    """Panel records and references for one local ISPConfig server ID."""

    server_id: int
    registrations: tuple[Registration, ...]
    websites: tuple[Website, ...]
    databases: tuple[WebsiteDatabase, ...] | None

    def websites_for(self, registration_id: int) -> tuple[Website, ...]:
        """Return websites explicitly assigned to this registration ID."""
        return tuple(site for site in self.websites if site.registration_id == registration_id)

    def databases_for(self, website_id: int) -> tuple[WebsiteDatabase, ...] | None:
        """Return associated databases. None means this part of the catalog is unavailable."""
        if self.databases is None:
            return None
        return tuple(database for database in self.databases if database.website_id == website_id)


_OPTIONAL_PHP_COLUMNS = ("client_id", "sortprio", "php_jk_section")
_DB_COLUMNS = frozenset({"database_id", "parent_domain_id", "server_id", "database_name", "active"})


def _visible_text(raw: str) -> str:
    if not raw or not raw.isprintable():
        raise ValueError("Invalid display value in ISPConfig")
    return raw.replace("\\\\", "\\")


def _active(raw: str) -> bool:
    if raw not in ("y", "n"):
        raise ValueError("Invalid ISPConfig activity flag")
    return raw == "y"


def _number(raw: str, minimum: int = 0) -> int:
    number = int(raw)
    if number < minimum:
        raise ValueError("Invalid ISPConfig identifier")
    return number


def _catalog_queries(server_id: int, columns: set[str]) -> tuple[str, str, str]:
    optional = ", ".join(column if column in columns else "NULL" for column in _OPTIONAL_PHP_COLUMNS)
    php = (
        f"SELECT 'php', server_php_id, active, {', '.join(_FIELDS)}, name, {optional} "
        f"FROM server_php WHERE server_id = {server_id} ORDER BY server_php_id"
    )
    sites = (
        "SELECT 'web', domain_id, domain, type, active, php, server_php_id FROM web_domain "
        f"WHERE server_id = {server_id} AND {_WEBSITE_TYPES} ORDER BY domain, domain_id"
    )
    databases = (
        "SELECT 'db', b.database_id, b.parent_domain_id, b.server_id, b.database_name, b.active "
        "FROM web_database b INNER JOIN web_domain ON web_domain.domain_id = b.parent_domain_id "
        f"WHERE web_domain.server_id = {server_id} AND {_WEBSITE_TYPES} "
        "ORDER BY b.parent_domain_id, b.database_name, b.database_id"
    )
    return php, sites, databases


def _inventory_from_rows(server_id: int, rows: list[list[str]], *, with_databases: bool) -> ISPConfigInventory:
    registrations: list[Registration] = []
    sites: list[Website] = []
    databases: list[WebsiteDatabase] = []
    for tag, *row in rows:
        if tag == "php" and len(row) == len(_FIELDS) + 6:
            record = _registration_row(row[:-4], server_id)
            name, client, priority, jailkit = row[-4:]
            registrations.append(replace(
                record, name=_visible_text(name), client_id=None if client == "NULL" else _number(client),
                sort_priority=None if priority == "NULL" else int(priority),
                jailkit_section=None if jailkit in {"", "NULL"} else _visible_text(jailkit),
            ))
        elif tag == "web" and len(row) == 6:
            ident, domain, kind, active, mode, record = row
            sites.append(Website(_number(ident, 1), _visible_text(domain), _visible_text(kind),
                                 _active(active), _visible_text(mode), _number(record)))
        elif tag == "db" and len(row) == 5 and with_databases:
            ident, parent, server, name, active = row
            databases.append(WebsiteDatabase(_number(ident, 1), _number(parent, 1), _number(server),
                                             _visible_text(name), _active(active)))
        else:
            raise ValueError("Invalid ISPConfig inventory row")
    domains = {site.id for site in sites}
    if (len(domains) != len(sites)
            or len({record.record_id for record in registrations}) != len(registrations)
            or len({database.id for database in databases}) != len(databases)
            or any(database.website_id not in domains for database in databases)):
        raise ValueError("Ambiguous ISPConfig inventory")
    total = Counter(site.registration_id for site in sites)
    modes = Counter((site.registration_id, site.php) for site in sites)
    return ISPConfigInventory(
        server_id,
        tuple(replace(record, web_count=total[record.record_id],
                      fpm_web_count=modes[(record.record_id, "php-fpm")],
                      cgi_web_count=modes[(record.record_id, "fast-cgi")]) for record in registrations),
        tuple(sites), tuple(databases) if with_databases else None,
    )


def read_ispconfig_inventory() -> ISPConfigInventory | None:
    """Read the real local panel records without a Remote User or DB writes.

    A read-only batch joins website databases by parent domain ID, independently
    of the database server. Old schemas can expose registrations and websites
    even when they lack optional fields or database associations.
    """
    try:
        server_id = _local_server_id()
        client = _ispconfig_client()
        fields = _read_ispconfig(client, (
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema = DATABASE() AND table_name IN ('server_php', 'web_database')"
        ))
        php_columns = {column for table, column in fields if table == "server_php"}
        db_columns = {column for table, column in fields if table == "web_database"}
        php, sites, db = _catalog_queries(server_id, php_columns)
        with_databases = _DB_COLUMNS <= db_columns
        queries = (php, sites, db) if with_databases else (php, sites)
        try:
            rows = _read_ispconfig(client, "; ".join(queries))
        except subprocess.CalledProcessError:
            if not with_databases:
                raise
            with_databases = False
            rows = _read_ispconfig(client, "; ".join((php, sites)))
        return _inventory_from_rows(server_id, rows, with_databases=with_databases)
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError):
        return None
