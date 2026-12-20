"""Version-independent PHP package templates shared through SysApps Hub."""

from dataclasses import dataclass
import json
from pathlib import Path
import re

from libs.JBLibs.managed_fs import ensure_managed_file, snapshot_managed_path


EXTENSIONS = (
    "apcu", "bcmath", "bz2", "curl", "gd", "igbinary", "imagick", "imap",
    "intl", "ldap", "mbstring", "memcache", "memcached", "mysql", "opcache",
    "pgsql", "pspell", "readline", "redis", "soap", "sqlite3", "tidy", "xdebug",
    "xml", "xmlrpc", "xsl", "zip",
)
CACHE = Path("/etc/jb_sys_apps/php_extension_templates.json")
MAX_BYTES = 64 * 1024
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,62}")


@dataclass(frozen=True)
class ExtensionTemplate:
    name: str
    extensions: tuple[str, ...]

    def __post_init__(self) -> None:
        if not _NAME.fullmatch(self.name):
            raise ValueError("Invalid PHP extension template name.")
        if tuple(sorted(set(self.extensions))) != self.extensions or not set(self.extensions) <= set(EXTENSIONS):
            raise ValueError("Invalid PHP extension template entries.")


@dataclass(frozen=True)
class ExtensionCatalog:
    revision: int = 0
    templates: tuple[ExtensionTemplate, ...] = ()

    def __post_init__(self) -> None:
        names = tuple(item.name for item in self.templates)
        if type(self.revision) is not int or self.revision < 0:
            raise ValueError("Invalid PHP extension catalog revision.")
        if len(names) > 128 or tuple(sorted(set(names))) != names:
            raise ValueError("Invalid PHP extension template catalog.")


def decode_catalog(data: bytes | str) -> ExtensionCatalog:
    raw = json.loads(data)
    if not isinstance(raw, dict) or set(raw) != {"format", "revision", "templates"} or raw["format"] != 1:
        raise ValueError("Unsupported PHP extension catalog format.")
    if not isinstance(raw["templates"], list):
        raise ValueError("Invalid PHP extension template list.")
    templates: list[ExtensionTemplate] = []
    for row in raw["templates"]:
        if (not isinstance(row, dict) or set(row) != {"name", "extensions"}
                or not isinstance(row["name"], str) or not isinstance(row["extensions"], list)
                or any(not isinstance(value, str) for value in row["extensions"])):
            raise ValueError("Invalid PHP extension template.")
        templates.append(ExtensionTemplate(row["name"], tuple(row["extensions"])))
    return ExtensionCatalog(raw["revision"], tuple(templates))


def encode_catalog(catalog: ExtensionCatalog) -> str:
    return json.dumps({
        "format": 1,
        "revision": catalog.revision,
        "templates": [{"name": t.name, "extensions": t.extensions} for t in catalog.templates],
    }, separators=(",", ":"), ensure_ascii=True)


def load_catalog(path: Path = CACHE) -> ExtensionCatalog:
    existing = snapshot_managed_path(path, max_file_bytes=MAX_BYTES)
    if existing.kind == "missing":
        return ExtensionCatalog()
    if existing.kind != "file":
        raise ValueError("PHP extension cache must be a regular file.")
    return decode_catalog(existing.data)


def cache_catalog(catalog: ExtensionCatalog, path: Path = CACHE) -> None:
    previous = load_catalog(path)
    if catalog.revision < previous.revision or (catalog.revision == previous.revision and catalog != previous):
        raise ValueError("Stale or inconsistent PHP extension catalog.")
    if catalog != previous:
        ensure_managed_file(path, encode_catalog(catalog).encode("ascii"), mode=0o600, max_file_bytes=MAX_BYTES)
