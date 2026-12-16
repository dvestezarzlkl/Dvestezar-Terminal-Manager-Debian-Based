"""Read the Hub compatibility contract of an exact fetched release.

No candidate Python, setup script, SQL statement or Git checkout is executed.
The existing updater is responsible for authenticating/fetching the release
tag and checking ancestry. This reader deliberately refuses old releases
without an explicit schema policy instead of guessing compatibility.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess

from .schema import HubSchemaContract, SCHEMA_POLICY_NAME, parse_migration_sources


_RELEASE = "release.json"
_POLICY = "libs/app/hub/" + SCHEMA_POLICY_NAME
_MIGRATIONS = "libs/app/hub/migrations/"
_SHA = re.compile(r"[0-9a-f]{40}")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?")
_MIGRATION_PATH = re.compile(re.escape(_MIGRATIONS) + r"\d{3}_[a-z0-9_]+\.sql")
_MAX_BLOB_SIZE = 512 * 1024
_MAX_MIGRATIONS = 128
_MAX_TOTAL_SIZE = 4 * 1024 * 1024


class ReleaseCompatibilityError(RuntimeError):
    """The target contract cannot be safely inspected or understood."""


def _git(root: Path, *args: str) -> bytes:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            timeout=10,
            env={
                **os.environ,
                "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_NO_LAZY_FETCH": "1",
                "GIT_TERMINAL_PROMPT": "0",
            },
        )
        return result.stdout
    except (OSError, subprocess.SubprocessError) as exc:
        # Never forward Git stderr, URLs or local credentials to a scheduler UI.
        raise ReleaseCompatibilityError("Cannot read exact release Git object.") from exc


def _blob_text(root: Path, blob: str, remaining: int) -> tuple[str, int]:
    size = int(_git(root, "cat-file", "-s", blob).strip())
    if not 0 <= size <= min(_MAX_BLOB_SIZE, remaining):
        raise ReleaseCompatibilityError("Target schema contract exceeds size limits.")
    data = _git(root, "cat-file", "blob", blob)
    if len(data) != size:
        raise ReleaseCompatibilityError("Target Git object size mismatch.")
    # Match Path.read_text's universal-newline semantics in load_migrations.
    return data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n"), size


def read_target_hub_contract(
    root: str | Path, *, sha: str, version: str,
) -> HubSchemaContract:
    """Load schema policy and checksums from the exact immutable target tree."""
    if not _SHA.fullmatch(sha) or not _VERSION.fullmatch(version):
        raise ReleaseCompatibilityError("Invalid target release identity.")
    root = Path(root).resolve()
    try:
        if _git(root, "cat-file", "-t", sha).strip() != b"commit":
            raise ReleaseCompatibilityError("Target SHA is not a commit.")
        listing = _git(
            root, "ls-tree", "-r", "--full-tree", sha, "--",
            _RELEASE, _POLICY, _MIGRATIONS,
        )
        if len(listing) > 65536:
            raise ReleaseCompatibilityError("Target schema tree listing exceeds limit.")
        entries: dict[str, str] = {}
        for line in listing.decode("ascii").splitlines():
            metadata, path = line.split("\t", 1)
            mode, kind, blob = metadata.split()
            if (
                mode != "100644" or kind != "blob" or not _SHA.fullmatch(blob)
                or path in entries
                or (path not in (_RELEASE, _POLICY) and not _MIGRATION_PATH.fullmatch(path))
            ):
                raise ReleaseCompatibilityError("Invalid target schema tree entry.")
            entries[path] = blob
        if _RELEASE not in entries or _POLICY not in entries:
            raise ReleaseCompatibilityError("Target has no explicit Hub schema policy.")
        count = len(entries) - 2
        if not 1 <= count <= _MAX_MIGRATIONS:
            raise ReleaseCompatibilityError("Invalid number of target migrations.")
        files: dict[str, str] = {}
        remaining = _MAX_TOTAL_SIZE
        for path, blob in entries.items():
            value, size = _blob_text(root, blob, remaining)
            files[path] = value
            remaining -= size
        release = json.loads(files[_RELEASE])
        if (
            not isinstance(release, dict)
            or type(release.get("format")) is not int or release["format"] != 1
            or release.get("version") != version
        ):
            raise ReleaseCompatibilityError("Target release metadata does not match tag.")
        migrations = parse_migration_sources({
            path[len(_MIGRATIONS):]: value
            for path, value in files.items() if path.startswith(_MIGRATIONS)
        })
        return HubSchemaContract.from_policy(migrations, files[_POLICY])
    except (ValueError, UnicodeError, TypeError) as exc:
        raise ReleaseCompatibilityError("Target Hub schema contract is invalid.") from exc


def verify_target_hub_compatibility(
    root: str | Path, *, sha: str, version: str,
) -> None:
    """Fail closed before scheduled checkout if the target cannot use Hub.

    Call only after loading runtime configuration and authenticating the
    exact release. No database initialization, migration or writes.
    """
    from .database import HubDatabase
    from .schema import HubSchemaManager
    from .settings import HubSettings

    contract = read_target_hub_contract(root, sha=sha, version=version)
    try:
        settings = HubSettings.from_cfg()
        if not settings.enabled:
            return
        ok, _ = settings.validate(require_enabled=True)
        if not ok:
            raise ReleaseCompatibilityError("Hub configuration is invalid.")
        with HubDatabase(settings).connect() as connection:
            check = HubSchemaManager(settings).check_candidate(connection, contract)
    except ReleaseCompatibilityError:
        raise
    except Exception as exc:
        # Database exceptions can include connection details. Keep status safe.
        raise ReleaseCompatibilityError("Cannot verify current Hub schema.") from exc
    if not check.current:
        reason = check.error or "Required target migrations are not installed."
        raise ReleaseCompatibilityError(f"Target Hub schema is incompatible: {reason}")
