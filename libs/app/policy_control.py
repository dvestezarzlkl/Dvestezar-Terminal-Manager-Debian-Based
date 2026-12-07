"""Shared local policy revision, decision and semantic-diff helpers.

This module is intentionally policy-agnostic. It does not apply firewall, SSH,
network or other runtime configuration. Individual managers validate and apply
their own policies; this layer only persists local operator decisions and builds
bounded human-readable diffs.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from difflib import SequenceMatcher
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Iterable, Sequence

from libs.JBLibs.helper import getConfigPath
from libs.app import g_def as defs


DECISIONS_NAME = "policy_decisions.json"
DECISIONS_VERSION = 1
_POLICY_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_REASON = 512


class PolicyControlError(ValueError):
    pass


@dataclass(frozen=True)
class PolicyDecision:
    policy_key: str
    policy_hash: str
    policy_revision: int
    status: str
    reason: str
    decided_at: str

    def matches(self, policy_hash: str, policy_revision: int) -> bool:
        return (
            self.policy_hash == policy_hash
            and self.policy_revision == int(policy_revision)
        )


@dataclass(frozen=True)
class PolicyDiffEntry:
    operation: str
    value: str

    @property
    def marker(self) -> str:
        return "+" if self.operation == "add" else "-"


@dataclass(frozen=True)
class PolicyDiff:
    entries: tuple[PolicyDiffEntry, ...]
    total_changes: int
    truncated: bool = False


def decisions_path(*, create_dir: bool = False) -> Path:
    return getConfigPath(
        configName=DECISIONS_NAME,
        appName=defs.APP_NAME,
        fromEtc=defs.CONFIG_ETC,
        createIfNotExist=create_dir,
    )


def _validate_key(policy_key: str) -> str:
    value = str(policy_key or "").strip()
    if not _POLICY_KEY_RE.fullmatch(value):
        raise PolicyControlError("Invalid policy key.")
    return value


def _validate_ref(policy_hash: str, policy_revision: int) -> tuple[str, int]:
    digest = str(policy_hash or "").strip().lower()
    if not _HASH_RE.fullmatch(digest):
        raise PolicyControlError("Invalid policy hash.")
    if isinstance(policy_revision, bool):
        raise PolicyControlError("Invalid policy revision.")
    revision = int(policy_revision)
    if revision < 0:
        raise PolicyControlError("Invalid policy revision.")
    return digest, revision


def _read_payload(path: Path) -> dict:
    if not path.exists():
        return {"version": DECISIONS_VERSION, "decisions": {}}
    if path.is_symlink() or not path.is_file():
        raise PolicyControlError(f"Unsafe policy-decision path: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PolicyControlError("Cannot read policy decisions.") from exc
    if not isinstance(raw, dict) or raw.get("version") != DECISIONS_VERSION:
        raise PolicyControlError("Unsupported policy-decision configuration.")
    decisions = raw.get("decisions")
    if not isinstance(decisions, dict):
        raise PolicyControlError("Invalid policy-decision configuration.")
    return raw


def _write_payload(path: Path, payload: dict) -> Path:
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise PolicyControlError(f"Unsafe policy-decision path: {path}")
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise PolicyControlError(f"Unsafe policy-decision directory: {path.parent}")
    serialized = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + ".",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    finally:
        if tmp.exists():
            tmp.unlink()
    return path


def load_policy_decision(
    policy_key: str,
    *,
    path: Path | None = None,
) -> PolicyDecision | None:
    key = _validate_key(policy_key)
    target = path or decisions_path(create_dir=False)
    raw = _read_payload(target).get("decisions", {}).get(key)
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise PolicyControlError("Invalid policy decision.")
    try:
        digest, revision = _validate_ref(
            str(raw.get("policy_hash") or ""),
            raw.get("policy_revision", 0),
        )
        status = str(raw.get("status") or "")
        reason = str(raw.get("reason") or "")
        decided_at = str(raw.get("decided_at") or "")
    except (TypeError, ValueError) as exc:
        raise PolicyControlError("Invalid policy decision.") from exc
    if status != "rejected":
        raise PolicyControlError("Unsupported policy decision status.")
    if not reason or len(reason) > _MAX_REASON:
        raise PolicyControlError("Invalid policy decision reason.")
    try:
        datetime.fromisoformat(decided_at)
    except ValueError as exc:
        raise PolicyControlError("Invalid policy decision timestamp.") from exc
    return PolicyDecision(key, digest, revision, status, reason, decided_at)


def record_policy_rejection(
    policy_key: str,
    policy_hash: str,
    policy_revision: int,
    reason: str,
    *,
    path: Path | None = None,
    decided_at: datetime | None = None,
) -> PolicyDecision:
    key = _validate_key(policy_key)
    digest, revision = _validate_ref(policy_hash, policy_revision)
    text = str(reason or "").strip()
    if not text:
        raise PolicyControlError("Reject reason must not be empty.")
    if len(text) > _MAX_REASON:
        raise PolicyControlError("Reject reason is too long.")
    stamp = (decided_at or datetime.now().astimezone()).isoformat()

    target = path or decisions_path(create_dir=True)
    payload = _read_payload(target)
    decisions = dict(payload.get("decisions") or {})
    decisions[key] = {
        "policy_hash": digest,
        "policy_revision": revision,
        "status": "rejected",
        "reason": text,
        "decided_at": stamp,
    }
    _write_payload(
        target,
        {"version": DECISIONS_VERSION, "decisions": decisions},
    )
    return PolicyDecision(key, digest, revision, "rejected", text, stamp)


def clear_policy_decision(
    policy_key: str,
    *,
    path: Path | None = None,
) -> bool:
    key = _validate_key(policy_key)
    target = path or decisions_path(create_dir=False)
    payload = _read_payload(target)
    decisions = dict(payload.get("decisions") or {})
    if key not in decisions:
        return False
    del decisions[key]
    _write_payload(
        target,
        {"version": DECISIONS_VERSION, "decisions": decisions},
    )
    return True


def sequence_diff(
    before: Sequence[str] | Iterable[str],
    after: Sequence[str] | Iterable[str],
    *,
    max_entries: int = 200,
) -> PolicyDiff:
    if isinstance(max_entries, bool) or int(max_entries) < 1:
        raise PolicyControlError("max_entries must be a positive integer.")
    old = tuple(str(item) for item in before)
    new = tuple(str(item) for item in after)
    matcher = SequenceMatcher(a=old, b=new, autojunk=False)

    entries: list[PolicyDiffEntry] = []
    total = 0

    def append(operation: str, values: Sequence[str]) -> None:
        nonlocal total
        for value in values:
            total += 1
            if len(entries) < int(max_entries):
                entries.append(PolicyDiffEntry(operation, value))

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        if tag in {"delete", "replace"}:
            append("remove", old[i1:i2])
        if tag in {"insert", "replace"}:
            append("add", new[j1:j2])

    return PolicyDiff(
        tuple(entries),
        total_changes=total,
        truncated=total > len(entries),
    )
