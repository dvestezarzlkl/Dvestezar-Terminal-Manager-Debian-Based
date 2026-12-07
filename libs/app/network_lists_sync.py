"""Local cache metadata and safe Hub synchronization for shared network lists."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import tempfile

from libs.JBLibs.helper import getConfigPath
from libs.app import g_def as defs
from libs.app.hub.models import HubNetworkList, HubNetworkListsUpdate
from libs.app.hub.network_lists_store import network_lists_hash
from libs.app.network_lists import NetworkListError, NetworkLists, load, save


STATE_NAME = "network_lists_hub_state.json"
STATE_VERSION = 1


@dataclass(frozen=True)
class NetworkListsHubState:
    hub_revision: int = 0
    hub_hash: str = ""
    dirty: bool = False
    synced_at: str = ""
    last_error: str = ""


def state_path(*, create_dir: bool = False) -> Path:
    return getConfigPath(
        configName=STATE_NAME,
        appName=defs.APP_NAME,
        fromEtc=defs.CONFIG_ETC,
        createIfNotExist=create_dir,
    )


def local_hash(config: NetworkLists | None = None) -> str:
    current = config or load()
    items = tuple(
        HubNetworkList(name, tuple(values))
        for name, values in current.lists.items()
    )
    return network_lists_hash(items)


def load_state(path: Path | None = None) -> NetworkListsHubState:
    target = path or state_path(create_dir=False)
    if not target.exists():
        return NetworkListsHubState()
    if target.is_symlink() or not target.is_file():
        raise NetworkListError(f"Unsafe network-list Hub state path: {target}")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise NetworkListError("Cannot read network-list Hub state.") from exc
    if not isinstance(raw, dict) or raw.get("version") != STATE_VERSION:
        raise NetworkListError("Unsupported network-list Hub state.")
    revision = raw.get("hub_revision", 0)
    if isinstance(revision, bool) or int(revision) < 0:
        raise NetworkListError("Invalid network-list Hub revision.")
    hub_hash = str(raw.get("hub_hash") or "")
    if hub_hash and (
        len(hub_hash) != 64
        or any(ch not in "0123456789abcdef" for ch in hub_hash)
    ):
        raise NetworkListError("Invalid network-list Hub hash.")
    return NetworkListsHubState(
        hub_revision=int(revision),
        hub_hash=hub_hash,
        dirty=bool(raw.get("dirty", False)),
        synced_at=str(raw.get("synced_at") or ""),
        last_error=str(raw.get("last_error") or "")[:512],
    )


def save_state(
    state: NetworkListsHubState,
    path: Path | None = None,
) -> Path:
    target = path or state_path(create_dir=True)
    if target.exists() and (target.is_symlink() or not target.is_file()):
        raise NetworkListError(f"Unsafe network-list Hub state path: {target}")
    target.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if target.parent.is_symlink() or not target.parent.is_dir():
        raise NetworkListError(f"Unsafe network-list Hub state directory: {target.parent}")
    payload = json.dumps({
        "version": STATE_VERSION,
        "hub_revision": int(state.hub_revision),
        "hub_hash": state.hub_hash,
        "dirty": bool(state.dirty),
        "synced_at": state.synced_at,
        "last_error": state.last_error[:512],
    }, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=target.name + ".",
        suffix=".tmp",
        dir=str(target.parent),
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    finally:
        if tmp.exists():
            tmp.unlink()
    return target


def is_untracked_local_state(
    state: NetworkListsHubState,
    config: NetworkLists,
) -> bool:
    """Treat pre-2.21 local lists as unsynchronized until explicitly reconciled."""
    return bool(config.lists) and (
        state.hub_revision == 0
        and not state.hub_hash
        and not state.synced_at
    )


def mark_dirty(*, error: str = "") -> NetworkListsHubState:
    previous = load_state()
    state = NetworkListsHubState(
        hub_revision=previous.hub_revision,
        hub_hash=previous.hub_hash,
        dirty=True,
        synced_at=previous.synced_at,
        last_error=str(error or "")[:512],
    )
    save_state(state)
    return state


def mark_sync_error(error: str) -> NetworkListsHubState:
    previous = load_state()
    state = NetworkListsHubState(
        hub_revision=previous.hub_revision,
        hub_hash=previous.hub_hash,
        dirty=previous.dirty,
        synced_at=previous.synced_at,
        last_error=str(error or "")[:512],
    )
    save_state(state)
    return state


def mark_synced(update: HubNetworkListsUpdate) -> NetworkListsHubState:
    state = NetworkListsHubState(
        hub_revision=int(update.revision),
        hub_hash=str(update.policy_hash),
        dirty=False,
        synced_at=datetime.now().astimezone().isoformat(),
        last_error="",
    )
    save_state(state)
    return state


def apply_hub_update(update: HubNetworkListsUpdate) -> None:
    if not isinstance(update, HubNetworkListsUpdate):
        raise NetworkListError("Invalid Hub network-list update.")
    expected_hash = network_lists_hash(update.lists)
    if update.policy_hash != expected_hash:
        raise NetworkListError("Hub network-list hash mismatch.")

    current = load()
    current_digest = local_hash(current)
    state = load_state()
    if state.dirty and current_digest != update.policy_hash:
        raise NetworkListError(
            "Local network-list changes are not synchronized; refusing to overwrite them."
        )

    if current_digest != update.policy_hash:
        save(NetworkLists({
            item.name: tuple(item.networks)
            for item in update.lists
        }))
    mark_synced(update)
