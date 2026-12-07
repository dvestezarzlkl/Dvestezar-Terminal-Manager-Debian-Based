"""Pull centrally shared named IP/CIDR lists into the local SysApps cache."""
from __future__ import annotations

from libs.app.hub.models import (
    HubContext,
    HubNetworkListsStatus,
    HubProviderSnapshot,
)
from libs.app.hub.models import HubNetworkList
from libs.app.network_lists import load as load_network_lists
from libs.app.network_lists_sync import (
    apply_hub_update,
    is_untracked_local_state,
    load_state,
    local_hash,
)


HUB_PROVIDER_KEY = "network_lists"


def hub_collect(context: HubContext) -> HubProviderSnapshot:
    del context
    state = load_state()
    config = load_network_lists()
    status = HubNetworkListsStatus(
        local_hash=local_hash(config),
        hub_revision=state.hub_revision,
        hub_hash=state.hub_hash,
        dirty=state.dirty,
        untracked=is_untracked_local_state(state, config),
        last_error=state.last_error,
        lists=tuple(
            HubNetworkList(name, tuple(values))
            for name, values in config.lists.items()
        ),
    )
    return HubProviderSnapshot(
        source_key=HUB_PROVIDER_KEY,
        dataset="network_lists",
        items=(status,),
        min_schema_version=13,
    )


def hub_apply_remote(updates) -> None:
    if len(updates) != 1:
        raise ValueError("Network-list provider expects exactly one update.")
    apply_hub_update(updates[0])
