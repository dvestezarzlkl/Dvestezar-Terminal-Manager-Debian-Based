"""Deliver a validated PHP template catalog to the local cache."""

from libs.app.hub.models import PHP_HUB_SCHEMA_VERSION, HubContext, HubPhpCatalogStatus, HubProviderSnapshot, HubRemoteUpdate
from libs.app.php_manager.extension_templates import ExtensionCatalog, cache_catalog, load_catalog


HUB_PROVIDER_KEY = "php_extension_templates"
MIN_SCHEMA_VERSION = PHP_HUB_SCHEMA_VERSION


def hub_collect(context: HubContext) -> HubProviderSnapshot:
    del context
    return HubProviderSnapshot(
        HUB_PROVIDER_KEY, HUB_PROVIDER_KEY, (HubPhpCatalogStatus(load_catalog().revision),),
        min_schema_version=MIN_SCHEMA_VERSION,
    )


def hub_apply_remote(updates: tuple[HubRemoteUpdate, ...]) -> None:
    if len(updates) != 1 or not isinstance(updates[0], ExtensionCatalog):
        raise ValueError("PHP extension provider expects one catalog.")
    cache_catalog(updates[0])
