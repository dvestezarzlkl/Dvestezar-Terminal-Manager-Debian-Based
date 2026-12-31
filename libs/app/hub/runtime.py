from __future__ import annotations

from datetime import datetime
import re
from time import perf_counter
from typing import Callable, Optional

from libs.JBLibs.helper import getLogger
from libs.app.service_host import configured_service_host
from libs.app.runtime_lock import touch_runtime_operation, tracked_operation
from libs.app.php_manager.extension_templates import ExtensionCatalog, ExtensionTemplate, cache_catalog

from .core_provider import collect_host_snapshot
from .database import HubDatabase
from .models import (
    OPENVPN_HUB_SCHEMA_VERSION,
    PHP_HUB_SCHEMA_VERSION,
    HubOpenVpnObservation,
    HubContext,
    HubPhpHostInventory,
    HubProviderApplier,
    HubProviderCollector,
    HubProviderRegistration,
    HubProviderSyncResult,
    HubSshSecurityAccountRecord,
    HubState,
    HubStatus,
    HubSyncReport,
)
from .settings import HubSettings
from .sync_policy import effective_sync_mode
from .sync_lock import HubSyncBusy, hub_sync_lock


log = getLogger(__name__)
_PROVIDER_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


class PhpCatalogCacheError(RuntimeError):
    """The Hub saved a catalog revision that the local cache could not accept."""

    def __init__(self, revision: int, message: str) -> None:
        super().__init__(message)
        self.revision = revision


class HubRuntime:
    def __init__(self) -> None:
        self._providers: dict[str, HubProviderRegistration] = {}
        self.status = HubStatus(HubState.DISABLED, "disabled")
        self.last_sync_at: Optional[datetime] = None

    def clear_providers(self) -> None:
        self._providers.clear()

    def register_provider(
        self,
        key: str,
        collector: HubProviderCollector,
        applier: HubProviderApplier | None = None,
        *,
        min_schema_version: int = 1,
    ) -> None:
        key = str(key or "").strip()
        if not _PROVIDER_KEY_RE.fullmatch(key) or not callable(collector):
            raise ValueError("Invalid SysApps Hub provider registration.")
        if applier is not None and not callable(applier):
            raise ValueError("Invalid SysApps Hub provider applier.")
        if type(min_schema_version) is not int or min_schema_version < 1:
            raise ValueError("Invalid SysApps Hub provider schema requirement.")
        registration = HubProviderRegistration(collector, applier, min_schema_version)
        current = self._providers.get(key)
        if current is not None and current != registration:
            raise ValueError(f"Duplicate SysApps Hub provider key: {key}")
        self._providers[key] = registration

    def has_provider(self, key: str) -> bool:
        return key in self._providers

    def refresh_status(self) -> HubStatus:
        settings = HubSettings.from_cfg()
        if settings.enabled and not configured_service_host():
            self.status = HubStatus(
                HubState.NOT_CONFIGURED,
                "Service host / FQDN is not configured.",
                datetime.now().astimezone(),
            )
            return self.status
        try:
            self.status = HubDatabase(settings).check_status()
        except Exception as exc:
            safe_error = settings.redact_error(exc)
            log.warning("SysApps Hub status check failed: %s", safe_error)
            self.status = HubStatus(
                HubState.ERROR,
                safe_error,
                datetime.now().astimezone(),
            )
        return self.status

    def optional_schema_upgrade_available(self) -> bool:
        status = self.status
        return (
            status.state is HubState.READY
            and status.schema_version > 0
            and status.latest_schema_version > status.schema_version
        )

    def status_text(self) -> str:
        state = self.status.state
        labels = {
            HubState.DISABLED: "DISABLED",
            HubState.NOT_CONFIGURED: "NOT CONFIGURED",
            HubState.OFFLINE: "OFFLINE",
            HubState.DATABASE_MISSING: "DATABASE MISSING",
            HubState.SCHEMA_MISSING: "SCHEMA MISSING",
            HubState.SCHEMA_OUTDATED: "SCHEMA OUTDATED",
            HubState.READY: "READY",
            HubState.ERROR: "ERROR",
        }
        label = labels.get(state, state.value.upper())
        if state is HubState.READY:
            details: list[str] = []
            if self.last_sync_at is not None:
                details.append(
                    f"sync {self.last_sync_at.strftime('%Y-%m-%d %H:%M:%S')}"
                )
            if self.optional_schema_upgrade_available():
                details.append(
                    "optional schema upgrade available: "
                    f"{self.status.schema_version} -> "
                    f"{self.status.latest_schema_version}"
                )
            if details:
                return f"{label}, " + "; ".join(details)
            return f"{label}: ready"
        return f"{label}: {self.status.message}" if self.status.message else label

    def initialize_schema(self) -> tuple[bool, str]:
        settings = HubSettings.from_cfg()
        try:
            version = HubDatabase(settings).initialize_or_upgrade_schema()
            self.refresh_status()
            return True, f"SysApps Hub schema is ready at version {version}."
        except Exception as exc:
            safe_error = settings.redact_error(exc)
            log.error("SysApps Hub schema initialization failed: %s", safe_error)
            self.refresh_status()
            return False, safe_error

    def _ready_database(self) -> tuple[HubSettings, HubDatabase]:
        settings = HubSettings.from_cfg()
        if not configured_service_host():
            self.status = HubStatus(
                HubState.NOT_CONFIGURED,
                "Service host / FQDN is not configured.",
                datetime.now().astimezone(),
            )
            raise RuntimeError(self.status_text())
        status = HubDatabase(settings).check_status()
        self.status = status
        if not status.ready:
            raise RuntimeError(self.status_text())
        return settings, HubDatabase(settings)

    def list_ssh_security_accounts(
        self,
        risk: str = "",
    ) -> tuple[HubSshSecurityAccountRecord, ...]:
        """Return the sanitized cross-host SSH administrator inventory."""
        settings, database = self._ready_database()
        if self.status.schema_version < 11:
            raise RuntimeError("SSH security inventory requires Hub schema 11.")
        try:
            return database.list_ssh_security_accounts(risk)
        except Exception as exc:
            safe_error = settings.redact_error(exc)
            log.warning("SysApps Hub SSH security inventory failed: %s", safe_error)
            raise RuntimeError(safe_error) from exc

    def _sync_registration(
        self,
        database: HubDatabase,
        machine_id: str,
        key: str,
        registration: HubProviderRegistration,
    ) -> int:
        if registration.min_schema_version > self.status.schema_version:
            log.info("SysApps Hub provider %s skipped: schema %d required, current %d",
                     key, registration.min_schema_version, self.status.schema_version)
            return 0
        provider_started = perf_counter()
        collect_started = perf_counter()
        log.info("SysApps Hub provider %s collection: start", key)
        snapshot = registration.collector(
            HubContext(
                generated_at=datetime.now().astimezone(),
                machine_id=machine_id,
            )
        )
        touch_runtime_operation()
        log.info(
            "SysApps Hub provider %s collection: done in %.3fs (%d item(s))",
            key,
            perf_counter() - collect_started,
            len(snapshot.items),
        )
        if snapshot.source_key != key:
            raise ValueError(
                f"Provider {key} returned source key {snapshot.source_key}."
            )
        if snapshot.min_schema_version > self.status.schema_version:
            log.info(
                "SysApps Hub provider %s skipped: schema %d required, current %d",
                key, snapshot.min_schema_version, self.status.schema_version,
            )
            return 0
        sync_started = perf_counter()
        log.info("SysApps Hub provider %s database sync: start", key)
        result = database.sync_provider(machine_id, snapshot)
        touch_runtime_operation()
        log.info(
            "SysApps Hub provider %s database sync: done in %.3fs",
            key,
            perf_counter() - sync_started,
        )
        if isinstance(result, int):
            result = HubProviderSyncResult(result)
        if not isinstance(result, HubProviderSyncResult):
            raise TypeError(f"Provider {key} returned an invalid sync result.")
        if result.remote_updates:
            if registration.applier is None:
                raise RuntimeError(
                    f"Provider {key} received remote updates but has no local applier."
                )
            apply_started = perf_counter()
            log.info("SysApps Hub provider %s remote apply: start", key)
            registration.applier(result.remote_updates)
            database.ack_remote_updates(
                machine_id,
                snapshot,
                result.remote_updates,
            )
            touch_runtime_operation()
            log.info(
                "SysApps Hub provider %s remote apply/cache + ack: done in %.3fs",
                key,
                perf_counter() - apply_started,
            )
        log.info(
            "SysApps Hub provider %s: done in %.3fs (%d item(s))",
            key,
            perf_counter() - provider_started,
            result.item_count,
        )
        return result.item_count

    @tracked_operation("hub.sync")
    def sync_all_locked(
        self,
        progress: Callable[[int, int, str], None] | None = None,
    ) -> HubSyncReport:
        """Serialize periodic, startup, and manual collection on this host."""
        try:
            with hub_sync_lock():
                return self.sync_all(progress)
        except (HubSyncBusy, OSError) as exc:
            return HubSyncReport(error=str(exc))

    def sync_all(
        self,
        progress: Callable[[int, int, str], None] | None = None,
    ) -> HubSyncReport:
        report = HubSyncReport()
        settings = HubSettings.from_cfg()
        started = perf_counter()
        providers = sorted(self._providers.items())
        total_steps = len(providers) + 2

        def emit_progress(step: int, label: str) -> None:
            if progress is not None:
                progress(step, total_steps, label)

        log.info(
            "SysApps Hub synchronization: start (%d provider(s))",
            len(providers),
        )
        try:
            emit_progress(1, "core inventory")
            phase_started = perf_counter()
            log.info("SysApps Hub database readiness check: start")
            _, database = self._ready_database()
            log.info(
                "SysApps Hub database readiness check: done in %.3fs",
                perf_counter() - phase_started,
            )

            phase_started = perf_counter()
            log.info("SysApps Hub core inventory collection: start")
            host = collect_host_snapshot()
            log.info(
                "SysApps Hub core inventory collection: done in %.3fs",
                perf_counter() - phase_started,
            )

            phase_started = perf_counter()
            log.info("SysApps Hub core database sync: start")
            database.sync_core(host)
            touch_runtime_operation()
            log.info(
                "SysApps Hub core database sync: done in %.3fs",
                perf_counter() - phase_started,
            )
            report.core_synced = True
        except Exception as exc:
            report.error = settings.redact_error(exc)
            log.error(
                "SysApps Hub core synchronization failed after %.3fs: %s",
                perf_counter() - started,
                report.error,
            )
            return report

        from libs.app.scheduler_outcome import acknowledge, pending as pending_update_outcomes

        try:
            for outcome in pending_update_outcomes():
                database.record_update_outcome(host.machine_id, outcome)
                acknowledge(outcome)
        except Exception:
            # Delivery is independent of provider results. Keep the queue on
            # any transport error and never log connector or payload contents.
            report.warnings.append("Scheduler update outcome delivery deferred.")
            log.warning("scheduler update outcome deferred reason=delivery")

        for step, (key, registration) in enumerate(providers, start=2):
            emit_progress(step, key.replace("_", " "))
            try:
                report.provider_counts[key] = self._sync_registration(
                    database,
                    host.machine_id,
                    key,
                    registration,
                )
                touch_runtime_operation()
            except Exception as exc:
                warning = f"Provider {key}: {exc}"
                report.warnings.append(warning)
                log.warning("SysApps Hub %s", warning, exc_info=True)
                database.record_source_error(host.machine_id, key, str(exc))

        self.last_sync_at = datetime.now().astimezone()
        emit_progress(total_steps, "finalization")
        phase_started = perf_counter()
        log.info("SysApps Hub final status refresh: start")
        self.refresh_status()
        log.info(
            "SysApps Hub final status refresh: done in %.3fs",
            perf_counter() - phase_started,
        )
        log.info(
            "SysApps Hub synchronization: done in %.3fs (providers=%d, warnings=%d)",
            perf_counter() - started,
            len(report.provider_counts),
            len(report.warnings),
        )
        return report

    def sync_core_best_effort(self) -> None:
        """Refresh host metadata after an explicit local timer mode change.

        Local operation never fails because the central DB is unavailable.
        """
        settings = HubSettings.from_cfg()
        if not settings.enabled:
            return
        try:
            with hub_sync_lock():
                _, database = self._ready_database()
                database.sync_core(collect_host_snapshot())
                self.last_sync_at = datetime.now().astimezone()
                self.refresh_status()
        except Exception as exc:
            log.warning(
                "SysApps Hub best-effort host metadata refresh skipped: %s",
                settings.redact_error(exc),
            )

    def sync_provider(self, key: str) -> tuple[bool, str]:
        settings = HubSettings.from_cfg()
        registration = self._providers.get(key)
        if registration is None:
            return False, f"SysApps Hub provider is not registered: {key}"
        try:
            _, database = self._ready_database()
            host = collect_host_snapshot()
            database.sync_core(host)
            count = self._sync_registration(
                database,
                host.machine_id,
                key,
                registration,
            )
            self.last_sync_at = datetime.now().astimezone()
            self.refresh_status()
            return True, f"Synchronized {count} item(s) from {key}."
        except Exception as exc:
            safe_error = settings.redact_error(exc)
            log.warning(
                "SysApps Hub provider synchronization failed for %s: %s",
                key,
                safe_error,
            )
            return False, safe_error

    def sync_provider_locked(self, key: str) -> tuple[bool, str]:
        try:
            with hub_sync_lock():
                return self.sync_provider(key)
        except (HubSyncBusy, OSError) as exc:
            return False, str(exc)

    def sync_provider_best_effort(self, key: str) -> None:
        settings = HubSettings.from_cfg()
        if not settings.enabled:
            return
        ok, error = self.sync_provider_locked(key)
        if not ok:
            log.warning("Best-effort SysApps Hub sync skipped/failed for %s: %s", key, error)

    def list_openvpn_inventory(self) -> tuple[HubOpenVpnObservation, ...]:
        _, database = self._ready_database()
        if self.status.schema_version < OPENVPN_HUB_SCHEMA_VERSION:
            raise ValueError("OpenVPN inventory requires Hub schema 018.")
        return database.list_openvpn_inventory()

    def list_php_inventory(self) -> tuple[HubPhpHostInventory, ...]:
        _, database = self._ready_database()
        if self.status.schema_version < PHP_HUB_SCHEMA_VERSION:
            raise ValueError("PHP inventory requires Hub schema 017.")
        return database.list_php_inventory()

    def sync_php_templates(self) -> tuple[bool, str]:
        try:
            with hub_sync_lock():
                _, database = self._ready_database()
                if self.status.schema_version < PHP_HUB_SCHEMA_VERSION:
                    return False, "PHP templates require Hub schema 017."
                key = "php_extension_templates"
                registration = self._providers.get(key)
                if registration is None:
                    return False, "PHP extension template provider is unavailable."
                host = collect_host_snapshot()
                database.sync_core(host)
                self._sync_registration(database, host.machine_id, key, registration)
                return True, ""
        except Exception as exc:
            return False, HubSettings.from_cfg().redact_error(exc)

    def publish_php_extension_template(
        self, template: ExtensionTemplate, *, expected_revision: int,
        previous_name: str | None = None, create_only: bool = False,
    ) -> ExtensionCatalog:
        with hub_sync_lock():
            settings, database = self._ready_database()
            if self.status.schema_version < PHP_HUB_SCHEMA_VERSION:
                raise ValueError("PHP templates require Hub schema 017.")
            host = collect_host_snapshot()
            try:
                database.sync_core(host)
                catalog = database.publish_php_extension_template(
                    template, expected_revision=expected_revision, machine_id=host.machine_id,
                    previous_name=previous_name, create_only=create_only,
                )
            except Exception as exc:
                raise RuntimeError(settings.redact_error(exc)) from exc
            try:
                cache_catalog(catalog)
            except (OSError, RuntimeError, ValueError) as exc:
                raise PhpCatalogCacheError(catalog.revision, settings.redact_error(exc)) from exc
            return catalog

    @tracked_operation("hub.network-lists.sync")
    def sync_network_lists_now(self) -> tuple[bool, str]:
        """Explicitly reconcile the shared network-list cache with Hub.

        Local unsynchronized edits are pushed with optimistic revision control.
        Otherwise the normal provider path pulls the current central revision.
        This changes only desired/cache data; it never applies SSH or firewall.
        """
        settings = HubSettings.from_cfg()
        try:
            with hub_sync_lock():
                _, database = self._ready_database()
                touch_runtime_operation()
                if self.status.schema_version < 13:
                    return False, "Shared network lists require Hub schema 13."

                host = collect_host_snapshot()
                database.sync_core(host)
                touch_runtime_operation()

                from libs.app.hub.models import HubNetworkList
                from libs.app.network_lists import load as load_network_lists
                from libs.app.network_lists_sync import (
                    is_untracked_local_state,
                    load_state,
                    local_hash,
                    mark_sync_error,
                    mark_synced,
                )

                local = load_network_lists()
                state = load_state()
                central = database.get_shared_network_lists()
                touch_runtime_operation()
                should_publish = state.dirty or is_untracked_local_state(
                    state,
                    local,
                )
                if should_publish:
                    digest = local_hash(local)
                    if central.revision > 0 and digest == central.policy_hash:
                        mark_synced(central)
                        self.last_sync_at = datetime.now().astimezone()
                        self.refresh_status()
                        return True, (
                            f"Adopted existing shared network lists from Hub "
                            f"revision {central.revision}; content was already identical."
                        )
                    if state.hub_revision != central.revision:
                        error = (
                            "Network-list revision conflict: local base "
                            f"{state.hub_revision}, Hub {central.revision}. "
                            "Local changes were preserved; review before retry."
                        )
                        mark_sync_error(error)
                        return False, error
                    update = database.replace_shared_network_lists(
                        expected_revision=state.hub_revision,
                        lists=tuple(
                            HubNetworkList(name, tuple(values))
                            for name, values in local.lists.items()
                        ),
                        updated_by=f"host:{host.machine_id}",
                    )
                    mark_synced(update)
                    touch_runtime_operation()
                    self.last_sync_at = datetime.now().astimezone()
                    self.refresh_status()
                    return True, (
                        f"Published shared network lists as Hub revision "
                        f"{update.revision}."
                    )

                registration = self._providers.get("network_lists")
                if registration is None:
                    return False, "SysApps Hub provider is not registered: network_lists"
                count = self._sync_registration(
                    database,
                    host.machine_id,
                    "network_lists",
                    registration,
                )
                touch_runtime_operation()
                self.last_sync_at = datetime.now().astimezone()
                self.refresh_status()
                return True, f"Synchronized {count} shared network list(s)."
        except (HubSyncBusy, OSError) as exc:
            return False, str(exc)
        except Exception as exc:
            safe_error = settings.redact_error(exc)
            try:
                from libs.app.network_lists_sync import mark_sync_error
                mark_sync_error(safe_error)
            except Exception:
                pass
            log.warning(
                "Shared network-list synchronization failed: %s",
                safe_error,
            )
            return False, safe_error

    def sync_network_lists_best_effort(self) -> None:
        settings = HubSettings.from_cfg()
        if not settings.enabled:
            return
        ok, error = self.sync_network_lists_now()
        if not ok:
            log.warning(
                "Best-effort shared network-list sync skipped/failed: %s",
                error,
            )

    def startup(self) -> HubSyncReport | None:
        status = self.refresh_status()
        settings = HubSettings.from_cfg()
        if not status.ready or effective_sync_mode(settings.auto_sync) != "startup":
            return None
        def print_progress(step: int, total: int, label: str) -> None:
            print(f"SysApps Hub: synchronization {step}/{total} - {label}...")

        report = self.sync_all_locked(print_progress)
        if report.error:
            print(f"SysApps Hub synchronization failed: {report.error}")
        else:
            total = sum(report.provider_counts.values())
            print(f"SysApps Hub synchronized core inventory and {total} provider item(s).")
            for warning in report.warnings:
                print(f"SysApps Hub warning: {warning}")
        return report


hub_runtime = HubRuntime()
