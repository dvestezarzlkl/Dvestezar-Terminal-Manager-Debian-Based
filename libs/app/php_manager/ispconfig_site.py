"""Change one local ISPConfig FPM vhost. The ISPConfig worker owns all vhost and pool writes."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
import json
import os
from pathlib import Path
import re
import secrets
import time

from libs.JBLibs.managed_fs import (
    ManagedFsError, ManagedPathSnapshot, _open_parent, ensure_managed_file, restore_managed_path,
    snapshot_managed_path,
)
from libs.JBLibs.systemdService import c_service
from libs.app.runtime_lock import touch_runtime_operation

from .discovery import discover_php
from .installation_usage import read_installation_usage
from .ispconfig_addon import STATE, extension_installed
from .ispconfig_api import ApiSettings, ISPConfigApiError, _remote, _settings
from .ispconfig_form import registration_form
from .ispconfig_inventory import Website, read_ispconfig_inventory
from .ispconfig_sync import (
    _match, _owner_file, _revision, _state_directory, _verify_fields, locally_owned, submit_approved, verify_owner,
)
from .managed_health import WebProbe, _wait_socket, running_master
from .managed_install import ManagedInstallError, managed_slot_lock
from .managed_inventory import ManagedPhp, read_managed_builds
from .managed_jailkit import section_name


@dataclass(frozen=True)
class SiteState:
    site: Website
    server: int
    user: str
    group: str
    revision: str
    event: int
    marker: str
    done: bool
    failed: bool


@dataclass(frozen=True)
class SiteRuntime:
    build: ManagedPhp
    record_id: int
    host: str
    instance: str
    revision: str


@dataclass(frozen=True)
class SiteChange:
    state: SiteState
    source: SiteRuntime
    target: SiteRuntime
    settings: ApiSettings = field(repr=False)
    rollback: bool = False

    def request(self, marker: str) -> dict[str, object]:
        state, source, target = self.state, self.source, self.target
        return {
            "action": "site", "host": target.host, "instance": target.instance, "server": state.server,
            "series": target.build.series, "record_id": target.record_id, "revision": target.revision,
            "site_id": state.site.id, "domain": state.site.domain, "site_revision": state.revision,
            "source": source.record_id, "source_revision": source.revision,
            "event": state.event, "previous_marker": state.marker, "marker": marker, "rollback": self.rollback,
        }


def _read(settings: ApiSettings, site: Website) -> SiteState:
    row = _remote(settings, "sysapps_php_site", domain_id=site.id)
    if (not isinstance(row, dict) or row.get("domain") != site.domain or row.get("id") != site.id
            or any(type(row.get(k)) is not int or row[k] < (0 if k == "event" else 1)
                   for k in ("server", "id", "record_id", "event"))
            or any(type(row.get(k)) is not bool for k in ("done", "failed"))
            or not all(isinstance(row.get(k), str) and re.fullmatch(pattern, row[k]) for k, pattern in (
                ("user", r"web[1-9][0-9]*"), ("group", r"client[0-9]+"), ("marker", r"(sysapps-[0-9a-f]{32})?")))):
        raise ISPConfigApiError("api_target_unverified")
    return SiteState(replace(site, registration_id=row["record_id"]), row["server"], row["user"], row["group"],
                     _revision(row), row["event"], row["marker"], row["done"], row["failed"])


def _runtimes(state: SiteState, settings: ApiSettings) -> dict[int, SiteRuntime]:
    panel = read_ispconfig_inventory()
    if not panel or panel.server_id != state.server or state.site not in panel.websites:
        raise ISPConfigApiError("api_conflict")
    builds = {b.series: b for b in read_managed_builds()}
    result: dict[int, SiteRuntime] = {}
    for usage in read_installation_usage(discover_php(), panel):
        series = usage.installation.series
        build = builds.get(series)
        if not usage.installation.managed or not build:
            continue
        form = registration_form(usage)
        fields = form.fields
        if (form.state != "registered" or not form.instance or not form.record_id or form.differences
                or fields.active != "y" or fields.server_id != panel.server_id
                or fields.php_cli_binary != str(build.prefix / "bin/php")
                or fields.php_fpm_init_script != build.unit.removesuffix(".service")
                or fields.php_fpm_socket_dir != str(build.socket.parent)
                or fields.php_fpm_pool_dir != str(build.prefix / "etc/php-fpm.d")
                or fields.php_jk_section != section_name(series) or not locally_owned(form, series)):
            continue
        row = _match(form, settings)
        if not row or form.record_id in result:
            raise ISPConfigApiError("api_conflict")
        _verify_fields(form, row, form.record_id)
        revision = _revision(row)
        verify_owner(form, snapshot_managed_path(_owner_file(build), max_file_bytes=1024), revision)
        result[form.record_id] = SiteRuntime(build, form.record_id, form.host, form.instance, revision)
    return result


def _receipt(site: Website) -> ManagedPathSnapshot:
    _state_directory()
    saved = snapshot_managed_path(STATE / f"site-{site.id}.json", max_file_bytes=4096)
    if saved.kind != "missing" and (saved.kind != "file" or saved.uid != 0 or saved.mode != 0o600):
        raise ISPConfigApiError("api_conflict")
    return saved


def _undo_matches(plan: SiteChange, saved: ManagedPathSnapshot) -> bool:
    if saved.kind != "file" or not plan.state.marker:
        return False
    data = json.loads(saved.data)
    if not isinstance(data, dict) or type(data.get("event")) is not int or data["event"] >= plan.state.event:
        return False
    prior = replace(plan.state, event=data["event"], marker=data.get("previous_marker", ""))
    original = SiteChange(prior, plan.target, plan.source, plan.settings)
    return data == original.request(plan.state.marker)


def supports_site(site: Website) -> bool:
    return site.active and site.kind == "vhost" and site.php == "php-fpm" and site.registration_id > 0


def review_site(site: Website) -> tuple[SiteChange, ...]:
    """Offer only active, locally owned PHP installations. Recheck the same inputs under lock on Apply."""
    if not supports_site(site):
        raise ISPConfigApiError("api_site_unsupported")
    if not extension_installed():
        raise ISPConfigApiError("api_extension_missing")
    settings = _settings()
    state = _read(settings, site)
    if state.site != site:
        raise ISPConfigApiError("api_conflict")
    builds = _runtimes(state, settings)
    current = builds.get(site.registration_id)
    if current is None:
        raise ISPConfigApiError("api_foreign")
    saved = _receipt(site)
    choices: list[SiteChange] = []
    for target in builds.values():
        if target != current:
            plan = SiteChange(state, current, target, settings)
            if _undo_matches(plan, saved):
                choices.append(replace(plan, rollback=True))
            elif state.done and not state.failed:
                choices.append(plan)
    if not choices:
        raise ISPConfigApiError("api_site_pending" if not state.done or state.failed else "api_site_no_target")
    return tuple(choices)


@contextmanager
def _probe(state: SiteState) -> Iterator[WebProbe]:
    """Pin the standard document directory, create exclusively and unlink only our own inode."""
    import pwd

    site_uid = pwd.getpwnam(state.user).pw_uid
    name = "sysapps-" + secrets.token_hex(18) + ".php"
    probe = WebProbe.parse(state.site.domain + "/" + name)
    if probe is None or site_uid == 0:
        raise ISPConfigApiError("api_site_unsupported")
    script = (
        "<?php if (($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1' || time() > "
        + str(int(time.time()) + 600) + ") { http_response_code(404); exit; }\n"
        "header('Cache-Control: no-store'); echo json_encode(['version'=>PHP_VERSION,"
        "'sapi'=>PHP_SAPI,'pid'=>getmypid()]);\n"
    ).encode("ascii")
    path = Path("/var/www/clients") / state.group / state.user / "web" / name
    with _open_parent(path) as (directory, leaf):
        info = os.fstat(directory)
        if info.st_uid != site_uid or info.st_mode & 0o022:
            raise ISPConfigApiError("api_site_unsupported")
        fd = os.open(leaf, os.O_CREAT | os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            if os.write(fd, script) != len(script):
                raise ISPConfigApiError("api_site_probe")
            os.fchmod(fd, 0o644)
            yield probe
        finally:
            try:
                if not os.path.samestat(os.stat(leaf, dir_fd=directory, follow_symlinks=False), os.fstat(fd)):
                    raise ISPConfigApiError("api_site_cleanup")
                os.unlink(leaf, dir_fd=directory)
            finally:
                os.close(fd)


def _master(build: ManagedPhp) -> int:
    return running_master(build, c_service(build.unit))


def _check(state: SiteState, runtime: SiteRuntime, probe: WebProbe) -> None:
    import pwd

    build = runtime.build
    _wait_socket(build.socket.parent / (state.user + ".sock"))
    probe.verify_runtime(build.version, _master(build), None, worker_uid=pwd.getpwnam(state.user).pw_uid)


def _ours(plan: SiteChange, state: SiteState, marker: str) -> bool:
    expected = replace(plan.state, site=replace(plan.state.site, registration_id=plan.target.record_id),
                       event=state.event, marker=marker, done=state.done, failed=state.failed)
    return state == expected and state.event > plan.state.event


def _verify(plan: SiteChange, marker: str, probe: WebProbe) -> SiteState:
    """Wait for ISPConfig's normal worker. A DB update alone does not establish a working site."""
    deadline = time.monotonic() + 150
    while True:
        state = _read(plan.settings, plan.state.site)
        if not _ours(plan, state, marker):
            raise ISPConfigApiError("api_conflict")
        if state.failed:
            raise ISPConfigApiError("api_site_worker")
        if state.done:
            touch_runtime_operation()
            # Apache may still be completing a graceful reload after the queue cursor advanced.
            for attempt in range(3):
                try:
                    _check(state, plan.target, probe)
                    break
                except ManagedInstallError:
                    if attempt == 2 or time.monotonic() >= deadline:
                        raise
                    time.sleep(2)
            observed = _runtimes(state, plan.settings)
            if (observed.get(plan.target.record_id) != plan.target
                    or _read(plan.settings, state.site) != state):
                raise ISPConfigApiError("api_conflict")
            return state
        if time.monotonic() >= deadline:
            raise ISPConfigApiError("api_site_timeout")
        time.sleep(3)


def _send(plan: SiteChange, marker: str, probe: WebProbe) -> SiteState:
    reply = submit_approved(plan.settings, plan.request(marker))
    touch_runtime_operation()
    if reply.get("marker") != marker or reply.get("id") != plan.state.site.id:
        raise ISPConfigApiError("api_response_invalid")
    return _verify(plan, marker, probe)


def _marker() -> str:
    return "sysapps-" + secrets.token_hex(16)


def apply_site(plan: SiteChange) -> SiteState:
    """Keep a root-only undo record before the write. Never replay a write after a lost response."""
    with managed_slot_lock(plan.source.build):
        site = plan.state.site
        if plan not in review_site(site):
            raise ISPConfigApiError("api_conflict")
        saved = _receipt(site)
        _master(plan.target.build)
        touch_runtime_operation()
        with _probe(plan.state) as probe:
            if not plan.rollback:
                _check(plan.state, plan.source, probe)
            marker = _marker()
            if not plan.rollback:
                ensure_managed_file(saved.path, json.dumps(plan.request(marker)).encode(), uid=0, gid=0, mode=0o600)
            try:
                verified = _send(plan, marker, probe)
            except (Exception, KeyboardInterrupt) as error:
                try:
                    current = _read(plan.settings, site)
                    if current == plan.state:
                        # Keep the marker if a timed-out request could still commit after this read.
                        if isinstance(error, ISPConfigApiError) and str(error) in (
                            "api_unavailable_or_untrusted", "api_response_invalid", "api_readback",
                        ):
                            raise ISPConfigApiError("api_site_recovery") from error
                        if not plan.rollback:
                            restore_managed_path(saved)
                        raise ISPConfigApiError("api_site_unchanged") from error
                    if not _ours(plan, current, marker):
                        raise ISPConfigApiError("api_site_drift") from error
                    undo = SiteChange(current, plan.target, plan.source, plan.settings, rollback=True)
                    _send(undo, _marker(), probe)
                    restore_managed_path(ManagedPathSnapshot(saved.path, "missing"))
                except ISPConfigApiError as undo_error:
                    if str(undo_error) in ("api_site_unchanged", "api_site_drift"):
                        raise
                    raise ISPConfigApiError("api_site_recovery") from undo_error
                except (Exception, KeyboardInterrupt) as undo_error:
                    raise ISPConfigApiError("api_site_recovery") from undo_error
                raise ISPConfigApiError("api_site_restored") from error
            if plan.rollback:
                restore_managed_path(ManagedPathSnapshot(saved.path, "missing"))
            return verified
