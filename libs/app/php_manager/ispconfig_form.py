"""Additional PHP Versions proposals for one observed installation."""

from configparser import ConfigParser, Error as IniError
from dataclasses import asdict, dataclass, replace
from pathlib import Path
import re
import socket
import subprocess
from uuid import NAMESPACE_URL, uuid5

from libs.JBLibs.managed_fs import ManagedFsError, snapshot_managed_path

from .installation_usage import InstallationUsage
from .ispconfig_addon import extension_installed
from .managed_jailkit import JAILKIT as _JAILKIT, section_name
from .ispconfig_registration import _field_matches, _ispconfig_client, _local_server_id, _read_ispconfig


_FORM_FILE = Path("/usr/local/ispconfig/interface/web/admin/form/server_php.tform.php")
_MACHINE_ID = Path("/etc/machine-id")


@dataclass(frozen=True)
class PanelChoice:
    id: int
    name: str


@dataclass(frozen=True)
class RegistrationFields:
    name: str
    active: str
    server_id: int | None
    client_id: int | None
    sortprio: int | None
    php_fastcgi_binary: str | None
    php_fastcgi_ini_dir: str | None
    php_fpm_init_script: str | None
    php_fpm_ini_dir: str | None
    php_fpm_pool_dir: str | None
    php_fpm_socket_dir: str | None
    php_cli_binary: str | None
    php_jk_section: str | None


@dataclass(frozen=True)
class RegistrationForm:
    """A proposal and exact observed match, with no mutation implied by a match."""

    host: str
    instance: str | None
    record_id: int | None
    server: PanelChoice | None
    clients: tuple[PanelChoice, ...]
    jailkit_sections: tuple[str, ...]
    fields: RegistrationFields
    state: str
    web_count: int | None
    differences: tuple[str, ...]

    def with_choices(self, client: int | None, priority: int | None, jailkit: str | None) -> "RegistrationForm":
        if client is not None and client not in {row.id for row in self.clients}:
            raise ValueError("ispconfig_client_not_observed")
        if priority is not None and not 0 <= priority <= 2_147_483_647:
            raise ValueError("ispconfig_sort_priority_invalid")
        if jailkit is not None and jailkit not in self.jailkit_sections:
            raise ValueError("jailkit_section_not_verified")
        return replace(self, fields=replace(self.fields, client_id=client, sortprio=priority, php_jk_section=jailkit))

    def export(self) -> dict[str, object]:
        return {
            "identity": {"host": self.host, "instance_uuid": self.instance, "server_php_id": self.record_id},
            "form": asdict(self.fields),
            "registration": self.state,
            "web_count": self.web_count,
            "differences": list(self.differences),
            "registration_action": "local_review" if self.instance and extension_installed() else "panel_only",
        }


def _panel(record_id: int | None) -> tuple[PanelChoice | None, tuple[PanelChoice, ...], list[str] | None]:
    try:
        server_id = _local_server_id()
        client = _ispconfig_client()
        rows = _read_ispconfig(client, (
            "SELECT server_id, server_name FROM server WHERE mirror_server_id=0 AND web_server=1 "
            f"AND server_id={server_id} LIMIT 1"
        ))
        if len(rows) != 1 or len(rows[0]) != 2 or not rows[0][1].isprintable():
            return None, (), None
        server = PanelChoice(server_id, rows[0][1])
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError):
        return None, (), None
    try:
        rows = _read_ispconfig(client, "SELECT client_id, username FROM client ORDER BY client_id LIMIT 100")
        clients = (PanelChoice(0, ""), *(PanelChoice(int(row[0]), row[1])
                    for row in rows if len(row) == 2 and row[1].isprintable() and int(row[0]) > 0))
    except (OSError, ValueError, subprocess.SubprocessError):
        clients = (PanelChoice(0, ""),)
    try:
        rows = _read_ispconfig(client, (
            "SELECT name, client_id, sortprio, php_jk_section FROM server_php "
            f"WHERE server_id={server_id} AND server_php_id={record_id} LIMIT 1"
        )) if type(record_id) is int and record_id > 0 else []
        observed = rows[0] if len(rows) == 1 and len(rows[0]) == 4 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        observed = None
    return server, clients, observed


def _sort_default() -> int | None:
    try:
        data = snapshot_managed_path(_FORM_FILE, max_file_bytes=128 * 1024).data.decode("utf-8")
        match = re.search(r"'sortprio'\s*=>\s*array\s*\([^)]*?'default'\s*=>\s*'(\d{1,9})'", data, re.S)
        return int(match[1]) if match else None
    except (ManagedFsError, OSError, UnicodeError):
        return None


def _jailkit_sections(cli: str | None) -> tuple[str, ...]:
    """Only offer sections whose configured paths contain the selected CLI endpoint."""
    if cli is None:
        return ()
    try:
        ini = ConfigParser(interpolation=None)
        ini.read_string(snapshot_managed_path(_JAILKIT, max_file_bytes=256 * 1024).data.decode("utf-8"))
        executable = Path(cli)
        physical = executable.resolve()
        matches = []
        for name in ini.sections():
            if not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
                continue
            paths = {Path(value.strip()) for value in ini.get(name, "paths", fallback="").split(",")}
            includes = ini.get(name, "includesections", fallback="").split(",")
            link_section = name + "_links"
            link_dirs = ini.get(link_section, "emptydirs", fallback="").split(",")
            linked_cli = (physical != executable and physical in paths and link_section in includes
                          and str(executable.parent) in {path.strip() for path in link_dirs})
            if executable in paths or linked_cli:
                matches.append(name)
            elif not name.startswith("phpsys_php") and any(
                path.is_absolute() and executable.is_relative_to(path) for path in paths
            ):
                matches.append(name)
        return tuple(sorted(matches))
    except (ManagedFsError, OSError, IniError, UnicodeError, RuntimeError):
        return ()


def _identity(unit: str | None, cli: str | None) -> str | None:
    if unit is None or cli is None:
        return None
    try:
        machine = snapshot_managed_path(_MACHINE_ID, max_file_bytes=64).data.decode("ascii").strip()
    except (ManagedFsError, OSError, UnicodeError):
        return None
    return str(uuid5(NAMESPACE_URL, f"sysapps:php:{machine}:{unit}:{cli}")) if re.fullmatch(r"[0-9a-f]{32}", machine) else None


def registration_form(usage: InstallationUsage) -> RegistrationForm:
    """Build the same checked proposal for the terminal and YAML export."""
    view = usage.installation
    match = usage.registration
    row = match.observed
    paths = view.fields
    cli = paths.get("php_cli_binary")
    unit = paths.get("php_fpm_init_script")
    cgi = paths.get("php_fastcgi_binary")
    server, clients, observed = _panel(row.record_id if row is not None else None) if (
        usage.ispconfig_state == "confirmed-present"
    ) else (None, (), None)
    sections = _jailkit_sections(cli)
    host = socket.gethostname()
    differences = tuple(key for key, value in paths.items() if row is not None and not _field_matches(row, key, value))
    name = f"sys_app PHP {view.series} {'FPM+CGI' if unit and cgi else 'FPM' if unit else 'CGI' if cgi else 'CLI'}"
    client_id, priority, jailkit = (0 if clients else None), _sort_default(), None
    preferred = section_name(view.series)
    if view.managed and preferred in sections:
        jailkit = preferred
    if observed is not None:
        if observed[0].isprintable():
            name = observed[0]
        client_id = int(observed[1]) if observed[1].isdigit() else None
        priority = int(observed[2]) if observed[2].isdigit() else None
        if observed[3] in sections:
            jailkit = observed[3]
        elif observed[3] or jailkit:
            differences += ("php_jk_section",)
    fields = RegistrationFields(
        name, "y" if row is None or row.active else "n",
        server.id if server else None, client_id, priority,
        cgi, paths.get("php_fastcgi_ini_dir"), unit, paths.get("php_fpm_ini_dir"),
        paths.get("php_fpm_pool_dir"), paths.get("php_fpm_socket_dir"), cli, jailkit,
    )
    return RegistrationForm(
        host, _identity(unit, cli) if view.managed else None,
        row.record_id if match.state == "registered" and row is not None else None, server, clients, sections,
        fields, match.state, usage.ispconfig_webs, differences,
    )
