"""Bounded observation of Apache vhosts and explicit PHP FPM Unix handlers."""

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import subprocess
from collections.abc import Callable, Set


_VHOST = re.compile(r"\((/[^():\n]+):(\d+)\)\s*$", re.M)
_INCLUDE = re.compile(r"^\s*\((?:\*|\d+)\)\s+(/[^\n]+)$", re.M)
_MODULE = re.compile(r"^\s*([a-z0-9_]+_module)\s+\((?:static|shared)\)", re.M)
_SECTION = re.compile(r"^<(/?[a-zA-Z]+)(?:\s+(.*?))?\s*>$")
_SOCKET = re.compile(r"(?:proxy:)?unix:(?:/{2})?(/[^\s|\"']+)\|fcgi://", re.I)


@dataclass
class _Handlers:
    sockets: set[str] = field(default_factory=set)
    uncertain: bool = False
    seen: bool = False


@dataclass(frozen=True)
class ApachePhpHandlers:
    """One result per enabled vhost, with None for unresolved handler evidence."""

    vhosts: tuple[frozenset[str] | None, ...]

    def count(self, sockets: Set[str]) -> int | None:
        if not sockets or any(handlers is None for handlers in self.vhosts):
            return None
        return sum(bool(handlers & sockets) for handlers in self.vhosts if handlers is not None)


def _module_active(expression: str, modules: set[str]) -> bool:
    key = expression.strip().strip('"')
    negate = key.startswith("!")
    key = key.removeprefix("!")
    if key.startswith("mod_") and key.endswith(".c"):
        key = key[4:-2] + "_module"
    return (key in modules) != negate


def _configuration(
    path: str, contents: str, modules: set[str],
    global_handlers: _Handlers, vhosts: dict[tuple[str, int], _Handlers],
) -> None:
    stack: list[tuple[str, str, bool]] = []
    handlers = global_handlers
    for number, line in enumerate(contents.splitlines(), 1):
        token = line.strip()
        if not token or token.startswith("#"):
            continue
        section = _SECTION.fullmatch(token)
        if section:
            name, argument = section[1].lower(), section[2] or ""
            if name.startswith("/"):
                if not stack or stack[-1][0] != name[1:]:
                    handlers.uncertain = True
                    continue
                stack.pop()
                if name == "/virtualhost":
                    handlers = global_handlers
            else:
                active = name != "ifmodule" or _module_active(argument, modules)
                stack.append((name, argument, active))
                if name == "virtualhost":
                    # Ignore dormant vhosts without leaking their directives into the global scope.
                    handlers = vhosts.get((path, number), _Handlers())
                    handlers.seen = True
            continue
        if not all(active for _, _, active in stack):
            continue
        parts = token.split(None, 1)
        if len(parts) != 2:
            continue
        name, argument = parts
        directive = name.lower()
        conditional = any(tag in {"if", "elseif", "else", "ifdefine", "ifversion", "macro"}
                          for tag, _, _ in stack)
        if directive in {"include", "includeoptional", "use"} and handlers is not global_handlers:
            handlers.uncertain = True
        if directive == "allowoverride" and any(part.lower() in {"all", "fileinfo"} for part in argument.split()):
            if handlers is not global_handlers:
                handlers.uncertain = True
        if directive not in {"sethandler", "addhandler", "proxypassmatch", "proxypass", "rewriterule"}:
            continue
        endpoint = _SOCKET.search(argument)
        php_context = "php" in argument.lower() or any(
            tag in {"files", "filesmatch"} and "ph" in value.lower() for tag, value, _ in stack
        )
        if conditional and (endpoint or php_context):
            handlers.uncertain = True
        elif endpoint and "proxy_fcgi_module" in modules:
            if directive == "sethandler" or php_context:
                handlers.sockets.add(os.path.realpath(endpoint[1]))
            else:
                handlers.uncertain = True
        elif ("fcgi://" in argument.lower() or "proxy:unix:" in argument.lower()) and php_context:
            handlers.uncertain = True
        elif directive == "rewriterule" and php_context and "[p" in argument.lower():
            handlers.uncertain = True
    if stack:
        global_handlers.uncertain = True


def parse_apache_handlers(
    dump: str, read_config: Callable[[str], str],
) -> ApachePhpHandlers | None:
    """Use Apache's active include/vhost map. Ambiguous FPM routes are unknown."""
    if "VirtualHost configuration:" not in dump:
        return None
    active = {(os.path.realpath(path), int(line)): _Handlers() for path, line in _VHOST.findall(dump)}
    paths = {os.path.realpath(path.strip()) for path in _INCLUDE.findall(dump)}
    if not paths or len(paths) > 512 or any(path not in paths for path, _ in active):
        return None
    global_handlers = _Handlers()
    modules = set(_MODULE.findall(dump))
    if not modules:
        return None
    try:
        for path in sorted(paths):
            _configuration(path, read_config(path), modules, global_handlers, active)
    except (OSError, ValueError):
        return None
    results = []
    for local in active.values():
        sockets = local.sockets | global_handlers.sockets
        uncertain = not local.seen or local.uncertain or global_handlers.uncertain or len(sockets) > 1
        results.append(None if uncertain else frozenset(sockets))
    return ApachePhpHandlers(tuple(results))


def _read_configuration(path: str) -> str:
    with Path(path).open(encoding="utf-8") as file:
        data = file.read(1_048_577)
    if len(data) > 1_048_576:
        raise ValueError("Apache configuration exceeds the read limit")
    return data


def read_apache_handlers() -> ApachePhpHandlers | None:
    """Read enabled Apache configuration without restarting or contacting sites."""
    try:
        result = subprocess.run(
            ["/usr/sbin/apache2ctl", "-t", "-D", "DUMP_VHOSTS", "-D", "DUMP_INCLUDES", "-D", "DUMP_MODULES"],
            env={"PATH": os.defpath, "LC_ALL": "C"}, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, timeout=5, check=True,
        )
        if len(result.stdout) > 262_144:
            return None
        return parse_apache_handlers(result.stdout, _read_configuration)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
