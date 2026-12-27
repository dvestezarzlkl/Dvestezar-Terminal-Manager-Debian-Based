"""Bounded observation of Apache vhosts and explicit PHP FPM Unix handlers."""

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import shlex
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


def _apache_dump() -> str | None:
    try:
        result = subprocess.run(
            ["/usr/sbin/apache2ctl", "-t", "-D", "DUMP_VHOSTS", "-D", "DUMP_INCLUDES", "-D", "DUMP_MODULES"],
            env={"PATH": os.defpath, "LC_ALL": "C"}, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, timeout=5, check=True,
        )
        if len(result.stdout) > 262_144:
            return None
        return result.stdout
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def read_apache_handlers() -> ApachePhpHandlers | None:
    """Read enabled Apache configuration without restarting or contacting sites."""
    dump = _apache_dump()
    return parse_apache_handlers(dump, _read_configuration) if dump is not None else None


def _apache_override_paths(sources: dict[str, str]) -> tuple[set[Path], set[str]]:
    """Find directory overrides that can install a handler or proxy rewrite."""
    directories: set[Path] = set()
    names = {".htaccess"}
    handler_directives = {"sethandler", "addhandler", "rewriterule", "proxypass", "proxypassmatch"}
    for content in sources.values():
        scope: list[tuple[str, str]] = []
        for raw in re.sub(r"\\\r?\n", "", content).splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            section = _SECTION.fullmatch(line)
            if section:
                tag, args = section[1].lower(), section[2] or ""
                if tag.startswith("/"):
                    if scope and scope[-1][0] == tag[1:]:
                        scope.pop()
                else:
                    scope.append((tag, args))
                continue
            parts = line.split(maxsplit=1)
            if len(parts) != 2:
                continue
            directive, arguments = parts
            directive = directive.lower()
            if directive not in {"allowoverride", "allowoverridelist", "accessfilename"}:
                continue
            words = shlex.split(arguments, comments=True)
            if directive == "accessfilename":
                if any(not name or Path(name).name != name or name in {".", ".."} for name in words):
                    raise ValueError("AccessFileName cannot be verified")
                names.update(words)
                continue
            allows = {"all", "fileinfo"} if directive == "allowoverride" else handler_directives | {"all"}
            if not allows.intersection(word.lower() for word in words):
                continue
            directory = next(((tag, args) for tag, args in reversed(scope)
                              if tag in {"directory", "directorymatch"}), None)
            if directory is None or directory[0] != "directory":
                raise ValueError("Apache override scope cannot be verified")
            values = shlex.split(directory[1])
            if len(values) != 1 or any(ch in values[0] for ch in "*?[]$"):
                raise ValueError("Apache override path cannot be verified")
            path = Path(values[0]).resolve()
            if not Path(values[0]).is_absolute() or path == Path("/"):
                raise ValueError("Apache override path cannot be verified")
            directories.add(path)
    return directories, names


def _apache_override_files(directories: set[Path], names: set[str]) -> dict[str, str]:
    files: dict[str, str] = {}
    seen: set[Path] = set()
    pending = list(sorted(directories))
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        seen.add(path)
        if len(seen) > 20_000 or len(files) > 4096:
            raise ValueError("Apache override inspection limit exceeded")
        if not path.exists():
            continue
        with os.scandir(path) as entries:
            for entry in entries:
                if entry.name in names:
                    if not entry.is_file():
                        raise ValueError("Apache override file is not a regular file")
                    files[entry.path] = _read_configuration(entry.path)
                elif entry.is_dir():
                    pending.append(Path(entry.path))
    return files


def read_apache_references(paths: tuple[Path, ...]) -> tuple[str, ...] | None:
    """Check exact PHP paths in enabled configs and handler-capable access files.

    Inspect all branches conservatively. Their precedence is irrelevant to removal.
    Return None when active includes, access files or a Unix endpoint cannot be resolved.
    """
    if not Path("/usr/sbin/apache2ctl").is_file():
        return None if Path("/usr/sbin/apache2").exists() else ()
    dump = _apache_dump()
    if dump is None:
        return None
    includes = {os.path.realpath(path.strip()) for path in _INCLUDE.findall(dump)}
    if not includes or len(includes) > 512:
        return None
    try:
        sources = {path: _read_configuration(path) for path in includes}
        scopes, names = _apache_override_paths(sources)
        sources.update(_apache_override_files(scopes, names))
        targets = {str(path.resolve()) for path in paths}
        mentions = re.compile("(?:" + "|".join(re.escape(path) for path in sorted(targets)) + r")(?=$|[/\s\"'|;])")
        references = []
        for path, content in sources.items():
            for raw in re.sub(r"\\\r?\n", "", content).splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if mentions.search(line):
                    references.append(path)
                    break
                if "unix:" not in line.lower():
                    continue
                endpoints = _SOCKET.findall(line)
                if not endpoints or any("$" in endpoint or "%" in endpoint for endpoint in endpoints):
                    return None
                if any(str(Path(endpoint).resolve()).startswith(target + "/")
                       or str(Path(endpoint).resolve()) == target for endpoint in endpoints for target in targets):
                    references.append(path)
                    break
        return tuple(sorted(references))
    except (OSError, ValueError, RuntimeError):
        return None
