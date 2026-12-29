"""Pinned upstream module sources shared by the build worker and PHP Manager.

Only stdlib imports: this file also runs under Ubuntu 20.04's Python 3.8.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import sys


@dataclass(frozen=True)
class ModuleSource:
    name: str
    version: str
    sha256: str
    origin: str

    @property
    def url(self) -> str:
        filename = f"{self.name}-{self.version}.tgz"
        if self.origin == "pecl":
            return f"https://pecl.php.net/get/{filename}"
        if self.origin == "xdebug" and self.name == "xdebug":
            return f"https://xdebug.org/files/{filename}"
        if re.fullmatch(r"[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+@[0-9a-f]{40}", self.origin):
            repo, commit = self.origin.split("@")
            return f"https://codeload.github.com/{repo}/tar.gz/{commit}"
        raise ValueError("Invalid PHP module source")

    @property
    def directory(self) -> str:
        if "@" in self.origin:
            return self.origin.split("/")[1].replace("@", "-")
        return f"{self.name}-{self.version}"

    def line(self) -> str:
        """One normalized build input with its exact archive and extraction root."""
        return "\t".join((self.name, self.version, self.sha256, self.url, self.directory))


def module_sources(version: str) -> tuple[ModuleSource, ...]:
    """Resolve the non-overlapping rules for this PHP minor, independently of the OS."""
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("Invalid PHP patch")
    minor = tuple(map(int, version.split(".")[:2]))
    sources: dict[str, ModuleSource] = {}
    for line in Path(__file__).with_name("module_sources.tsv").read_text(encoding="ascii").splitlines():
        if line.startswith("#"):
            continue
        start, stop, name, release, digest, origin = line.split("\t")
        if not (tuple(map(int, start.split("."))) <= minor <= tuple(map(int, stop.split(".")))):
            continue
        if (name in sources or not re.fullmatch(r"[a-z]+", name)
                or not re.fullmatch(r"[0-9][0-9A-Za-z.-]+", release)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("Invalid or ambiguous module source")
        sources[name] = ModuleSource(name, release, digest, origin)
    if not sources:
        raise ValueError("Missing PHP module sources")
    return tuple(sources[key] for key in sorted(sources))


def recipe_digest(rows: tuple[ModuleSource, ...]) -> str:
    """Bind the displayed versions and upstream revisions to their released binary kit."""
    return hashlib.sha256("".join(row.line() + "\n" for row in rows).encode("ascii")).hexdigest()


if __name__ == "__main__":
    for source in module_sources(sys.argv[1]):
        print(source.line())
