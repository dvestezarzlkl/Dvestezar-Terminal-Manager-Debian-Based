"""Pinned source builds shared by the draft UI and the build pipeline."""

from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import ClassVar
import re

from .extension_templates import EXTENSIONS, TemplateAvailability


@dataclass(frozen=True)
class SourceBuildProfile:
    version: str
    source_sha256: str
    apcu_version: str
    apcu_sha256: str
    extensions: tuple[str, ...]
    prefix_name: str
    opcache_module: str | None

    targets: ClassVar[tuple[str, ...]] = ("Ubuntu 20.04 x86_64", "Ubuntu 24.04 x86_64")
    dependencies: ClassVar[tuple[str, ...]] = (
        "build-essential", "autoconf", "bison", "re2c", "pkg-config", "curl", "xz-utils",
        "libxml2-dev", "libsqlite3-dev", "libsystemd-dev", "libssl-dev",
        "libcurl4-openssl-dev", "zlib1g-dev", "libzip-dev", "libonig-dev", "libicu-dev",
    )

    @property
    def series(self) -> str:
        return self.version.rsplit(".", 1)[0]

    @property
    def unavailable(self) -> dict[str, TemplateAvailability]:
        return {name: TemplateAvailability.NOT_IN_BUILD_PROFILE for name in EXTENSIONS if name not in self.extensions}


@cache
def source_build_profiles(*, include_previous: bool = False) -> tuple[SourceBuildProfile, ...]:
    """Keep earlier patch profiles for rollback checks, out of the new-build picker."""
    path = Path(__file__).with_name("build_profiles.tsv")
    profiles = []
    versions = set()
    slot_layouts: dict[str, tuple[str, str | None]] = {}
    for line in path.read_text(encoding="ascii").splitlines():
        version, digest, apcu, apcu_digest, modules, prefix_name, module = line.split("\t")
        series = version.rsplit(".", 1)[0]
        opcache_module = None if module == "-" else module
        layout = prefix_name, opcache_module
        extensions = tuple(modules.split(","))
        if (not re.fullmatch(r"[1-9][0-9]?\.[0-9]{1,2}\.[0-9]{1,3}", version)
                or not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in (digest, apcu_digest))
                or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", apcu) or version in versions
                or not re.fullmatch(rf"php-{re.escape(series)}(?:\.[0-9]{{1,3}})?", prefix_name)
                or (opcache_module is not None and not re.fullmatch(
                    r"lib/php/extensions/no-debug-non-zts-[0-9]{8}/opcache\.so", opcache_module))
                or slot_layouts.setdefault(series, layout) != layout
                or tuple(sorted(set(extensions))) != extensions or not set(extensions) <= set(EXTENSIONS)):
            raise ValueError("Invalid pinned PHP source build profile")
        versions.add(version)
        profiles.append(SourceBuildProfile(version, digest, apcu, apcu_digest, extensions, prefix_name, opcache_module))
    if include_previous:
        return tuple(profiles)
    latest: dict[str, SourceBuildProfile] = {}
    for profile in profiles:
        series, patch = profile.version.rsplit(".", 1)
        if series not in latest or int(patch) > int(latest[series].version.rsplit(".", 1)[1]):
            latest[series] = profile
    return tuple(latest.values())
