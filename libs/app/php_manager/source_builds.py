"""Pinned source builds shared by the draft UI and the build pipeline."""

from dataclasses import dataclass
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

    targets: ClassVar[tuple[str, ...]] = ("Ubuntu 20.04 x86_64", "Ubuntu 24.04 x86_64")
    dependencies: ClassVar[tuple[str, ...]] = (
        "build-essential", "autoconf", "bison", "re2c", "pkg-config", "curl", "xz-utils",
        "libxml2-dev", "libsqlite3-dev", "libsystemd-dev", "libssl-dev",
        "libcurl4-openssl-dev", "zlib1g-dev", "libzip-dev", "libonig-dev", "libicu-dev",
    )

    @property
    def unavailable(self) -> dict[str, TemplateAvailability]:
        return {name: TemplateAvailability.NOT_IN_BUILD_PROFILE for name in EXTENSIONS if name not in self.extensions}


def source_build_profiles() -> tuple[SourceBuildProfile, ...]:
    """Read the exact source pins used by the build pipeline."""
    path = Path(__file__).with_name("build_profiles.tsv")
    profiles = []
    versions = set()
    for line in path.read_text(encoding="ascii").splitlines():
        version, digest, apcu, apcu_digest, modules = line.split("\t")
        extensions = tuple(modules.split(","))
        if (not re.fullmatch(r"[1-9][0-9]?\.[0-9]{1,2}\.[0-9]{1,3}", version)
                or not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in (digest, apcu_digest))
                or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", apcu) or version in versions
                or tuple(sorted(set(extensions))) != extensions or not set(extensions) <= set(EXTENSIONS)):
            raise ValueError("Invalid pinned PHP source build profile")
        versions.add(version)
        profiles.append(SourceBuildProfile(version, digest, apcu, apcu_digest, extensions))
    return tuple(profiles)
