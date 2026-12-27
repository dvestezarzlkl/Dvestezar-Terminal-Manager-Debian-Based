"""Portable PHP extension selections and pinned source-build references."""

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
import re

from libs.JBLibs.managed_fs import snapshot_managed_path

from .extension_templates import ExtensionTemplate
from .source_builds import SourceBuildProfile, source_build_profiles


PROFILE_SCHEMA = "phpsys-profile/v1"
MAX_PROFILE_BYTES = 16 * 1024
SERIES = re.compile(r"[1-9][0-9]?\.[0-9]{1,2}")


class ProfileError(ValueError):
    """The profile failed validation or does not match the selected target."""


def _build_reference(build: SourceBuildProfile) -> dict[str, str]:
    return {
        "version": build.version,
        "source_sha256": build.source_sha256,
        "apcu_version": build.apcu_version,
        "apcu_sha256": build.apcu_sha256,
    }


@dataclass(frozen=True)
class PhpProfile:
    """Desired extension choices, optionally tied to a known source build."""

    series: str
    template: ExtensionTemplate
    build: SourceBuildProfile | None = None

    def __post_init__(self) -> None:
        if not SERIES.fullmatch(self.series):
            raise ProfileError("invalid_php_series")
        if self.build is not None and self.build.version.rsplit(".", 1)[0] != self.series:
            raise ProfileError("profile_build_series_mismatch")

    def require_target(self, series: str, build: SourceBuildProfile | None) -> None:
        """Check series and any explicit build pin before accepting a draft."""
        if self.series != series or (self.build is not None and self.build != build):
            raise ProfileError("profile_target_mismatch")

    def to_record(self) -> dict[str, object]:
        """Emit only portable selections and source pins."""
        return {
            "schema": PROFILE_SCHEMA,
            "series": self.series,
            "name": self.template.name,
            "extensions": list(self.template.extensions),
            "build": None if self.build is None else _build_reference(self.build),
        }


def make_profile(
    series: str, selected: Iterable[str], *,
    name: str | None = None, build: SourceBuildProfile | None = None,
) -> PhpProfile:
    """Build the same representation from a CLI selection or package/build draft."""
    return PhpProfile(series, ExtensionTemplate(name if name is not None else f"PHP-{series}", tuple(sorted(set(selected)))), build)


def source_profile(version: str) -> SourceBuildProfile:
    """Resolve an exact version from the existing pinned source catalogue."""
    for build in source_build_profiles(include_previous=True):
        if build.version == version:
            return build
    raise ProfileError("unknown_source_build")


def parse_profile(value: object) -> PhpProfile:
    """Validate schema, known extension choices and the exact local source pins."""
    if (not isinstance(value, dict) or set(value) != {"schema", "series", "name", "extensions", "build"}
            or value["schema"] != PROFILE_SCHEMA):
        raise ProfileError("invalid_profile_schema")
    series, name, extensions, pins = (value[k] for k in ("series", "name", "extensions", "build"))
    if (not isinstance(series, str) or not isinstance(name, str) or not isinstance(extensions, list)
            or any(not isinstance(extension, str) for extension in extensions)
            or len(extensions) != len(set(extensions))):
        raise ProfileError("invalid_profile_fields")
    build = None
    if pins is not None:
        if not isinstance(pins, dict) or not isinstance(pins.get("version"), str):
            raise ProfileError("invalid_source_build")
        build = source_profile(pins["version"])
        if pins != _build_reference(build):
            raise ProfileError("source_build_pin_mismatch")
    try:
        return make_profile(series, extensions, name=name, build=build)
    except ValueError as error:
        raise ProfileError("invalid_profile_selection") from error


def load_profile(path: Path) -> PhpProfile:
    """Read one bounded, regular YAML document with unique keys."""
    import yaml

    class ProfileLoader(yaml.SafeLoader):
        def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[object, object]:
            keys = [key.value for key, _ in node.value if key.tag == "tag:yaml.org,2002:str"]
            if len(keys) != len(node.value) or len(keys) != len(set(keys)):
                raise ProfileError("invalid_profile_keys")
            return super().construct_mapping(node, deep=deep)

    snapshot = snapshot_managed_path(path.absolute(), max_file_bytes=MAX_PROFILE_BYTES)
    if snapshot.kind != "file":
        raise ProfileError("profile_not_regular_file")
    try:
        source = snapshot.data.decode("utf-8")
        if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(source)):
            raise ProfileError("yaml_alias_not_supported")
        return parse_profile(yaml.load(source, Loader=ProfileLoader))
    except (UnicodeError, RecursionError, yaml.YAMLError) as error:
        raise ProfileError("invalid_profile_yaml") from error


def render_profile(profile: PhpProfile) -> str:
    """Render a profile suitable for reimport without loss of declared choices."""
    import yaml

    return yaml.safe_dump(profile.to_record(), sort_keys=False, allow_unicode=True)
