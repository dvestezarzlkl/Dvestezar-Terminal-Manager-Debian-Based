"""PHP inventory, planning and managed runtime services for SysApps.

Importing the public inventory API performs no host mutations. Managed changes
require an explicit plan and Apply through the PHP Manager.
"""

from .discovery import (
    PHPCandidate,
    PackageEvidence,
    detect_ispconfig,
    discover_php,
)
from .catalog import (
    PlatformMismatchError,
    VersionSelectionError,
    collect_observed_versions,
    detect_platform,
    select_version,
)
from .ispconfig_export import ISPConfigExportBlocked, build_ispconfig_export
from .planning import DependencyPlanError, build_dependency_plan
from .template import TemplateValidationError, load_template

__all__ = [
    "PHPCandidate",
    "PackageEvidence",
    "detect_ispconfig",
    "discover_php",
    "PlatformMismatchError",
    "VersionSelectionError",
    "collect_observed_versions",
    "detect_platform",
    "select_version",
    "ISPConfigExportBlocked",
    "build_ispconfig_export",
    "DependencyPlanError",
    "build_dependency_plan",
    "TemplateValidationError",
    "load_template",
]
