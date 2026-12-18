"""Read-only PHP runtime inventory for sys_apps.

No package installation, configuration changes or service control is performed.
"""

from .discovery import (
    PHPCandidate,
    PackageEvidence,
    detect_ispconfig,
    discover_php,
)

__all__ = ["PHPCandidate", "PackageEvidence", "detect_ispconfig", "discover_php"]
