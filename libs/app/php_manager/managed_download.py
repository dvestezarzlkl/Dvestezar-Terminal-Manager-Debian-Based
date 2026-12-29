"""Download an immutable, compatible PHP artifact from the SysApps release."""

from collections.abc import Iterator
from contextlib import contextmanager
from email.message import Message
from pathlib import Path
import tempfile
from typing import BinaryIO
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .managed_install import ManagedInstallError, ManagedInstallPlan, _copy_verified


_RELEASE_ROOT = "https://github.com/dvestezarzlkl/Dvestezar-Terminal-Manager-Debian-Based/releases/download"
_DOWNLOAD_HOSTS = frozenset({"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"})


def release_asset_name(plan: ManagedInstallPlan) -> str:
    """The release contains the original, pinned tarball from the matching CI job."""
    return f"php-{plan.build.version}-ubuntu{plan.artifact.ubuntu}-x86_64-cli-fpm.tar.gz"


class _ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req: Request, fp: BinaryIO, code: int, msg: str, headers: Message, newurl: str,
    ) -> Request | None:
        target = urlsplit(newurl)
        if (target.scheme != "https" or target.hostname not in _DOWNLOAD_HOSTS
                or target.port not in (None, 443) or target.username is not None or target.password is not None):
            raise ManagedInstallError("artifact_download")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@contextmanager
def download_managed_release(plan: ManagedInstallPlan) -> Iterator[Path]:
    """Stage verified bytes privately, removing them on cancellation or failure."""
    with download_verified_asset(plan.release_tag, release_asset_name(plan),
                                 plan.artifact.size, plan.artifact.sha256) as path:
        yield path


@contextmanager
def download_verified_asset(tag: str, name: str, size: int, sha256: str, *, root: Path | None = None) -> Iterator[Path]:
    """Both the module and core archives use the same release origin, redirects and integrity checks."""
    if Path(name).name != name or name in ("", ".", "..") or "/" in tag:
        raise ManagedInstallError("artifact_download")
    request = Request(f"{_RELEASE_ROOT}/{tag}/{name}", headers={"Accept": "application/octet-stream"})
    with tempfile.TemporaryDirectory(prefix="phpsys-release-", dir=root) as directory:
        path = Path(directory) / name
        try:
            opener = build_opener(_ReleaseRedirect())
            with opener.open(request, timeout=20) as source, path.open("xb") as staged:
                path.chmod(0o600)
                _copy_verified(source, size, sha256, staged)
        except HTTPError as error:
            raise ManagedInstallError("artifact_download", f"HTTP {error.code}") from error
        except (URLError, OSError, ValueError) as error:
            raise ManagedInstallError("artifact_download") from error
        yield path
