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


RELEASE_TAG = "sys-apps-v2.26.18-rc.29"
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
    name = release_asset_name(plan)
    artifact = plan.artifact
    request = Request(f"{_RELEASE_ROOT}/{RELEASE_TAG}/{name}", headers={"Accept": "application/octet-stream"})
    with tempfile.TemporaryDirectory(prefix="phpsys-release-") as directory:
        path = Path(directory) / name
        try:
            opener = build_opener(_ReleaseRedirect())
            with opener.open(request, timeout=20) as source, path.open("xb") as staged:
                path.chmod(0o600)
                _copy_verified(source, artifact.size, artifact.sha256, staged)
        except HTTPError as error:
            raise ManagedInstallError("artifact_download", f"HTTP {error.code}") from error
        except (URLError, OSError, ValueError) as error:
            raise ManagedInstallError("artifact_download") from error
        yield path
