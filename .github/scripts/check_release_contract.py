"""Check the release metadata and the JBLibs checkout used by integration jobs."""

import json
import os
from pathlib import Path
import re
from subprocess import check_output


def read(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def check_version(path: str, field: str, minimum: tuple[int, int, int]) -> str:
    pattern = rf'^\s*{re.escape(field)}\s*(?::\s*str\s*)?=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$'
    versions = re.findall(pattern, read(path), re.MULTILINE)
    if len(versions) != 1 or tuple(map(int, versions[0].split("."))) < minimum:
        raise ValueError(f"{path} requires one {field} at least {minimum}, got {versions}")
    return versions[0]


def check_release() -> None:
    meta = json.loads(read("release.json"))
    version = meta["version"]
    if meta != {"format": 1, "version": version} or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?", version
    ):
        raise ValueError("Invalid SysApps release metadata")
    if os.getenv("GITHUB_REF") == "refs/heads/main" and "-rc." in version:
        raise ValueError("main requires a stable SysApps version")
    if re.findall(r'^VERSION = "([^"]+)"$', read("libs/app/cfg.py"), re.MULTILINE) != [version]:
        raise ValueError(f"cfg.VERSION does not match release.json {version}")
    for path in ("readme.md", "readme_en.md"):
        if f"v{version}" not in read(path).splitlines():
            raise ValueError(f"{path} does not match release.json {version}")
    first = next(line for line in read("changelog.md").splitlines() if line.startswith("## v"))
    if first != f"## v{version}":
        raise ValueError(f"Latest changelog entry {first} does not match release.json {version}")

    expected = check_output(["git", "rev-parse", "HEAD:libs/JBLibs"], text=True).strip()
    actual = check_output(["git", "-C", "libs/JBLibs", "rev-parse", "HEAD"], text=True).strip()
    if actual != expected:
        raise ValueError(f"JBLibs checkout {actual} differs from the gitlink {expected}")
    library = check_version("libs/JBLibs/__init__.py", "__version__", (1, 3, 6))
    if f"v{library}" not in read("libs/JBLibs/Readme.md").splitlines():
        raise ValueError(f"JBLibs Readme.md does not match __version__ {library}")

    # Keep the release floors while allowing subsequent compatible updates.
    for menu, floor in (("app_30_ssh", (1, 5, 13)), ("app_10_disk", (3, 6, 10)), ("app_12_swap", (2, 5, 4))):
        check_version(f"libs/app/menus/{menu}/menu.py", "_VERSION_", floor)
    print(f"SysApps {version}, JBLibs {library} at {actual}")


if __name__ == "__main__":
    check_release()
