"""Select the exact published SDK for each PHP and Ubuntu pair in the CI matrix."""

import json
from pathlib import Path
import re


def version_key(tag: str) -> tuple[int, ...]:
    match = re.fullmatch(r"sys-apps-v(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?", tag)
    if not match:
        raise ValueError(f"Unknown PHP core release tag {tag}")
    return tuple(int(part) if part else 10**9 for part in match.groups())


def matrix() -> list[dict[str, str]]:
    """New SDKs can be built before their release. Download those by exact CI job and SHA."""
    current = version_key("sys-apps-v" + json.loads(Path("release.json").read_text())["version"])
    catalog = Path("libs/app/php_manager/published_builds.json")
    rows = []
    for item in json.loads(catalog.read_text(encoding="ascii"))["builds"]:
        version = item["version"]
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise ValueError("Invalid PHP version")
        for sdk in item["artifacts"]:
            os_version = sdk["ubuntu"]
            tag = sdk.get("release_tag", item["release_tag"])
            pending = version_key(tag) > current
            if (not re.fullmatch(r"\d+[.]\d+", os_version)
                    or not re.fullmatch("[0-9a-f]{64}", sdk["sha256"])):
                raise ValueError("Invalid PHP core pin")
            rows.append(dict(php=version, ubuntu=os_version, tag=tag, sha=sdk["sha256"],
                             run=str(sdk.get("workflow_run", item["run"])) if pending else ""))
    return rows


if __name__ == "__main__":
    print("matrix=" + json.dumps({"include": matrix()}))
