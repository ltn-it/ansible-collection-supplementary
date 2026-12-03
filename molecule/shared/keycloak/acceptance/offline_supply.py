"""Verify the sealed Python and Chrome supply projected into the private Acceptance VM."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

SUPPLY = Path("/root/g06-lab-supply/acceptance")
CHROME = Path("/opt/google/chrome/chrome")
HEX = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){3}")
PROCESS_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def unique_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in items:
        require(key not in result, "duplicate offline supply manifest field")
        result[key] = value
    return result


def private(path: Path, *, directory: bool = False) -> None:
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(
        kind(info.st_mode)
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o022
        and (directory or info.st_nlink == 1),
        "offline supply is not a trusted root-owned regular path",
    )


def digest(path: Path) -> str:
    private(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verified_manifest(root: Path, expected_digest: str, source_sha: str) -> dict[str, Any]:
    require(bool(HEX.fullmatch(expected_digest)) and bool(COMMIT.fullmatch(source_sha)), "invalid offline supply pin")
    private(root, directory=True)
    path = root / "manifest.json"
    private(path)
    require(0 < path.stat().st_size <= 256 * 1024, "offline supply manifest exceeds its limit")
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected_digest, "offline supply manifest digest mismatch")
    manifest = json.loads(raw, object_pairs_hook=unique_pairs)
    require(
        isinstance(manifest, dict)
        and set(manifest) == {"schema", "source_sha", "wheels", "debs", "chrome"}
        and isinstance(manifest["schema"], int)
        and not isinstance(manifest["schema"], bool)
        and manifest["schema"] == 1
        and manifest["source_sha"] == source_sha,
        "offline supply does not identify this source",
    )
    chrome = manifest["chrome"]
    require(
        isinstance(chrome, dict)
        and set(chrome) == {"version", "package_version", "executable_sha256"}
        and all(isinstance(value, str) for value in chrome.values())
        and bool(VERSION.fullmatch(chrome["version"]))
        and bool(re.fullmatch(re.escape(chrome["version"]) + r"-[0-9]+", chrome["package_version"]))
        and bool(HEX.fullmatch(chrome["executable_sha256"])),
        "offline Chrome pin is invalid",
    )
    for family, suffix, maximum in (("wheels", "whl", 200), ("debs", "deb", 400)):
        files = manifest[family]
        require(isinstance(files, dict) and 0 < len(files) <= maximum, "offline package inventory is invalid")
        directory = root / family
        private(directory, directory=True)
        require({path.name for path in directory.iterdir()} == set(files), "offline package inventory changed")
        name_pattern = r"[a-zA-Z0-9](?:[a-zA-Z0-9._+~-]|%3a){0,240}\." + suffix
        for name, expected in files.items():
            require(
                bool(re.fullmatch(name_pattern, name))
                and isinstance(expected, str)
                and bool(HEX.fullmatch(expected))
                and digest(directory / name) == expected,
                "offline package name or digest mismatch",
            )
    require(browser_package(chrome) in manifest["debs"], "offline Chrome package is missing")
    return manifest


def browser_package(chrome: dict[str, str]) -> str:
    return f"google-chrome-stable_{chrome['package_version']}_amd64.deb"


def install_guest_packages(root: Path, manifest: dict[str, Any]) -> None:
    package = root / "debs" / browser_package(manifest["chrome"])
    require(
        command("/usr/bin/dpkg-deb", "-f", str(package), "Package") == "google-chrome-stable"
        and command("/usr/bin/dpkg-deb", "-f", str(package), "Architecture") == "amd64"
        and command("/usr/bin/dpkg-deb", "-f", str(package), "Version") == manifest["chrome"]["package_version"],
        "offline Chrome package metadata differs",
    )
    # APT --no-download expects its exact cache filename (including encoded
    # epochs). Use a disposable cache, leaving the verified supply untouched.
    with TemporaryDirectory(prefix="g06-acceptance-apt-") as directory:
        cache = Path(directory)
        paths = []
        for name in sorted(manifest["debs"]):
            local = cache / name
            shutil.copyfile(root / "debs" / name, local)
            paths.append(str(local))
        subprocess.run(  # noqa: S603
            [
                "/usr/bin/apt-get",
                "-y",
                "--no-download",
                "--no-remove",
                "--no-install-recommends",
                "-o",
                f"Dir::Cache::archives={cache}",
                "-o",
                "Dir::Etc::sourcelist=/dev/null",
                "-o",
                "Dir::Etc::sourceparts=/dev/null",
                "install",
                *paths,
            ],
            check=True,
            timeout=600,
            env={**PROCESS_ENV, "DEBIAN_FRONTEND": "noninteractive"},
        )


def command(*args: str) -> str:
    # Call sites use fixed executables and fixed guest paths without a shell.
    result = subprocess.run(  # noqa: S603
        args, capture_output=True, text=True, timeout=30, check=True, env=PROCESS_ENV
    )
    return result.stdout.strip()


def validate_installed_browser(chrome: dict[str, str]) -> None:
    require(command("/usr/bin/dpkg", "--print-architecture") == "amd64", "offline Chrome requires an AMD64 guest")
    require(
        command(
            "/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status}:${Version}:${Architecture}", "google-chrome-stable"
        )
        == f"installed:{chrome['package_version']}:amd64",
        "installed offline Chrome package differs",
    )
    require(digest(CHROME) == chrome["executable_sha256"], "installed offline Chrome binary digest differs")
    require(
        command(str(CHROME), "--version") == f"Google Chrome {chrome['version']}", "installed Chrome version differs"
    )
    linked = command("/usr/bin/ldd", str(CHROME))
    require(bool(linked) and "not found" not in linked, "offline Chrome runtime libraries are incomplete")


def main() -> int:
    require(os.geteuid() == 0, "offline supply must be verified inside the privileged guest context")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("install", "browser"))
    parser.add_argument("manifest_sha256")
    parser.add_argument("source_sha")
    args = parser.parse_args()
    manifest = verified_manifest(SUPPLY, args.manifest_sha256, args.source_sha)
    if args.phase == "install":
        install_guest_packages(SUPPLY, manifest)
    else:
        validate_installed_browser(manifest["chrome"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
