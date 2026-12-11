import argparse
import hashlib
import json
from pathlib import Path
import re
import tomllib


TARGETS = {
    "windows-10-22h2-esu": "windows",
    "windows-11-25h2": "windows",
    "windows-11-26h2": "windows",
    "ubuntu-24.04-gnome": "linux",
    "ubuntu-26.04-gnome": "linux",
    "mint-22.3-cinnamon": "linux",
    "debian-13-gnome": "linux",
}


def verify(directory, commit):
    root = Path(__file__).resolve().parents[2]
    with (root / "Cargo.toml").open("rb") as manifest:
        version = tomllib.load(manifest)["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected a three-part stable release version")

    evidence = json.loads((directory / "acceptance.json").read_text(encoding="utf-8"))
    if evidence["commit"] != commit or evidence["version"] != version:
        raise ValueError("Acceptance does not match the release commit and version")

    checksums = {}
    assets = {
        "windows": f"netsentinel_{version}_x64.msi",
        "linux": f"netsentinel_{version}_amd64.deb",
    }
    required_files = {"acceptance.json", f"{assets['linux']}.asc"}
    for platform, name in assets.items():
        required_files.update((name, f"{name}.sha256"))
        with (directory / name).open("rb") as package:
            checksum = hashlib.file_digest(package, "sha256").hexdigest()
        if (directory / f"{name}.sha256").read_text(encoding="ascii").strip() != (
            f"{checksum}  {name}"
        ):
            raise ValueError(f"Invalid checksum file for {name}")
        checksums[platform] = checksum
    if {entry.name for entry in directory.iterdir()} != required_files:
        raise ValueError("Candidate assets differ from the required release files")

    matrix = evidence["matrix"]
    if set(matrix) != set(TARGETS):
        raise ValueError("Acceptance must cover exactly the supported desktop matrix")
    for target, platform in TARGETS.items():
        row = matrix[target]
        if row["result"] != "pass" or row["sha256"] != checksums[platform]:
            raise ValueError(f"{target} did not pass with this installer")
        if not all(
            isinstance(row[field], str) and row[field].strip()
            for field in ("os_build", "desktop", "test_record")
        ):
            raise ValueError(f"{target} lacks acceptance evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify the accepted NetSentinel release assets")
    parser.add_argument("directory", type=Path)
    parser.add_argument("commit", help="Candidate source commit SHA")
    args = parser.parse_args()
    try:
        verify(args.directory, args.commit)
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(status=1, message=f"Candidate verification failed: {error}\n")
