#!/usr/bin/env python3
"""Verify or build pinned official upstream references for AnyTLS, TUIC, ShadowTLS, and Tailscale."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

BASELINES = {
    "anytls": {
        "manifest": "protocols/anytls/Cargo.toml",
        "crate": "anytls",
        "repo": "https://github.com/anytls/anytls-go.git",
        "tag": "v0.0.13",
        "commit": "9666872946857b50a74fdb692896d77b53773cb2",
    },
    "tuic": {
        "manifest": "protocols/tuic/Cargo.toml",
        "crate": "tuic",
        "repo": "https://github.com/EAimTY/tuic.git",
        "tag": "tuic-server-1.0.0",
        "commit": "a299ef02d9f4ab5a0edbf58b9998f41bf768b332",
    },
    "shadowtls": {
        "manifest": "protocols/shadowtls/Cargo.toml",
        "crate": "shadowtls",
        "repo": "https://github.com/ihciah/shadow-tls.git",
        "tag": "v0.2.25",
        "commit": "dee3a5a819d6f56cfdd56c44a0d42be186c44238",
    },
    "tailscale": {
        "manifest": "protocols/tailscale/Cargo.toml",
        "crate": "tailscale",
        "repo": "https://github.com/tailscale/tailscale.git",
        "tag": "v1.106.4",
        "commit": "495fc46e0376ace00c2c941cafd9d43a7be01e73",
    },
}


def read_package_version(manifest_path: Path) -> str:
    text = manifest_path.read_text(encoding="utf-8")
    package = text.split("[package]", 1)[1].split("\n[", 1)[0]
    match = re.search(r'^version\s*=\s*"([^"]+)"', package, re.MULTILINE)
    if match is None:
        raise SystemExit(f"{manifest_path}: missing package version")
    return match.group(1)


def read_locked_versions(lock_text: str, crate_name: str) -> list[str]:
    versions = []
    for entry in lock_text.split("[[package]]")[1:]:
        if re.search(rf'^name\s*=\s*"{re.escape(crate_name)}"\s*$', entry, re.MULTILINE):
            versions.extend(re.findall(r'^version\s*=\s*"([^"]+)"', entry, re.MULTILINE))
    return versions


def check_baseline(root: Path, protocols: list[str]) -> None:
    lock_path = root / "Cargo.lock"
    if not lock_path.is_file():
        raise SystemExit("Generate the workspace lockfile first: cargo generate-lockfile")
    lock_text = lock_path.read_text(encoding="utf-8")
    for name in protocols:
        spec = BASELINES[name]
        version = read_package_version(root / spec["manifest"])
        expected_tag = spec["tag"]
        if not expected_tag.endswith(version):
            raise SystemExit(
                f"{name}: Cargo.toml version {version} does not match pinned tag {expected_tag}"
            )
        locked = read_locked_versions(lock_text, spec["crate"])
        if locked != [version]:
            raise SystemExit(
                f"{name}: Cargo.lock versions {locked} do not match package version {version}"
            )
        pin = spec["commit"]
        if not re.fullmatch(r"[0-9a-f]{40}", pin or ""):
            raise SystemExit(f"{name}: immutable upstream commit required")
        print(f"{name:<10} version={version:<8} tag={expected_tag:<18} pin={pin}")


def clone_reference(protocol: str, output_dir: Path) -> None:
    spec = BASELINES[protocol]
    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"zero-{protocol}-ref-") as tmp:
        dest = Path(tmp) / protocol
        subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", spec["tag"], spec["repo"], str(dest)],
            check=True,
        )
        head = subprocess.check_output(
            ["git", "-C", str(dest), "rev-parse", "HEAD"], text=True
        ).strip()
        if head != spec["commit"]:
            raise SystemExit(
                f"{protocol}: expected commit {spec['commit']}, got {head}"
            )
        print(f"Verified {protocol} {spec['tag']} at {head}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--protocol",
        choices=["all", *BASELINES.keys()],
        default="all",
        help="protocol baseline to inspect or verify",
    )
    parser.add_argument(
        "--check-baseline",
        action="store_true",
        help="verify package manifests, Cargo.lock, and pinned upstream tags without cloning",
    )
    parser.add_argument(
        "--verify-clone",
        type=Path,
        help="shallow-clone and verify the upstream commit for the selected protocol",
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    selected = list(BASELINES.keys()) if args.protocol == "all" else [args.protocol]
    check_baseline(root, selected)
    if args.check_baseline:
        return 0
    if args.verify_clone:
        for proto in selected:
            clone_reference(proto, args.verify_clone)
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
