#!/usr/bin/env python3
"""Generate and verify Zero release-manifest.json (v1).

Immutable release contract:
- Preserves existing release archive filenames and `<archive>.sha256` files.
- Produces canonical `release-manifest.json` (schema_version = 1) with full
  version (no leading `v`, preserving `-dev.*`/`-rc.*`), 40-char lowercase Git
  SHA, normalized OS/arch/ABI, compiled features, archive SHA-256, and
  extracted binary SHA-256.
- Verifies content integrity and artifact consistency via SHA-256 digests and
  release metadata cross-checks (SHA-256 does not assert publisher identity).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
PRODUCT_NAME = "zero"

FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(-(dev|alpha|beta|rc)\.[1-9][0-9]*)?$"
)

OS_ALIASES = {
    "linux": "linux",
    "darwin": "darwin",
    "macos": "darwin",
    "windows": "windows",
}

ARCH_ALIASES = {
    "amd64": "amd64",
    "x86_64": "amd64",
    "x64": "amd64",
    "arm64": "arm64",
    "aarch64": "arm64",
    "386": "386",
    "x86": "386",
    "i686": "386",
    "arm": "arm",
    "armv7": "armv7",
    "riscv64": "riscv64",
}

ALLOWED_ABIS = {"gnu", "musl", "msvc", "darwin", "none"}


def normalize_os(raw: str) -> str:
    key = raw.strip().lower()
    if key not in OS_ALIASES:
        raise ValueError(f"unsupported os value: {raw!r}")
    return OS_ALIASES[key]


def normalize_arch(raw: str) -> str:
    key = raw.strip().lower()
    if key not in ARCH_ALIASES:
        raise ValueError(f"unsupported arch value: {raw!r}")
    return ARCH_ALIASES[key]


def normalize_abi(raw: str) -> str:
    key = raw.strip().lower()
    if key not in ALLOWED_ABIS:
        raise ValueError(f"unsupported abi value: {raw!r}")
    return key


def validate_version(version: Any) -> str:
    if not isinstance(version, str) or version.startswith("v") or not VERSION_RE.match(version):
        raise ValueError(
            f"invalid release version {version!r}: must not carry 'v' prefix and must match semver"
        )
    return version


def validate_git_commit(commit: Any) -> str:
    if not isinstance(commit, str) or not FULL_SHA_RE.match(commit):
        raise ValueError(f"invalid git_commit {commit!r}: expected 40-char lowercase hex SHA")
    return commit


def validate_sha256(digest: Any, label: str) -> str:
    if not isinstance(digest, str) or not SHA256_HEX_RE.match(digest):
        raise ValueError(f"invalid {label} {digest!r}: expected 64-char lowercase hex SHA-256")
    return digest


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def parse_sha256_sidecar(sidecar_path: Path, expected_name: str) -> str:
    text = sidecar_path.read_text(encoding="utf-8").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        raise ValueError(f"{sidecar_path.name} must contain exactly one checksum line")
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError(f"malformed checksum line in {sidecar_path.name}: {lines[0]!r}")
    digest = validate_sha256(parts[0], f"{sidecar_path.name} digest")
    recorded_name = parts[1].lstrip("*")
    if Path(recorded_name).name != expected_name:
        raise ValueError(
            f"{sidecar_path.name} references {recorded_name!r}, expected {expected_name!r}"
        )
    return digest


def extract_binary_sha256(archive_path: Path, binary_name: str) -> tuple[str, int]:
    name = archive_path.name
    if name.endswith(".tar.gz") or name.endswith(".tgz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            matches = [
                m
                for m in tf.getmembers()
                if m.isfile() and Path(m.name).name == binary_name
            ]
            if len(matches) != 1:
                raise ValueError(
                    f"archive {name} must contain exactly one {binary_name!r} entry, found {len(matches)}"
                )
            f = tf.extractfile(matches[0])
            if f is None:
                raise ValueError(f"failed to read {binary_name!r} from {name}")
            h = hashlib.sha256()
            size = 0
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
            return h.hexdigest(), size
    if name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            matches = [
                info
                for info in zf.infolist()
                if not info.is_dir() and Path(info.filename).name == binary_name
            ]
            if len(matches) != 1:
                raise ValueError(
                    f"archive {name} must contain exactly one {binary_name!r} entry, found {len(matches)}"
                )
            with zf.open(matches[0], "r") as f:
                h = hashlib.sha256()
                size = 0
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
                    size += len(chunk)
                return h.hexdigest(), size
    raise ValueError(f"unsupported archive format: {name}")


def parse_build_info(raw: str) -> dict[str, Any]:
    stripped = raw.strip()
    if stripped.startswith("{"):
        data = json.loads(stripped)
        if not isinstance(data, dict):
            raise ValueError("build-info JSON must be an object")
        return data
    # Fallback parser for plain text `zero build-info` output.
    parsed: dict[str, Any] = {}
    for line in stripped.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if key == "features":
            parsed["features"] = [f.strip() for f in val.split(",") if f.strip()]
        else:
            parsed[key] = val
    return parsed


def normalize_features(features: Any) -> list[str]:
    if not isinstance(features, list) or not all(isinstance(f, str) and f.strip() for f in features):
        raise ValueError("artifact features must be a list of non-empty strings")
    return sorted({f.strip() for f in features})


def build_artifact_entry(
    *,
    archive_path: Path,
    os_name: str,
    arch_name: str,
    abi_name: str,
    binary_name: str,
    features: list[str],
    expected_binary_sha256: str | None = None,
    target: str | None = None,
) -> dict[str, Any]:
    if not archive_path.is_file():
        raise ValueError(f"archive file not found: {archive_path}")

    archive_sha256, archive_size = sha256_file(archive_path)
    sidecar_path = Path(f"{archive_path}.sha256")
    if sidecar_path.is_file():
        sidecar_sha256 = parse_sha256_sidecar(sidecar_path, archive_path.name)
        if sidecar_sha256 != archive_sha256:
            raise ValueError(
                f"{sidecar_path.name} digest {sidecar_sha256} does not match actual archive {archive_sha256}"
            )

    binary_sha256, binary_size = extract_binary_sha256(archive_path, binary_name)
    if expected_binary_sha256 is not None:
        expected_binary_sha256 = validate_sha256(expected_binary_sha256, "expected binary_sha256")
        if binary_sha256 != expected_binary_sha256:
            raise ValueError(
                f"extracted {binary_name} sha256 {binary_sha256} != build-info binary_sha256 {expected_binary_sha256}"
            )

    entry: dict[str, Any] = {
        "name": archive_path.name,
        "os": normalize_os(os_name),
        "arch": normalize_arch(arch_name),
        "abi": normalize_abi(abi_name),
        "features": normalize_features(features),
        "sha256": archive_sha256,
        "binary_name": binary_name,
        "binary_sha256": binary_sha256,
        "size": archive_size,
        "binary_size": binary_size,
    }
    if target:
        entry["target"] = target
    return entry


def generate_manifest(
    *,
    version: str,
    git_commit: str,
    artifacts_dir: Path,
    meta_files: list[Path],
) -> dict[str, Any]:
    version = validate_version(version)
    git_commit = validate_git_commit(git_commit)

    if not meta_files:
        raise ValueError("at least one artifact metadata file is required")

    artifacts: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    for meta_path in sorted(meta_files):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if not isinstance(meta, dict):
            raise ValueError(f"{meta_path} must contain a JSON object")

        meta_version = meta.get("version")
        if meta_version is not None and meta_version != version:
            raise ValueError(
                f"{meta_path.name} version {meta_version!r} does not match release version {version!r}"
            )
        meta_commit = meta.get("git_commit")
        if meta_commit is not None and meta_commit != git_commit:
            raise ValueError(
                f"{meta_path.name} git_commit {meta_commit!r} does not match release commit {git_commit!r}"
            )

        archive_name = meta.get("name")
        if not isinstance(archive_name, str) or not archive_name or "/" in archive_name or "\\" in archive_name:
            raise ValueError(f"invalid artifact name in {meta_path.name}: {archive_name!r}")
        if archive_name in seen_names:
            raise ValueError(f"duplicate artifact name {archive_name!r}")
        seen_names.add(archive_name)

        archive_path = artifacts_dir / archive_name
        sidecar_path = artifacts_dir / f"{archive_name}.sha256"
        if not sidecar_path.is_file():
            raise ValueError(f"missing required checksum sidecar: {sidecar_path.name}")

        entry = build_artifact_entry(
            archive_path=archive_path,
            os_name=str(meta["os"]),
            arch_name=str(meta["arch"]),
            abi_name=str(meta["abi"]),
            binary_name=str(meta["binary_name"]),
            features=meta["features"],
            expected_binary_sha256=meta.get("binary_sha256"),
            target=meta.get("target"),
        )
        artifacts.append(entry)

    artifacts.sort(key=lambda item: item["name"])

    return {
        "schema_version": SCHEMA_VERSION,
        "product": PRODUCT_NAME,
        "version": version,
        "git_commit": git_commit,
        "artifacts": artifacts,
    }


def validate_manifest_schema(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise ValueError("release-manifest.json must be a JSON object")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(
            f"unsupported schema_version {manifest.get('schema_version')!r}, expected {SCHEMA_VERSION}"
        )
    if manifest.get("product") != PRODUCT_NAME:
        raise ValueError(
            f"unexpected product {manifest.get('product')!r}, expected {PRODUCT_NAME!r}"
        )
    validate_version(manifest.get("version"))
    validate_git_commit(manifest.get("git_commit"))

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise ValueError("manifest `artifacts` must be a non-empty list")

    seen_names: set[str] = set()
    for idx, item in enumerate(artifacts):
        if not isinstance(item, dict):
            raise ValueError(f"artifact[{idx}] must be an object")
        for req in ("name", "os", "arch", "abi", "features", "sha256", "binary_name", "binary_sha256"):
            if req not in item:
                raise ValueError(f"artifact[{idx}] missing required field {req!r}")
        name = item["name"]
        if not isinstance(name, str) or not name or "/" in name or "\\" in name:
            raise ValueError(f"artifact[{idx}] invalid name {name!r}")
        if name in seen_names:
            raise ValueError(f"duplicate artifact entry {name!r}")
        seen_names.add(name)

        if item["os"] != normalize_os(item["os"]):
            raise ValueError(f"artifact {name}: non-canonical os {item['os']!r}")
        if item["arch"] != normalize_arch(item["arch"]):
            raise ValueError(f"artifact {name}: non-canonical arch {item['arch']!r}")
        if item["abi"] != normalize_abi(item["abi"]):
            raise ValueError(f"artifact {name}: invalid abi {item['abi']!r}")
        normalize_features(item["features"])
        validate_sha256(item["sha256"], f"{name}.sha256")
        validate_sha256(item["binary_sha256"], f"{name}.binary_sha256")
        binary_name = item["binary_name"]
        if not isinstance(binary_name, str) or binary_name not in ("zero", "zero.exe"):
            raise ValueError(f"artifact {name}: unexpected binary_name {binary_name!r}")

    return manifest


def verify_manifest_against_artifacts(
    manifest: dict[str, Any],
    artifacts_dir: Path,
    *,
    strict: bool = False,
    manifest_name: str = "release-manifest.json",
) -> None:
    validate_manifest_schema(manifest)
    expected_files: set[str] = {manifest_name}

    for item in manifest["artifacts"]:
        archive_name = item["name"]
        expected_files.add(archive_name)
        expected_files.add(f"{archive_name}.sha256")

        archive_path = artifacts_dir / archive_name
        if not archive_path.is_file():
            raise ValueError(f"missing artifact file: {archive_path}")
        actual_sha256, actual_size = sha256_file(archive_path)
        if actual_sha256 != item["sha256"]:
            raise ValueError(
                f"archive SHA-256 mismatch for {archive_name}: manifest={item['sha256']} actual={actual_sha256}"
            )
        if "size" in item and item["size"] != actual_size:
            raise ValueError(
                f"archive size mismatch for {archive_name}: manifest={item['size']} actual={actual_size}"
            )

        sidecar = artifacts_dir / f"{archive_name}.sha256"
        if sidecar.is_file():
            sidecar_sha = parse_sha256_sidecar(sidecar, archive_name)
            if sidecar_sha != item["sha256"]:
                raise ValueError(
                    f"checksum sidecar mismatch for {archive_name}: sidecar={sidecar_sha} manifest={item['sha256']}"
                )
        elif strict:
            raise ValueError(f"missing required checksum sidecar: {sidecar.name}")

        actual_bin_sha, actual_bin_size = extract_binary_sha256(archive_path, item["binary_name"])
        if actual_bin_sha != item["binary_sha256"]:
            raise ValueError(
                f"binary SHA-256 mismatch for {archive_name} ({item['binary_name']}): "
                f"manifest={item['binary_sha256']} actual={actual_bin_sha}"
            )
        if "binary_size" in item and item["binary_size"] != actual_bin_size:
            raise ValueError(
                f"binary size mismatch for {archive_name}: manifest={item['binary_size']} actual={actual_bin_size}"
            )

    if strict:
        actual_files = {entry.name for entry in artifacts_dir.iterdir() if entry.is_file()}
        unexpected = sorted(actual_files - expected_files)
        if unexpected:
            raise ValueError(
                f"unexpected unstaged/unlisted release files in {artifacts_dir}: {', '.join(unexpected)}"
            )


def cmd_record_artifact(args: argparse.Namespace) -> int:
    build_info_raw = Path(args.build_info).read_text(encoding="utf-8")
    build_info = parse_build_info(build_info_raw)

    product = build_info.get("product")
    if product is not None and product != PRODUCT_NAME:
        raise ValueError(f"build-info product {product!r} does not match expected {PRODUCT_NAME!r}")

    version = validate_version(str(build_info.get("version") or build_info.get("build_id") or ""))
    if args.expected_version and version != validate_version(args.expected_version):
        raise ValueError(
            f"binary version {version!r} does not match expected version {args.expected_version!r}"
        )

    git_commit = build_info.get("git_commit") or args.git_commit
    if not git_commit:
        raise ValueError("git_commit missing from both build-info and --git-commit")
    git_commit = validate_git_commit(str(git_commit))
    if args.git_commit and git_commit != validate_git_commit(args.git_commit):
        raise ValueError(
            f"binary git_commit {git_commit!r} does not match expected commit {args.git_commit!r}"
        )

    expected_os = normalize_os(args.os)
    expected_arch = normalize_arch(args.arch)
    expected_abi = normalize_abi(args.abi)

    if "os" in build_info and normalize_os(str(build_info["os"])) != expected_os:
        raise ValueError(
            f"build-info os {build_info['os']!r} does not match --os {expected_os!r}"
        )
    if "arch" in build_info and normalize_arch(str(build_info["arch"])) != expected_arch:
        raise ValueError(
            f"build-info arch {build_info['arch']!r} does not match --arch {expected_arch!r}"
        )
    if "abi" in build_info and normalize_abi(str(build_info["abi"])) != expected_abi:
        raise ValueError(
            f"build-info abi {build_info['abi']!r} does not match --abi {expected_abi!r}"
        )
    if args.target and "target" in build_info and str(build_info["target"]) != args.target:
        raise ValueError(
            f"build-info target {build_info['target']!r} does not match --target {args.target!r}"
        )

    features = normalize_features(build_info.get("features", []))
    if not features:
        raise ValueError("build-info reported no compiled features")

    entry = build_artifact_entry(
        archive_path=Path(args.archive),
        os_name=expected_os,
        arch_name=expected_arch,
        abi_name=expected_abi,
        binary_name=args.binary_name,
        features=features,
        expected_binary_sha256=build_info.get("binary_sha256"),
        target=args.target or build_info.get("target"),
    )
    meta = {
        "version": version,
        "git_commit": git_commit,
        **entry,
    }
    output = Path(args.output)
    output.write_text(json.dumps(meta, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    artifacts_dir = Path(args.artifacts_dir)
    if args.meta:
        meta_files = [Path(p) for p in args.meta]
    else:
        meta_files = sorted(artifacts_dir.glob("*.meta.json"))
    manifest = generate_manifest(
        version=args.version,
        git_commit=args.git_commit,
        artifacts_dir=artifacts_dir,
        meta_files=meta_files,
    )
    output = Path(args.output)
    output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    verify_manifest_against_artifacts(
        manifest,
        Path(args.artifacts_dir),
        strict=bool(args.strict),
        manifest_name=manifest_path.name,
    )

    if args.expected_version:
        if manifest["version"] != validate_version(args.expected_version):
            raise ValueError(
                f"manifest version {manifest['version']!r} != expected {args.expected_version!r}"
            )
    if args.expected_commit:
        if manifest["git_commit"] != validate_git_commit(args.expected_commit):
            raise ValueError(
                f"manifest git_commit {manifest['git_commit']!r} != expected {args.expected_commit!r}"
            )

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Zero release-manifest.json (v1) generator and verifier")
    sub = parser.add_subparsers(dest="command", required=True)

    rec = sub.add_parser("record-artifact", help="Record per-target artifact metadata sidecar from build-info")
    rec.add_argument("--archive", required=True, help="Path to packaged archive (.tar.gz or .zip)")
    rec.add_argument("--build-info", required=True, help="Path to captured `zero build-info --json` output")
    rec.add_argument("--os", required=True, help="Target OS (linux, darwin, windows)")
    rec.add_argument("--arch", required=True, help="Target arch (amd64, arm64, x86_64, aarch64)")
    rec.add_argument("--abi", required=True, help="Target ABI (gnu, musl, msvc, darwin)")
    rec.add_argument("--binary-name", required=True, help="Binary filename inside archive (zero or zero.exe)")
    rec.add_argument("--target", help="Optional Rust target triple")
    rec.add_argument("--expected-version", help="Expected full version without leading 'v'")
    rec.add_argument("--git-commit", help="Expected full 40-char lowercase Git SHA")
    rec.add_argument("--output", required=True, help="Output *.meta.json path")
    rec.set_defaults(func=cmd_record_artifact)

    gen = sub.add_parser("generate", help="Generate release-manifest.json from staged artifacts and *.meta.json")
    gen.add_argument("--version", required=True, help="Release version without leading 'v'")
    gen.add_argument("--git-commit", required=True, help="Full 40-char lowercase Git SHA")
    gen.add_argument("--artifacts-dir", required=True, help="Directory holding release archives and .sha256 files")
    gen.add_argument("--meta", action="append", help="Explicit *.meta.json file(s); defaults to <artifacts-dir>/*.meta.json")
    gen.add_argument("--output", required=True, help="Output release-manifest.json path")
    gen.set_defaults(func=cmd_generate)

    ver = sub.add_parser("verify", help="Verify release-manifest.json and archive/binary SHA-256 digests")
    ver.add_argument("--manifest", required=True, help="Path to release-manifest.json")
    ver.add_argument("--artifacts-dir", required=True, help="Directory containing release archives and .sha256 files")
    ver.add_argument("--expected-version", help="Assert exact manifest version")
    ver.add_argument("--expected-commit", help="Assert exact manifest git_commit")
    ver.add_argument(
        "--strict",
        action="store_true",
        help="Require .sha256 sidecars for all artifacts and reject unexpected/unlisted files in artifacts-dir",
    )
    ver.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:  # noqa: BLE001
        print(f"release-manifest error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
