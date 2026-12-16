#!/usr/bin/env python3
"""Generate and verify Zero release-manifest.json (v1) and Minisign signatures.

Immutable release contract:
- Preserves existing release archive filenames and `<archive>.sha256` files.
- Produces canonical `release-manifest.json` (schema_version = 1) with full
  version (no leading `v`, preserving `-dev.*`/`-rc.*`), 40-char lowercase Git
  SHA, normalized OS/arch/ABI, compiled features, archive SHA-256, and
  extracted binary SHA-256.
- Verifies `release-manifest.json.minisig` against the raw bytes of
  `release-manifest.json` using RFC 8032 Ed25519 (supporting both Minisign
  legacy `Ed` and prehashed `ED` signatures) and/or the `minisign` CLI.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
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


def validate_version(version: str) -> str:
    if not isinstance(version, str) or version.startswith("v") or not VERSION_RE.match(version):
        raise ValueError(
            f"invalid release version {version!r}: must not carry 'v' prefix and must match semver"
        )
    return version


def validate_git_commit(commit: str) -> str:
    if not isinstance(commit, str) or not FULL_SHA_RE.match(commit):
        raise ValueError(f"invalid git_commit {commit!r}: expected 40-char lowercase hex SHA")
    return commit


def validate_sha256(digest: str, label: str) -> str:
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
    digest = validate_sha256(parts[0].lower(), f"{sidecar_path.name} digest")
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


def verify_manifest_against_artifacts(manifest: dict[str, Any], artifacts_dir: Path) -> None:
    validate_manifest_schema(manifest)
    for item in manifest["artifacts"]:
        archive_path = artifacts_dir / item["name"]
        if not archive_path.is_file():
            raise ValueError(f"missing artifact file: {archive_path}")
        actual_sha256, actual_size = sha256_file(archive_path)
        if actual_sha256 != item["sha256"]:
            raise ValueError(
                f"archive SHA-256 mismatch for {item['name']}: manifest={item['sha256']} actual={actual_sha256}"
            )
        if "size" in item and item["size"] != actual_size:
            raise ValueError(
                f"archive size mismatch for {item['name']}: manifest={item['size']} actual={actual_size}"
            )
        sidecar = artifacts_dir / f"{item['name']}.sha256"
        if sidecar.is_file():
            sidecar_sha = parse_sha256_sidecar(sidecar, item["name"])
            if sidecar_sha != item["sha256"]:
                raise ValueError(
                    f"checksum sidecar mismatch for {item['name']}: sidecar={sidecar_sha} manifest={item['sha256']}"
                )
        actual_bin_sha, actual_bin_size = extract_binary_sha256(archive_path, item["binary_name"])
        if actual_bin_sha != item["binary_sha256"]:
            raise ValueError(
                f"binary SHA-256 mismatch for {item['name']} ({item['binary_name']}): "
                f"manifest={item['binary_sha256']} actual={actual_bin_sha}"
            )
        if "binary_size" in item and item["binary_size"] != actual_bin_size:
            raise ValueError(
                f"binary size mismatch for {item['name']}: manifest={item['binary_size']} actual={actual_bin_size}"
            )


# ── Pure-Python RFC 8032 Ed25519 & Minisign Verification ──────────────
# Keeps manifest signature verification self-contained without third-party
# Python dependencies, while remaining 100% wire-compatible with `minisign`.

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_GY = (4 * pow(5, _P - 2, _P)) % _P


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_GX = _xrecover(_GY)
_G = (_GX, _GY, 1, (_GX * _GY) % _P)
_ZERO_POINT = (0, 1, 1, 0)


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    q = _ZERO_POINT
    p = point
    while scalar > 0:
        if scalar & 1:
            q = _point_add(q, p)
        p = _point_add(p, p)
        scalar >>= 1
    return q


def _point_encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def _point_decode(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise ValueError("Ed25519 point must be 32 bytes")
    y_sign = int.from_bytes(raw, "little")
    sign = (y_sign >> 255) & 1
    y = y_sign & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("invalid Ed25519 point y coordinate")
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x2 = (u * pow(v, _P - 2, _P)) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        raise ValueError("Ed25519 point not on curve")
    if x == 0 and sign == 1:
        raise ValueError("invalid Ed25519 point sign")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _ed25519_public_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _point_encode(_point_mul(a, _G))


def _ed25519_sign(seed: bytes, message: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pk = _point_encode(_point_mul(a, _G))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _point_encode(_point_mul(r, _G))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def _ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_pt = _point_decode(public_key)
        r_pt = _point_decode(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    lhs = _point_mul(s, _G)
    rhs = _point_add(r_pt, _point_mul(k, a_pt))
    return _point_encode(lhs) == _point_encode(rhs)


def parse_minisign_public_key(raw: str) -> tuple[bytes, bytes]:
    """Parse a Minisign public key (file contents or single base64 RW... line).

    Returns `(key_id_8_bytes, ed25519_pubkey_32_bytes)`.
    """
    lines = [line.strip() for line in raw.strip().splitlines() if line.strip()]
    if not lines:
        raise ValueError("empty Minisign public key")
    if len(lines) == 1:
        b64 = lines[0]
    elif len(lines) == 2 and lines[0].startswith("untrusted comment:"):
        b64 = lines[1]
    else:
        raise ValueError("invalid Minisign public key format")
    decoded = base64.b64decode(b64, validate=True)
    if len(decoded) != 42:
        raise ValueError(f"invalid Minisign public key length: {len(decoded)} (expected 42)")
    if decoded[:2] != b"Ed":
        raise ValueError(f"unsupported Minisign public key algorithm: {decoded[:2]!r}")
    return decoded[2:10], decoded[10:42]


def parse_minisign_signature(raw: str) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    """Parse a 4-line `.minisig` file.

    Returns `(sig_alg_2B, key_id_8B, signature_64B, trusted_comment_bytes, global_sig_64B)`.
    """
    lines = [line.rstrip("\r\n") for line in raw.splitlines() if line.strip()]
    if len(lines) != 4:
        raise ValueError(f"Minisign signature must have 4 non-empty lines, got {len(lines)}")
    if not lines[0].startswith("untrusted comment:"):
        raise ValueError("Minisign signature line 1 must start with 'untrusted comment:'")
    sig_blob = base64.b64decode(lines[1].strip(), validate=True)
    if len(sig_blob) != 74:
        raise ValueError(f"invalid Minisign signature blob length: {len(sig_blob)} (expected 74)")
    sig_alg = sig_blob[:2]
    if sig_alg not in (b"Ed", b"ED"):
        raise ValueError(f"unsupported Minisign signature algorithm: {sig_alg!r}")
    key_id = sig_blob[2:10]
    signature = sig_blob[10:74]

    trusted_prefix = "trusted comment: "
    if not lines[2].startswith(trusted_prefix):
        raise ValueError("Minisign signature line 3 must start with 'trusted comment: '")
    trusted_comment = lines[2][len(trusted_prefix) :].encode("utf-8")

    global_sig = base64.b64decode(lines[3].strip(), validate=True)
    if len(global_sig) != 64:
        raise ValueError(f"invalid Minisign global signature length: {len(global_sig)} (expected 64)")

    return sig_alg, key_id, signature, trusted_comment, global_sig


def verify_minisign_signature(manifest_bytes: bytes, sig_text: str, pubkey_text: str) -> None:
    pub_key_id, pub_key = parse_minisign_public_key(pubkey_text)
    sig_alg, sig_key_id, signature, trusted_comment, global_sig = parse_minisign_signature(sig_text)
    if sig_key_id != pub_key_id:
        raise ValueError(
            f"Minisign key ID mismatch: signature={sig_key_id.hex()} pubkey={pub_key_id.hex()}"
        )
    payload = hashlib.blake2b(manifest_bytes, digest_size=64).digest() if sig_alg == b"ED" else manifest_bytes
    if not _ed25519_verify(pub_key, payload, signature):
        raise ValueError("Minisign primary signature verification failed")
    if not _ed25519_verify(pub_key, signature + trusted_comment, global_sig):
        raise ValueError("Minisign trusted-comment global signature verification failed")


def format_minisign_public_key(key_id: bytes, pubkey: bytes, comment: str = "minisign public key") -> str:
    if len(key_id) != 8 or len(pubkey) != 32:
        raise ValueError("invalid key_id or pubkey length")
    b64 = base64.b64encode(b"Ed" + key_id + pubkey).decode("ascii")
    return f"untrusted comment: {comment}\n{b64}\n"


def sign_minisign_ephemeral(
    manifest_bytes: bytes,
    seed: bytes,
    key_id: bytes,
    *,
    prehashed: bool = True,
    untrusted_comment: str = "signature from zero test key",
    trusted_comment: str = "timestamp:0\tfile:release-manifest.json",
) -> str:
    """Create a wire-compatible Minisign signature from a 32-byte Ed25519 seed (tests only)."""
    if len(seed) != 32 or len(key_id) != 8:
        raise ValueError("invalid seed or key_id length")
    sig_alg = b"ED" if prehashed else b"Ed"
    payload = hashlib.blake2b(manifest_bytes, digest_size=64).digest() if prehashed else manifest_bytes
    sig = _ed25519_sign(seed, payload)
    global_sig = _ed25519_sign(seed, sig + trusted_comment.encode("utf-8"))
    sig_b64 = base64.b64encode(sig_alg + key_id + sig).decode("ascii")
    global_b64 = base64.b64encode(global_sig).decode("ascii")
    return (
        f"untrusted comment: {untrusted_comment}\n"
        f"{sig_b64}\n"
        f"trusted comment: {trusted_comment}\n"
        f"{global_b64}\n"
    )


def verify_with_minisign_cli(manifest_path: Path, signature_path: Path, pubkey_text: str) -> None:
    minisign_bin = shutil.which("minisign")
    if not minisign_bin:
        raise RuntimeError("`minisign` binary not found in PATH")
    lines = [line.strip() for line in pubkey_text.strip().splitlines() if line.strip()]
    raw_pubkey = lines[-1]
    res = subprocess.run(
        [
            minisign_bin,
            "-V",
            "-P",
            raw_pubkey,
            "-m",
            str(manifest_path),
            "-x",
            str(signature_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise ValueError(
            f"minisign CLI verification failed (exit {res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
        )


def load_pubkey_text(pubkey: str | None, pubkey_file: Path | None) -> str:
    if pubkey and pubkey_file:
        raise ValueError("specify only one of --pubkey or --pubkey-file")
    if pubkey_file:
        return pubkey_file.read_text(encoding="utf-8")
    if pubkey:
        return pubkey
    raise ValueError("public key required (--pubkey or --pubkey-file)")


def cmd_record_artifact(args: argparse.Namespace) -> int:
    build_info_raw = Path(args.build_info).read_text(encoding="utf-8")
    build_info = parse_build_info(build_info_raw)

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

    features = normalize_features(build_info.get("features", []))
    if not features:
        raise ValueError("build-info reported no compiled features")

    entry = build_artifact_entry(
        archive_path=Path(args.archive),
        os_name=args.os,
        arch_name=args.arch,
        abi_name=args.abi,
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
    verify_manifest_against_artifacts(manifest, Path(args.artifacts_dir))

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

    if args.signature:
        sig_path = Path(args.signature)
        pubkey_text = load_pubkey_text(args.pubkey, Path(args.pubkey_file) if args.pubkey_file else None)
        sig_text = sig_path.read_text(encoding="utf-8")
        verify_minisign_signature(manifest_bytes, sig_text, pubkey_text)
        if args.require_minisign_cli:
            verify_with_minisign_cli(manifest_path, sig_path, pubkey_text)
    elif args.pubkey or args.pubkey_file or args.require_minisign_cli:
        raise ValueError("--signature is required when verifying a public key")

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

    ver = sub.add_parser("verify", help="Verify release-manifest.json, archive/binary SHA-256s, and optional Minisign signature")
    ver.add_argument("--manifest", required=True, help="Path to release-manifest.json")
    ver.add_argument("--artifacts-dir", required=True, help="Directory containing release archives and .sha256 files")
    ver.add_argument("--expected-version", help="Assert exact manifest version")
    ver.add_argument("--expected-commit", help="Assert exact manifest git_commit")
    ver.add_argument("--signature", help="Path to release-manifest.json.minisig")
    ver.add_argument("--pubkey", help="Inline Minisign public key string (RW...)")
    ver.add_argument("--pubkey-file", help="Path to Minisign .pub file")
    ver.add_argument("--require-minisign-cli", action="store_true", help="Also verify signature with the `minisign` CLI")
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
