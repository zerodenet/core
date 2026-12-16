#!/usr/bin/env python3
"""Isolated tests for scripts/release-manifest.py (schema v1 and SHA-256 integrity)."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "release-manifest.py"
SPEC = importlib.util.spec_from_file_location("release_manifest", SCRIPT_PATH)
assert SPEC and SPEC.loader
rm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rm)


def make_tar_gz(path: Path, binary_name: str, payload: bytes) -> tuple[str, str]:
    with tarfile.open(path, "w:gz") as tf:
        info = tarfile.TarInfo(name=binary_name)
        info.size = len(payload)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(payload))
    archive_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    binary_sha = hashlib.sha256(payload).hexdigest()
    Path(f"{path}.sha256").write_text(f"{archive_sha}  {path.name}\n", encoding="utf-8")
    return archive_sha, binary_sha


def make_zip(path: Path, binary_name: str, payload: bytes) -> tuple[str, str]:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(binary_name, payload)
        zf.writestr("wintun.dll", b"dummy-wintun")
    archive_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    binary_sha = hashlib.sha256(payload).hexdigest()
    Path(f"{path}.sha256").write_text(f"{archive_sha}  {path.name}\n", encoding="utf-8")
    return archive_sha, binary_sha


class ReleaseManifestTests(unittest.TestCase):
    def _stage_five_platforms(
        self,
        root: Path,
        *,
        version: str,
        commit: str,
    ) -> tuple[Path, list[Path]]:
        artifacts = root / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        matrix = [
            ("zero-linux-x86_64.tar.gz", "linux", "x86_64", "gnu", "zero", "x86_64-unknown-linux-gnu", False),
            ("zero-linux-x86_64-musl.tar.gz", "linux", "x86_64", "musl", "zero", "x86_64-unknown-linux-musl", False),
            ("zero-darwin-x86_64.tar.gz", "darwin", "x86_64", "darwin", "zero", "x86_64-apple-darwin", False),
            ("zero-darwin-aarch64.tar.gz", "darwin", "aarch64", "darwin", "zero", "aarch64-apple-darwin", False),
            ("zero-windows-x86_64.zip", "windows", "x86_64", "msvc", "zero.exe", "x86_64-pc-windows-msvc", True),
        ]
        metas: list[Path] = []
        for idx, (fname, os_name, arch, abi, bin_name, target, is_zip) in enumerate(matrix):
            archive_path = artifacts / fname
            payload = f"zero-binary-{fname}-{version}-{idx}".encode("utf-8")
            _, bin_sha = make_zip(archive_path, bin_name, payload) if is_zip else make_tar_gz(archive_path, bin_name, payload)
            build_info_path = root / f"{fname}.build-info.json"
            build_info_path.write_text(
                json.dumps(
                    {
                        "product": "zero",
                        "version": version,
                        "build_id": version,
                        "git_commit": commit,
                        "target": target,
                        "os": os_name,
                        "arch": rm.normalize_arch(arch),
                        "abi": abi,
                        "features": ["trojan", "vless", "vless", "wireguard"],
                        "binary_sha256": bin_sha,
                    }
                ),
                encoding="utf-8",
            )
            meta_path = artifacts / f"{fname}.meta.json"
            rc = rm.main(
                [
                    "record-artifact",
                    "--archive",
                    str(archive_path),
                    "--build-info",
                    str(build_info_path),
                    "--os",
                    os_name,
                    "--arch",
                    arch,
                    "--abi",
                    abi,
                    "--binary-name",
                    bin_name,
                    "--target",
                    target,
                    "--expected-version",
                    version,
                    "--git-commit",
                    commit,
                    "--output",
                    str(meta_path),
                ]
            )
            self.assertEqual(rc, 0)
            metas.append(meta_path)
        return artifacts, metas

    def _generate_and_clean_metas(self, artifacts: Path, *, version: str, commit: str) -> Path:
        manifest_path = artifacts / "release-manifest.json"
        rc = rm.main(
            [
                "generate",
                "--version",
                version,
                "--git-commit",
                commit,
                "--artifacts-dir",
                str(artifacts),
                "--output",
                str(manifest_path),
            ]
        )
        self.assertEqual(rc, 0)
        for meta in artifacts.glob("*.meta.json"):
            meta.unlink()
        return manifest_path

    def test_generate_and_strictly_verify_stable_dev_and_rc_versions(self) -> None:
        commit = "7dbf6f543fa04cce8e7c5e920b2fba6b75d8f3f1"
        for version in ("0.0.3", "0.0.3-dev.202612160400", "0.0.3-rc.202612160400"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                artifacts, _ = self._stage_five_platforms(root, version=version, commit=commit)
                manifest_path = self._generate_and_clean_metas(artifacts, version=version, commit=commit)
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                self.assertEqual(manifest["schema_version"], 1)
                self.assertEqual(manifest["product"], "zero")
                self.assertEqual(manifest["version"], version)
                self.assertEqual(manifest["git_commit"], commit)
                self.assertEqual(len(manifest["artifacts"]), 5)

                by_name = {a["name"]: a for a in manifest["artifacts"]}
                self.assertEqual(by_name["zero-linux-x86_64-musl.tar.gz"]["arch"], "amd64")
                self.assertEqual(by_name["zero-linux-x86_64-musl.tar.gz"]["abi"], "musl")
                self.assertEqual(by_name["zero-darwin-aarch64.tar.gz"]["arch"], "arm64")
                self.assertEqual(by_name["zero-darwin-aarch64.tar.gz"]["os"], "darwin")
                self.assertEqual(by_name["zero-windows-x86_64.zip"]["binary_name"], "zero.exe")
                self.assertEqual(
                    by_name["zero-linux-x86_64-musl.tar.gz"]["features"],
                    ["trojan", "vless", "wireguard"],
                )

                rc = rm.main(
                    [
                        "verify",
                        "--manifest",
                        str(manifest_path),
                        "--artifacts-dir",
                        str(artifacts),
                        "--expected-version",
                        version,
                        "--expected-commit",
                        commit,
                        "--strict",
                    ]
                )
                self.assertEqual(rc, 0)

    def test_rejects_invalid_version_commit_and_uppercase_sha256(self) -> None:
        with self.assertRaises(ValueError):
            rm.validate_version("v0.0.3")
        with self.assertRaises(ValueError):
            rm.validate_git_commit("0123456")
        with self.assertRaises(ValueError):
            rm.validate_git_commit("A" * 40)
        with self.assertRaises(ValueError):
            rm.validate_sha256("A" * 64, "sha256")

    def test_detects_tampered_archive_sidecar_and_extracted_binary(self) -> None:
        commit = "0123456789abcdef0123456789abcdef01234567"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts, _ = self._stage_five_platforms(root, version="0.0.3", commit=commit)
            manifest_path = self._generate_and_clean_metas(artifacts, version="0.0.3", commit=commit)
            target_archive = artifacts / "zero-linux-x86_64-musl.tar.gz"
            target_sidecar = artifacts / "zero-linux-x86_64-musl.tar.gz.sha256"
            original_archive = target_archive.read_bytes()
            original_sidecar = target_sidecar.read_text(encoding="utf-8")

            # 1. Tamper archive bytes -> archive SHA-256 mismatch.
            target_archive.write_bytes(original_archive + b"\x00")
            self.assertNotEqual(
                rm.main(["verify", "--manifest", str(manifest_path), "--artifacts-dir", str(artifacts), "--strict"]),
                0,
            )
            target_archive.write_bytes(original_archive)

            # 2. Corrupt sidecar digest -> sidecar mismatch.
            target_sidecar.write_text(f"{'0' * 64}  {target_archive.name}\n", encoding="utf-8")
            self.assertNotEqual(
                rm.main(["verify", "--manifest", str(manifest_path), "--artifacts-dir", str(artifacts), "--strict"]),
                0,
            )
            target_sidecar.write_text(original_sidecar, encoding="utf-8")

            # 3. Missing sidecar -> fails under --strict, allowed in non-strict single-manifest verify.
            target_sidecar.unlink()
            self.assertNotEqual(
                rm.main(["verify", "--manifest", str(manifest_path), "--artifacts-dir", str(artifacts), "--strict"]),
                0,
            )
            self.assertEqual(
                rm.main(["verify", "--manifest", str(manifest_path), "--artifacts-dir", str(artifacts)]),
                0,
            )
            target_sidecar.write_text(original_sidecar, encoding="utf-8")

            # 4. Repack archive with modified binary and update archive sha256/size in manifest
            #    while leaving binary_sha256 untouched -> binary SHA-256 mismatch must be caught.
            new_archive_sha, _ = make_tar_gz(target_archive, "zero", b"tampered-binary-payload")
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            for item in manifest["artifacts"]:
                if item["name"] == target_archive.name:
                    item["sha256"] = new_archive_sha
                    item["size"] = target_archive.stat().st_size
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            self.assertNotEqual(
                rm.main(["verify", "--manifest", str(manifest_path), "--artifacts-dir", str(artifacts), "--strict"]),
                0,
            )

    def test_strict_verify_rejects_unlisted_stray_files_and_build_info_mismatch(self) -> None:
        commit = "fedcba9876543210fedcba9876543210fedcba98"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts, _ = self._stage_five_platforms(root, version="0.0.3", commit=commit)
            manifest_path = self._generate_and_clean_metas(artifacts, version="0.0.3", commit=commit)

            # Stray unlisted file (e.g. leftover .meta.json or .minisig) fails --strict.
            stray = artifacts / "release-manifest.json.minisig"
            stray.write_text("stale\n", encoding="utf-8")
            self.assertNotEqual(
                rm.main(["verify", "--manifest", str(manifest_path), "--artifacts-dir", str(artifacts), "--strict"]),
                0,
            )
            stray.unlink()
            self.assertEqual(
                rm.main(["verify", "--manifest", str(manifest_path), "--artifacts-dir", str(artifacts), "--strict"]),
                0,
            )

            # record-artifact rejects mismatched OS/ABI/binary_sha256 in build-info.
            archive_path = artifacts / "zero-linux-x86_64-musl.tar.gz"
            bad_info = root / "bad-build-info.json"
            bad_info.write_text(
                json.dumps(
                    {
                        "product": "zero",
                        "version": "0.0.3",
                        "git_commit": commit,
                        "os": "linux",
                        "arch": "amd64",
                        "abi": "gnu",  # mismatches --abi musl
                        "features": ["vless"],
                    }
                ),
                encoding="utf-8",
            )
            rc = rm.main(
                [
                    "record-artifact",
                    "--archive",
                    str(archive_path),
                    "--build-info",
                    str(bad_info),
                    "--os",
                    "linux",
                    "--arch",
                    "amd64",
                    "--abi",
                    "musl",
                    "--binary-name",
                    "zero",
                    "--expected-version",
                    "0.0.3",
                    "--git-commit",
                    commit,
                    "--output",
                    str(root / "out.meta.json"),
                ]
            )
            self.assertNotEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
