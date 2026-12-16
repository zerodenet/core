#!/usr/bin/env python3
"""Isolated tests for scripts/release-manifest.py (schema v1, hashes, Minisign)."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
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

    def test_generate_and_verify_stable_and_dev_versions(self) -> None:
        commit = "7dbf6f543fa04cce8e7c5e920b2fba6b75d8f3f1"
        for version in ("0.0.3", "0.0.3-dev.202612160400", "0.0.3-rc.202612160400"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                artifacts, _ = self._stage_five_platforms(root, version=version, commit=commit)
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
                    ]
                )
                self.assertEqual(rc, 0)

    def test_rejects_v_prefix_and_tampered_archives(self) -> None:
        commit = "0123456789abcdef0123456789abcdef01234567"
        with self.assertRaises(ValueError):
            rm.validate_version("v0.0.3")
        with self.assertRaises(ValueError):
            rm.validate_git_commit("0123456")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts, _ = self._stage_five_platforms(root, version="0.0.3", commit=commit)
            manifest_path = artifacts / "release-manifest.json"
            self.assertEqual(
                rm.main(
                    [
                        "generate",
                        "--version",
                        "0.0.3",
                        "--git-commit",
                        commit,
                        "--artifacts-dir",
                        str(artifacts),
                        "--output",
                        str(manifest_path),
                    ]
                ),
                0,
            )

            # Tamper with archive bytes -> verification must fail.
            target_archive = artifacts / "zero-linux-x86_64-musl.tar.gz"
            target_archive.write_bytes(target_archive.read_bytes() + b"\x00")
            self.assertNotEqual(
                rm.main(
                    [
                        "verify",
                        "--manifest",
                        str(manifest_path),
                        "--artifacts-dir",
                        str(artifacts),
                    ]
                ),
                0,
            )

    def test_minisign_ed_and_prehashed_signing_verification_and_tamper_rejection(self) -> None:
        commit = "abcdef0123456789abcdef0123456789abcdef01"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts, _ = self._stage_five_platforms(root, version="0.0.3", commit=commit)
            manifest_path = artifacts / "release-manifest.json"
            self.assertEqual(
                rm.main(
                    [
                        "generate",
                        "--version",
                        "0.0.3",
                        "--git-commit",
                        commit,
                        "--artifacts-dir",
                        str(artifacts),
                        "--output",
                        str(manifest_path),
                    ]
                ),
                0,
            )
            manifest_bytes = manifest_path.read_bytes()

            seed = hashlib.sha256(b"isolated-test-seed-not-production").digest()
            key_id = b"\x11\x22\x33\x44\x55\x66\x77\x88"
            pubkey = rm._ed25519_public_from_seed(seed)
            pubkey_text = rm.format_minisign_public_key(key_id, pubkey)
            pubkey_path = root / "test.pub"
            pubkey_path.write_text(pubkey_text, encoding="utf-8")

            for prehashed in (True, False):
                sig_text = rm.sign_minisign_ephemeral(
                    manifest_bytes, seed, key_id, prehashed=prehashed
                )
                sig_path = artifacts / "release-manifest.json.minisig"
                sig_path.write_text(sig_text, encoding="utf-8")

                self.assertEqual(
                    rm.main(
                        [
                            "verify",
                            "--manifest",
                            str(manifest_path),
                            "--artifacts-dir",
                            str(artifacts),
                            "--signature",
                            str(sig_path),
                            "--pubkey-file",
                            str(pubkey_path),
                        ]
                    ),
                    0,
                )

                # If real `minisign` CLI is installed (e.g. Ubuntu CI), cross-verify!
                if shutil.which("minisign"):
                    rm.verify_with_minisign_cli(manifest_path, sig_path, pubkey_text)

                # Wrong public key must fail.
                other_seed = hashlib.sha256(b"other-test-seed").digest()
                other_pub = rm.format_minisign_public_key(key_id, rm._ed25519_public_from_seed(other_seed))
                with self.assertRaises(ValueError):
                    rm.verify_minisign_signature(manifest_bytes, sig_text, other_pub)

                # Wrong key ID must fail.
                wrong_id_pub = rm.format_minisign_public_key(b"\x99" * 8, pubkey)
                with self.assertRaises(ValueError):
                    rm.verify_minisign_signature(manifest_bytes, sig_text, wrong_id_pub)

                # 1-byte tampered manifest must fail.
                tampered = manifest_bytes + b" "
                with self.assertRaises(ValueError):
                    rm.verify_minisign_signature(tampered, sig_text, pubkey_text)

                # Tampered trusted comment must fail global signature check.
                tampered_sig = sig_text.replace("file:release-manifest.json", "file:evil.json")
                with self.assertRaises(ValueError):
                    rm.verify_minisign_signature(manifest_bytes, tampered_sig, pubkey_text)

    def test_minisign_cli_roundtrip_when_installed(self) -> None:
        minisign_bin = shutil.which("minisign")
        if not minisign_bin:
            self.skipTest("minisign CLI not installed on this host")

        commit = "fedcba9876543210fedcba9876543210fedcba98"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts, _ = self._stage_five_platforms(root, version="0.0.3", commit=commit)
            manifest_path = artifacts / "release-manifest.json"
            self.assertEqual(
                rm.main(
                    [
                        "generate",
                        "--version",
                        "0.0.3",
                        "--git-commit",
                        commit,
                        "--artifacts-dir",
                        str(artifacts),
                        "--output",
                        str(manifest_path),
                    ]
                ),
                0,
            )

            sec_path = root / "ephemeral.key"
            pub_path = root / "ephemeral.pub"
            sig_path = artifacts / "release-manifest.json.minisig"
            subprocess.run(
                [minisign_bin, "-G", "-W", "-s", str(sec_path), "-p", str(pub_path)],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                [
                    minisign_bin,
                    "-S",
                    "-s",
                    str(sec_path),
                    "-m",
                    str(manifest_path),
                    "-x",
                    str(sig_path),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            # Verify with BOTH our pure-Python verifier AND minisign -V!
            rc = rm.main(
                [
                    "verify",
                    "--manifest",
                    str(manifest_path),
                    "--artifacts-dir",
                    str(artifacts),
                    "--signature",
                    str(sig_path),
                    "--pubkey-file",
                    str(pub_path),
                    "--require-minisign-cli",
                ]
            )
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
