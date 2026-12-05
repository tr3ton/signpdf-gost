"""Verify release authenticity checks, staging and rollback without a network."""

import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import release_update as updates


def make_archive(path, additional=None):
    with zipfile.ZipFile(path, "w") as archive:
        for relative in (updates.EXE, "backend/SignPdfGost.exe", "python/python.exe", "tools/pdf_workbench.py"):
            archive.writestr(f"signpdf/{relative}", b"synthetic release component")
        if additional:
            archive.writestr(additional, b"synthetic entry")


def check_offline():
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    repo = "example/signpdf"
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        archive = root / "portable.zip"
        make_archive(archive)
        payload = {
            "schema": 1, "repository": repo, "platform": "win-x64", "version": "0.2.0", "channel": "stable",
            "portable": {"name": archive.name, "size": archive.stat().st_size,
                         "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()},
        }
        encoded = json.dumps(payload).encode()
        signature = key.sign(encoded, ec.ECDSA(hashes.SHA256()))
        assert updates.verify_manifest(encoded, signature, public, repo) == payload
        try:
            updates.verify_manifest(encoded.replace(b"0.2.0", b"0.3.0"), signature, public, repo)
        except InvalidSignature:
            pass
        else:
            raise AssertionError("Modified manifest was accepted.")
        try:
            updates.verify_manifest(encoded, signature, public, "wrong/channel")
        except ValueError:
            pass
        else:
            raise AssertionError("Different repository was accepted.")

        existing = root / updates.EXE
        existing.write_bytes(b"running version")
        store = root / "releases"
        store.mkdir()
        corrupt = root / "corrupt.zip"
        corrupt.write_bytes(archive.read_bytes()[:-1] + b"\0\1")
        try:
            updates.stage_archive(store, corrupt, payload, "0.1.0", existing)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid archive was accepted")
        assert not (store / "state.json").exists()
        staged = updates.stage_archive(store, archive, payload, "0.1.0", existing)
        assert Path(staged["application"]).is_file() and existing.read_bytes() == b"running version"
        assert Path(updates.rollback(store)["application"]) == existing.resolve()
        assert updates.rollback(store)["application"] == staged["application"]
        assert Path(updates.rollback(store)["application"]) == existing.resolve()
        Path(staged["application"]).write_bytes(b"modified old installation")
        installed_again = updates.stage_archive(store, archive, payload, "0.1.0", existing)
        assert installed_again["application"] != staged["application"]
        assert Path(installed_again["application"]).read_bytes() == b"synthetic release component"
        assert Path(staged["application"]).read_bytes() == b"modified old installation"
        assert Path(updates.rollback(store)["application"]) == existing.resolve()
        for unsafe in ("signpdf/../escape", "signpdf/aux.txt", "signpdf/C:stream", "signpdf/backend/SIGNPDFGOST.EXE"):
            nasty = root / "unsafe.zip"
            make_archive(nasty, unsafe)
            with tempfile.TemporaryDirectory() as staging:
                try:
                    updates.extract_portable(nasty, Path(staging))
                except ValueError:
                    pass
                else:
                    raise AssertionError(f"Unsafe archive path was accepted: {unsafe}")


def check_channels():
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    repo = "example/signpdf"
    old_download = updates.bounded_download
    responses = {}
    releases = []
    for version, prerelease in (("0.3.0-beta.2", True), ("0.2.0", False)):
        base = f"https://github.com/{repo}/releases/download/v{version}/"
        archive = "portable.zip"
        manifest = {
            "schema": 1, "repository": repo, "platform": "win-x64", "version": version,
            "channel": "beta" if prerelease else "stable",
            "portable": {"name": archive, "size": 1, "sha256": "0" * 64},
        }
        body = json.dumps(manifest).encode()
        responses[base + updates.MANIFEST] = body
        responses[base + updates.SIGNATURE] = key.sign(body, ec.ECDSA(hashes.SHA256()))
        releases.append({"tag_name": "v" + version, "draft": False, "prerelease": prerelease,
                         "assets": [{"name": name, "browser_download_url": base + name}
                                    for name in (updates.MANIFEST, updates.SIGNATURE, archive)]})
    responses[f"https://api.github.com/repos/{repo}/releases?per_page=30"] = json.dumps(releases).encode()
    updates.bounded_download = lambda url, limit: responses[url]
    try:
        stable, _ = updates.check_github(repo, "stable", "0.1.0", public)
        beta, _ = updates.check_github(repo, "beta", "0.1.0", public)
        assert stable["version"] == "0.2.0"
        assert beta["version"] == "0.3.0-beta.2"
        assert updates.check_github(repo, "stable", "0.2.0", public) is None
        try:
            updates.validate_url("http://github.com/example/signpdf")
        except ValueError:
            pass
        else:
            raise AssertionError("Unencrypted update was allowed")
    finally:
        updates.bounded_download = old_download


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    check_offline()
    check_channels()
    print("PASS: release signing, stable/beta, corruption, unsafe paths and reversible staging.")
