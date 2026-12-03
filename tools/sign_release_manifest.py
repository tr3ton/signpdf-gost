"""Create a detached P-256 signature for a Windows release manifest."""

import argparse
import getpass
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from release_update import MANIFEST, REPOSITORY, SIGNATURE, verify_manifest, version_key
from pdf_workbench import save_new


def file_entry(path):
    with path.open("rb") as stream:
        return {"name": path.name, "size": path.stat().st_size,
                "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--portable", required=True, type=Path)
    parser.add_argument("--msi", type=Path)
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--encrypted-key", action="store_true")
    args = parser.parse_args()
    if not REPOSITORY.fullmatch(args.repo):
        parser.error("Expected owner/repository.")
    channel = "stable" if version_key(args.version)[3] else "beta"
    password = getpass.getpass("Release key password: ").encode() if args.encrypted_key else None
    private_key = serialization.load_pem_private_key(args.key.read_bytes(), password)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):
        parser.error("Expected a P-256 private key.")
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    manifest = {
        "schema": 1, "repository": args.repo, "platform": "win-x64",
        "version": args.version, "channel": channel, "portable": file_entry(args.portable),
    }
    if args.msi is not None:
        manifest["msi"] = file_entry(args.msi)
    encoded = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode()
    signature = private_key.sign(encoded, ec.ECDSA(hashes.SHA256()))
    verify_manifest(encoded, signature, public_key, args.repo)
    paths = (args.output / MANIFEST, args.output / SIGNATURE)
    if any(path.exists() for path in paths):
        parser.error("Output manifest or signature already exists.")
    save_new(paths[0], encoded)
    save_new(paths[1], signature)


if __name__ == "__main__":
    main()
