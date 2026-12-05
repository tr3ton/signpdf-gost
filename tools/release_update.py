"""Verify signed GitHub releases and stage portable Windows updates."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path, PurePosixPath
import os
import re
import shutil
import stat
import tempfile
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4
import zipfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


MANIFEST = "signpdf-release.json"
SIGNATURE = "signpdf-release.sig"
EXE = "SignPdfGost.Desktop.exe"
MAX_ARCHIVE = 500 * 1024 * 1024
MAX_EXPANDED = 1200 * 1024 * 1024
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+")
VERSION = re.compile(r"(0|[1-9]\d{0,7})\.(0|[1-9]\d{0,7})\.(0|[1-9]\d{0,7})(?:-beta\.(0|[1-9]\d{0,7}))?")
ALLOWED_HOSTS = {"api.github.com", "github.com", "release-assets.githubusercontent.com",
                 "objects.githubusercontent.com"}


def version_key(text):
    match = VERSION.fullmatch(text)
    if not match:
        raise ValueError(f"Unsupported release version: {text}")
    major, minor, patch, beta = match.groups()
    return int(major), int(minor), int(patch), beta is None, int(beta or 0)


def verify_manifest(data, signature, public_key, repo):
    key = serialization.load_pem_public_key(public_key)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Expected the configured P-256 release public key.")
    key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    release = json.loads(data)
    if release["schema"] != 1 or release["repository"] != repo or release["platform"] != "win-x64":
        raise ValueError("Release manifest is for another project or platform.")
    beta = not version_key(release["version"])[3]
    if release["channel"] != ("beta" if beta else "stable"):
        raise ValueError("Manifest release channel does not match the version.")
    asset = release["portable"]
    if re.fullmatch(r"[a-zA-Z0-9_.-]+\.zip", asset["name"]) is None:
        raise ValueError("Invalid archive name.")
    if not isinstance(asset["size"], int) or not 1 <= asset["size"] <= MAX_ARCHIVE:
        raise ValueError("Archive size is outside supported bounds.")
    if re.fullmatch(r"[a-f0-9]{64}", asset["sha256"]) is None:
        raise ValueError("Invalid release hash.")
    return release


def validate_url(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS
            or parsed.username or parsed.password or parsed.port not in (None, 443)):
        raise ValueError("Release download attempted to leave the supported GitHub hosts.")
    return url


class GitHubRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return super().redirect_request(request, response, code, message, headers, validate_url(new_url))


def open_github(url):
    request = Request(validate_url(url), headers={"User-Agent": "SignPDF-GOST-Update"})
    return build_opener(GitHubRedirects()).open(request, timeout=30)


def bounded_download(url, limit):
    with open_github(url) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Release response exceeded its expected size.")
    return data


def asset_url(assets, repo, tag, name):
    url = assets[name]["browser_download_url"]
    expected = f"/{repo}/releases/download/{quote(tag, safe='')}/{quote(name, safe='')}"
    parts = urlsplit(url)
    if parts.hostname != "github.com" or parts.path.lower() != expected.lower():
        raise ValueError("Release asset URL does not match the configured repository and tag.")
    return validate_url(url)


def check_github(repo, channel, current, public_key):
    if not REPOSITORY.fullmatch(repo):
        raise ValueError("Expected a configured owner/repository.")
    releases = json.loads(bounded_download(f"https://api.github.com/repos/{repo}/releases?per_page=30", 4 * 1024 * 1024))
    candidates = []
    for release in releases:
        candidate = release["tag_name"].removeprefix("v")
        if release["draft"] or not VERSION.fullmatch(candidate):
            continue
        if channel == "stable" and release["prerelease"]:
            continue
        if version_key(candidate) > version_key(current):
            candidates.append((version_key(candidate), candidate, release))
    for _, candidate, release in sorted(candidates, key=lambda row: row[0], reverse=True):
        assets = {asset["name"]: asset for asset in release["assets"]}
        if MANIFEST not in assets or SIGNATURE not in assets:
            continue
        tag = release["tag_name"]
        data = bounded_download(asset_url(assets, repo, tag, MANIFEST), 32 * 1024)
        signature = bounded_download(asset_url(assets, repo, tag, SIGNATURE), 1024)
        value = verify_manifest(data, signature, public_key, repo)
        if value["version"] != candidate or (value["channel"] == "beta") != release["prerelease"]:
            raise ValueError("GitHub release metadata conflicts with the signed manifest.")
        url = asset_url(assets, repo, tag, value["portable"]["name"])
        return value, url
    return None


def extract_portable(archive, target):
    total = 0
    roots = set()
    seen = set()
    reserved = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    reserved |= {kind + number for kind in ("COM", "LPT") for number in "123456789¹²³"}
    with zipfile.ZipFile(archive) as package:
        members = package.infolist()
        if not members or len(members) > 16000:
            raise ValueError("Unexpected number of archive entries.")
        for member in members:
            name = member.filename
            parts = PurePosixPath(name).parts
            if (not parts or name.startswith("/") or "\\" in name
                    or any(part in (".", "..") or part.endswith((".", " "))
                           or re.search(r'[<>:"|?*\x00-\x1f]', part)
                           or part.split(".")[0].upper() in reserved for part in parts)):
                raise ValueError("Package contains an unsafe path.")
            key = "/".join(parts).casefold()
            if key in seen or stat.S_ISLNK(member.external_attr >> 16):
                raise ValueError("Package contains an alias or duplicate path.")
            seen.add(key)
            roots.add(parts[0])
            total += member.file_size
            if len(roots) != 1 or total > MAX_EXPANDED:
                raise ValueError("Package structure or expanded size is unexpected.")
            output = target.joinpath(*parts)
            if member.is_dir():
                output.mkdir(parents=True, exist_ok=True)
            else:
                output.parent.mkdir(parents=True, exist_ok=True)
                with package.open(member) as source, output.open("xb") as file:
                    shutil.copyfileobj(source, file, 1024 * 1024)
    app = target / next(iter(roots))
    for relative in (EXE, "backend/SignPdfGost.exe", "python/python.exe", "tools/pdf_workbench.py"):
        if not (app / relative).is_file():
            raise ValueError(f"Portable package is missing {relative}.")
    return app


@contextmanager
def locked_state(root):
    import msvcrt

    root.mkdir(parents=True, exist_ok=True)
    with (root / ".update.lock").open("a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            yield root / "state.json"
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def replace_state(path, state):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(json.dumps(state, ensure_ascii=False).encode("utf-8"))
            file.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def state_at(path, current, running):
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {"current": {"version": current, "application": str(running.resolve())}, "previous": None}


def stage_archive(root, archive, release, current, running):
    asset = release["portable"]
    with archive.open("rb") as stream:
        if archive.stat().st_size != asset["size"] or hashlib.file_digest(stream, "sha256").hexdigest() != asset["sha256"]:
            raise ValueError("Archive does not match the signed release manifest.")
        # Keep the verified bytes in an immutable snapshot during extraction.
        stream.seek(0)
        with tempfile.TemporaryDirectory(prefix="stage-", dir=root) as work:
            snapshot = Path(work) / "checked.zip"
            with snapshot.open("xb") as copy:
                shutil.copyfileobj(stream, copy, 1024 * 1024)
            with snapshot.open("rb") as checked:
                if hashlib.file_digest(checked, "sha256").hexdigest() != asset["sha256"]:
                    raise ValueError("Archive changed during validation.")
            app = extract_portable(snapshot, Path(work) / "extract")
            with locked_state(root) as state_path:
                state = state_at(state_path, current, running)
                if version_key(release["version"]) <= max(version_key(current), version_key(state["current"]["version"])):
                    raise ValueError("Update would install an older or identical version.")
                destination = root / release["version"]
                if destination.exists():
                    # A rollback can leave this version on disk. Activate a fresh verified copy.
                    destination = root / f"{release['version']}-{uuid4().hex}"
                app.rename(destination)
                next_app = {"version": release["version"], "application": str(destination / EXE)}
                try:
                    replace_state(state_path, {"current": next_app, "previous": state["current"]})
                except Exception:
                    destination.rename(app)
                    raise
    return next_app


def rollback(root):
    with locked_state(root) as path:
        state = json.loads(path.read_text(encoding="utf-8"))
        previous = state["previous"]
        if previous is None or not Path(previous["application"]).is_file():
            raise ValueError("No previous application is available for rollback.")
        replace_state(path, {"current": previous, "previous": state["current"]})
    return previous


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "install", "rollback"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--current", required=True)
    parser.add_argument("--running", type=Path, required=True)
    parser.add_argument("--channel", choices=("stable", "beta"), default="stable")
    parser.add_argument("--expected-version")
    args = parser.parse_args()
    try:
        version_key(args.current)
        if args.command == "rollback":
            result = rollback(args.root)
        else:
            config = json.loads(args.config.read_text(encoding="utf-8-sig"))
            current = args.current
            recorded_state = args.root / "state.json"
            if recorded_state.is_file():
                staged_version = state_at(recorded_state, current, args.running)["current"]["version"]
                current = max(current, staged_version, key=version_key)
            result = check_github(config["repository"], args.channel, current,
                                  config["public_key_pem"].encode())
            if result is not None:
                release, url = result
                result = {"version": release["version"]}
                if args.command == "install":
                    if args.expected_version != release["version"]:
                        raise ValueError("The available release changed. Review it again before installing.")
                    args.root.mkdir(parents=True, exist_ok=True)
                    with tempfile.TemporaryDirectory(prefix="download-", dir=args.root) as temporary:
                        archive = Path(temporary) / "release.zip"
                        with open_github(url) as source, archive.open("xb") as file:
                            left = release["portable"]["size"]
                            while chunk := source.read(min(left + 1, 1024 * 1024)):
                                left -= len(chunk)
                                if left < 0:
                                    raise ValueError("Download exceeded the signed archive size.")
                                file.write(chunk)
                        result = stage_archive(args.root, archive, release, args.current, args.running)
        print(json.dumps(result))
    except Exception as error:
        parser.exit(1, f"{type(error).__name__}: {error}\n")


if __name__ == "__main__":
    main()
