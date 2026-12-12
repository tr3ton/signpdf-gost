"""Plan and run a local PDF signing queue from a reviewable manifest."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import uuid

from pdf_workbench import SigningAuthenticationError, SigningCancelled, read_stamp, save_new, sign_pdf


def canonical(path):
    return os.path.normcase(str(path.resolve()))


def digest_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def files_for(source, destination, recursive):
    if source.is_file():
        if source.suffix.lower() != ".pdf":
            raise ValueError(f"Expected a PDF file: {source}")
        yield source, Path(source.name)
        return
    if not source.is_dir():
        raise ValueError(f"Input is neither a PDF nor a folder: {source}")
    for directory, subdirs, names in os.walk(source, followlinks=False):
        folder = Path(directory)
        subdirs[:] = sorted(
            name for name in subdirs
            if recursive and (folder / name).resolve() == folder / name
            and not (folder / name).is_relative_to(destination)
        )
        for name in sorted(names, key=str.casefold):
            path = folder / name
            if (path.suffix.lower() == ".pdf" and path.resolve() == path
                    and not path.is_relative_to(destination)):
                yield path, path.relative_to(source)


def target_for(folder, relative):
    relative = Path(relative)
    if relative.is_absolute() or relative.drive or ".." in relative.parts or relative.suffix.lower() != ".pdf":
        raise ValueError("Invalid relative output PDF path.")
    candidate = folder / relative
    if not candidate.resolve().is_relative_to(folder):
        raise ValueError("Output must remain inside the selected destination.")
    return candidate


def plan_batch(inputs, destination, *, recursive=True, suffix="-test-signed", page=1,
               viewport_box=None, stamp=None):
    if not suffix or any(char in suffix for char in ':/\\*?"<>|') or suffix.endswith((" ", ".")):
        raise ValueError("Invalid filename suffix.")
    if page < 1:
        raise ValueError("Page numbers start at 1.")
    destination = destination.resolve()
    rows = []
    destinations = set()
    seen_inputs = set()
    for entry in inputs:
        root = entry.resolve(strict=True)
        if root == destination:
            raise ValueError("Choose a destination different from the source folder.")
        for path, relative in files_for(root, destination, recursive):
            identity = canonical(path)
            if identity in seen_inputs:
                continue
            seen_inputs.add(identity)
            relative_target = relative.with_name(relative.stem + suffix + ".pdf")
            target = target_for(destination, relative_target)
            row = {
                "input": str(path),
                "output": str(relative_target),
                "sha256": None,
                "selected": True,
                "issue": None,
            }
            if canonical(target) in destinations or target.exists():
                row.update(selected=False, issue="output_exists_or_collides")
            elif target.resolve() == path.resolve():
                row.update(selected=False, issue="same_input_and_output")
            else:
                try:
                    row["sha256"] = digest_file(path)
                except OSError:
                    row.update(selected=False, issue="input_unreadable")
            destinations.add(canonical(target))
            rows.append(row)
    if not rows:
        raise ValueError("No matching PDF files were found.")
    return {
        "version": 1,
        "destination": str(destination),
        "defaults": {"page": page, "viewport_box": viewport_box, "stamp": stamp or {}},
        "documents": rows,
    }


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def checkpoint(report, result):
    with tempfile.NamedTemporaryFile(dir=report.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(json_bytes(result))
            file.close()
            os.replace(temporary, report)
        finally:
            temporary.unlink(missing_ok=True)


def run_batch(plan, report, dotnet, assembly, *, cancel_file=None, gost_thumbprint=None):
    if plan.get("version") != 1 or not isinstance(plan.get("documents"), list):
        raise ValueError("Unsupported batch manifest.")
    destination = Path(plan["destination"]).resolve()
    selected_targets = set()
    source_paths = {canonical(Path(row["input"])) for row in plan["documents"]}
    for row in plan["documents"]:
        if row.get("selected") is not True:
            continue
        target_id = canonical(target_for(destination, row["output"]))
        if target_id in selected_targets or target_id in source_paths:
            raise ValueError("A selected output collides with a document or another selected output.")
        selected_targets.add(target_id)

    if canonical(report) in selected_targets or canonical(report) in source_paths:
        raise ValueError("Choose a report path separate from PDF inputs and outputs.")
    result = {
        "state": "running",
        "algorithm": "gost-2012-test" if gost_thumbprint else "rsa-test",
        "documents": [
            {"input": row["input"], "output": row["output"],
             "status": "pending" if row.get("selected") is True else "skipped",
             "reason": row.get("issue")}
            for row in plan["documents"]
        ],
    }
    save_new(report, json_bytes(result))
    for row, item in zip(plan["documents"], result["documents"], strict=True):
        if item["status"] != "pending":
            continue
        if cancel_file is not None and cancel_file.exists():
            result["state"] = "cancelled"
            break
        try:
            input_path = Path(row["input"])
            source = input_path.read_bytes()
            if hashlib.sha256(source).hexdigest() != row["sha256"]:
                raise ValueError("Input changed since the queue was prepared.")
            target = target_for(destination, row["output"])
            target.parent.mkdir(parents=True, exist_ok=True)
            options = plan["defaults"] | row.get("settings", {})
            sign_pdf(source, target, f"Batch-{uuid.uuid4().hex}", False, dotnet, assembly,
                     page=options["page"], viewport_box=options["viewport_box"], stamp=options["stamp"],
                     gost_thumbprint=gost_thumbprint)
            item["status"] = "signed"
            item["reason"] = None
        except (KeyboardInterrupt, SigningCancelled) as error:
            item["status"] = "interrupted"
            item["reason"] = str(error) or "Signing was interrupted by the operator."
            result["state"] = "cancelled"
            break
        except SigningAuthenticationError as error:
            item["status"] = "failed"
            item["reason"] = str(error)
            result["state"] = "authentication_failed"
            break
        except Exception as error:
            item["status"] = "failed"
            item["reason"] = str(error) or type(error).__name__
        checkpoint(report, result)

    if result["state"] in ("cancelled", "authentication_failed"):
        for item in result["documents"]:
            if item["status"] == "pending":
                item["status"] = "cancelled"
    else:
        result["state"] = "completed"
    checkpoint(report, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("inputs", nargs="+", type=Path)
    plan.add_argument("--destination", required=True, type=Path)
    plan.add_argument("--manifest", required=True, type=Path)
    plan.add_argument("--flat", action="store_true", help="Do not scan subfolders")
    plan.add_argument("--suffix", default="-test-signed")
    plan.add_argument("--page", default=1, type=int)
    plan.add_argument("--viewport-box", nargs=4, type=float)
    plan.add_argument("--stamp-profile", type=Path)
    run = commands.add_parser("run")
    run.add_argument("manifest", type=Path)
    run.add_argument("--report", required=True, type=Path)
    run.add_argument("--assembly", required=True, type=Path)
    run.add_argument("--dotnet", default="dotnet")
    run.add_argument("--confirm-queue", action="store_true")
    run.add_argument("--cancel-file", type=Path)
    run.add_argument("--test-thumbprint")
    run.add_argument("--confirm-test-key", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "plan":
            manifest = plan_batch(args.inputs, args.destination, recursive=not args.flat,
                                  suffix=args.suffix, page=args.page, viewport_box=args.viewport_box,
                                  stamp=read_stamp(args.stamp_profile))
            save_new(args.manifest, json_bytes(manifest))
            print(f"Planned {len(manifest['documents'])} PDF file(s).")
            return 0
        if not args.confirm_queue:
            raise ValueError("Review the manifest and confirm the queue before signing.")
        if bool(args.test_thumbprint) != args.confirm_test_key:
            raise ValueError("Specify and confirm an authorised test certificate for GOST.")
        with args.manifest.open(encoding="utf-8-sig") as file:
            manifest = json.load(file)
        result = run_batch(manifest, args.report, args.dotnet, args.assembly,
                           cancel_file=args.cancel_file, gost_thumbprint=args.test_thumbprint)
        print(result["state"])
        return 0 if all(row["status"] in ("signed", "skipped") for row in result["documents"]) else 1
    except Exception as error:
        parser.exit(2, f"{type(error).__name__}: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
