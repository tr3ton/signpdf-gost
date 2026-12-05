"""Export a local PDF and detached MChD evidence without modifying the inputs."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.general import extract_certificate_info

from pdf_workbench import CREATE_NO_WINDOW, backend_command, inspect_signatures, save_new


def export_bundle(pdf, xml, signature, schema, output, dotnet, assembly, *, field=None, power=None, expected_hash=None):
    if output.exists():
        raise FileExistsError(output)
    payloads = {"document.pdf": pdf.read_bytes(), "authority.xml": xml.read_bytes(),
                "authority.sig": signature.read_bytes()}
    if expected_hash is not None and hashlib.sha256(payloads["document.pdf"]).hexdigest() != expected_hash.lower():
        raise ValueError("PDF changed after it was opened. Open it again.")
    reader = PdfFileReader(io.BytesIO(payloads["document.pdf"]), strict=True)
    results = inspect_signatures(reader, dotnet, assembly)
    matching = [item for item in results
                if "document_timestamp" not in item and (field is None or item["field"] == field)]
    if len(matching) != 1:
        raise ValueError("Select exactly one PDF signature field with --field.")
    selected = matching[0]
    if not (selected["intact"] and selected["cryptographically_valid"]
            and selected["coverage"] == "ENTIRE_FILE"):
        raise ValueError("Selected signature must cover the current PDF and pass integrity verification.")
    embedded = next(sig for sig in reader.embedded_signatures if sig.field_name == selected["field"])
    markers = selected["pades_baseline_markers"]
    if markers is not None and markers["cms_certificate_binding"] is not True:
        raise ValueError("Selected PAdES signature does not have a verified certificate binding.")
    certificate = extract_certificate_info(embedded.signed_data).signer_cert

    with tempfile.TemporaryDirectory(prefix="signpdf-mchd-") as directory:
        root = Path(directory)
        xml_copy = root / "authority.xml"
        signature_copy = root / "authority.sig"
        certificate_copy = root / "representative.cer"
        xml_copy.write_bytes(payloads["authority.xml"])
        signature_copy.write_bytes(payloads["authority.sig"])
        certificate_copy.write_bytes(certificate.dump())
        command = [*backend_command(dotnet, assembly), "inspect-mchd", str(xml_copy),
                   str(signature_copy), str(schema), "--representative-cert", str(certificate_copy)]
        if power:
            command.extend(["--power", power])
        result = subprocess.run(command, capture_output=True, text=True, creationflags=CREATE_NO_WINDOW)
        if result.returncode:
            raise ValueError(result.stderr.strip() or "MChD validation failed.")
        authority = json.loads(result.stdout)
    if not authority["schema_valid"] or authority["signature_integrity"] != "verified":
        raise ValueError("MChD must match the official schema and its detached signature.")
    manifest = {
        "schema": 1,
        "pdf_signature_field": selected["field"],
        "mchd_format": authority["format"],
        "mchd_registration_id": authority["registration_id"],
        "mchd_parent_registration_id": authority["parent_registration_id"],
        "mchd_original_registration_id": authority["original_registration_id"],
        "delegation_chain": authority["delegation_chain"],
        "representative_match": authority["representative_match"],
        "registry_status": authority["registry_status"],
        "issuer_authority": authority["issuer_authority"],
        "authority_status": authority["authority_status"],
        "requested_power": authority["requested_power"],
        "sha256": {name: hashlib.sha256(contents).hexdigest() for name, contents in payloads.items()},
    }
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, contents in payloads.items():
            archive.writestr(name, contents)
        archive.writestr("verification.json", json.dumps(manifest, ensure_ascii=False, indent=2))
    save_new(output, package.getvalue())
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pdf", type=Path)
    parser.add_argument("xml", type=Path)
    parser.add_argument("signature", type=Path)
    parser.add_argument("schema", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--field")
    parser.add_argument("--expected-sha256")
    parser.add_argument("--power")
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--assembly", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = export_bundle(args.pdf, args.xml, args.signature, args.schema, args.output, args.dotnet,
                               args.assembly, field=args.field, power=args.power, expected_hash=args.expected_sha256)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    except Exception as error:
        parser.exit(1, f"{type(error).__name__}: {error}\n")


if __name__ == "__main__":
    main()
