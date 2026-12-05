"""Regression checks using generated PDFs and temporary RSA certificates."""

import argparse
import asyncio
import base64
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from asn1crypto import cms, keys, tsp, x509
from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PageObject, PdfFileWriter
from pyhanko.sign.fields import SigFieldSpec, append_signature_field
from pyhanko.sign.timestamps import DummyTimeStamper
from pyhanko.sign.validation import async_validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

from PIL import Image

from pades_lta import inspect_lta
from pdf_workbench import inspect_signatures, pdf_rectangle, preview_stamp, read_logo, sign_pdf


def fixture(xref_stream, encrypted=False, permissions=False):
    writer = PdfFileWriter(stream_xrefs=xref_stream)
    for _ in range(2):
        content = generic.StreamObject(stream_data=b"0 0 30 30 re f")
        writer.insert_page(PageObject(writer.add_object(content), (0, 0, 300, 400)))
    append_signature_field(writer, SigFieldSpec("Existing", on_page=1))
    if encrypted:
        writer.encrypt("owner-fixture", "reader-fixture")
    if permissions:
        writer.root[generic.pdf_name("/Perms")] = generic.DictionaryObject()
    output = io.BytesIO()
    writer.write(output)
    return output.getvalue()


def expect_rejection(directory, data, dotnet, assembly):
    output = directory / "must-not-exist.pdf"
    try:
        sign_pdf(data, output, "Test", False, dotnet, assembly)
    except Exception:
        assert not output.exists()
        return
    raise AssertionError("Ineligible PDF was signed")


def check_hybrid_rejection(directory, dotnet, assembly):
    source = fixture(False)
    marker = source.rindex(b"startxref\n")
    offset = int(source[marker:].splitlines()[1])
    objects = source[:offset]
    table, trailer = source[offset:marker].split(b"trailer\n")
    size = int(trailer.split(b"/Size ")[1].splitlines()[0])
    stream_entry = b"\x01" + offset.to_bytes(4, "big") + b"\x00"
    xref_stream = (
        f"{size} 0 obj\n<< /Type /XRef /Size {size + 1} /W [1 4 1] "
        f"/Index [{size} 1] /Length {len(stream_entry)} >>\nstream\n".encode("ascii")
        + stream_entry + b"\nendstream\nendobj\n"
    )
    table += f"{size} 1\n{offset:010d} 00000 n \n".encode("ascii")
    trailer = trailer.replace(f"/Size {size}\n".encode("ascii"),
                              f"/Size {size + 1}\n/XRefStm {offset}\n".encode("ascii"))
    hybrid = objects + xref_stream + table + b"trailer\n" + trailer
    hybrid += f"startxref\n{offset + len(xref_stream)}\n%%EOF\n".encode("ascii")
    assert PdfFileReader(io.BytesIO(hybrid), strict=True).xrefs.hybrid_xrefs_present
    output = directory / "hybrid.pdf"
    with patch("pdf_workbench.describe_test_certificate") as describe_certificate:
        try:
            sign_pdf(hybrid, output, "Test", False, dotnet, assembly, gost_thumbprint="0" * 40)
        except ValueError as error:
            assert "hybrid-reference" in str(error), error
        else:
            raise AssertionError("Hybrid-reference PDF was accepted.")
        describe_certificate.assert_not_called()
    assert not output.exists()


def check_rotated_geometry():
    bounds = (20, 40, 220, 440)
    placement = (0.25, 0.125, 0.50, 0.25)
    expected = {
        0: (70, 290, 170, 390),
        90: (45, 140, 95, 340),
        180: (70, 90, 170, 190),
        270: (145, 140, 195, 340),
    }
    for rotation, rectangle in expected.items():
        assert pdf_rectangle(placement, bounds, rotation) == rectangle


def check_stamp(directory, dotnet, assembly):
    logo = (b'<svg xmlns="http://www.w3.org/2000/svg" width="160" height="80">'
            b'<rect width="160" height="80" fill="#216090"/></svg>')
    assert read_logo(logo).size == (512, 256)
    external = logo.replace(b'<rect width="160" height="80" fill="#216090"/>',
                            b'<use href="file:///C:/test.svg"/>')
    try:
        read_logo(external)
    except ValueError as error:
        assert "external" in str(error)
    else:
        raise AssertionError("External SVG reference was accepted")
    source = fixture(True)
    placement = (0.10, 0.30, 0.80, 0.22)
    profile = {
        "organization": "Демонстрационная организация",
        "logo": base64.b64encode(logo).decode(),
        "font_size": 14,
        "background": "#FFF6E6",
        "background_opacity": 73,
    }
    preview = Image.open(io.BytesIO(base64.b64decode(preview_stamp(source, 1, placement, None, profile))))
    output = directory / "stamp.pdf"
    reports = sign_pdf(source, output, "Stamp", False, dotnet, assembly, viewport_box=placement, stamp=profile)
    assert reports[0]["cryptographically_valid"]
    assert output.read_bytes().startswith(source)
    with output.open("rb") as stream:
        signature = PdfFileReader(stream).embedded_signatures[0]
        appearance = signature.sig_field["/AP"]["/N"]
        objects = appearance["/Resources"]["/XObject"]
        bitmap = next(objects[key] for key in objects)
        shape = int(bitmap["/Width"]), int(bitmap["/Height"])
        embedded = Image.frombytes("RGB", shape, bitmap.data)
        embedded.putalpha(Image.frombytes("L", shape, bitmap["/SMask"].data))
        assert embedded.tobytes() == preview.tobytes()


def check_certificates(directory, command, signature, check_csp):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = crypto_x509.Name([crypto_x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic TSA")])
    cert = (crypto_x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(crypto_x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(minutes=5))
            .add_extension(crypto_x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            .sign(key, hashes.SHA256()))
    tsa_cert = x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))
    tsa_key = keys.PrivateKeyInfo.load(key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    cms_message = cms.ContentInfo.load(signature.read_bytes())
    signer = cms_message["content"]["signer_infos"][0]
    imprint = hashlib.sha256(signer["signature"].native).digest()
    tsa = DummyTimeStamper(tsa_cert, tsa_key)
    token = asyncio.run(tsa.async_timestamp(imprint, "sha256"))
    signer["unsigned_attrs"] = cms.CMSAttributes([
        cms.CMSAttribute({"type": "signature_time_stamp_token", "values": [token]})
    ])
    stamped = directory / "timestamped.p7s"
    stamped.write_bytes(cms_message.dump())
    result = subprocess.run([*command, "inspect-cms-certificates", str(stamped)],
                            capture_output=True, text=True, check=True)
    report = json.loads(result.stdout)[0]
    assert report["chain_trusted"] is False
    assert report["revocation"] == "unavailable"
    assert report["currently_valid"] is True
    assert report["timestamps"][0]["signature"] == "verified", report
    assert report["timestamps"][0]["chain_trusted"] is False
    assert report["timestamps"][0]["revocation"] == "unavailable"

    wrong_token = asyncio.run(tsa.async_timestamp(bytes(32), "sha256"))
    signer["unsigned_attrs"] = cms.CMSAttributes([
        cms.CMSAttribute({"type": "signature_time_stamp_token", "values": [wrong_token]})
    ])
    stamped.write_bytes(cms_message.dump())
    result = subprocess.run([*command, "inspect-cms-certificates", str(stamped)],
                            capture_output=True, text=True, check=True)
    assert json.loads(result.stdout)[0]["timestamps"][0]["signature"] == "unverified"

    if check_csp:
        imprint_input = directory / "signature-value.bin"
        imprint_input.write_bytes(signer["signature"].native)
        gost_tsa = DummyTimeStamper(tsa_cert, tsa_key, override_md="sha256")
        for oid in ("1.2.643.7.1.1.2.2", "1.2.643.7.1.1.2.3"):
            result = subprocess.run([*command, "gost-hash-public", str(imprint_input), oid],
                                    capture_output=True, text=True, check=True)
            digest = bytes.fromhex(result.stdout.strip())
            wrong_digest = bytes([digest[0] ^ 1]) + digest[1:]
            for imprint, damage_token, expected in (
                (digest, False, "verified"),
                (wrong_digest, False, "unverified"),
                (digest, True, "malformed"),
            ):
                request = tsp.TimeStampReq({
                    "version": "v1",
                    "message_imprint": {"hash_algorithm": {"algorithm": oid}, "hashed_message": imprint},
                    "cert_req": True,
                })
                token = gost_tsa.request_tsa_response(request)["time_stamp_token"]
                if damage_token:
                    token_signer = token["content"]["signer_infos"][0]
                    encoded_signature = token_signer["signature"].native
                    token_signer["signature"] = bytes([encoded_signature[0] ^ 1]) + encoded_signature[1:]
                signer["unsigned_attrs"] = cms.CMSAttributes([
                    cms.CMSAttribute({"type": "signature_time_stamp_token", "values": [token]})
                ])
                stamped.write_bytes(cms_message.dump())
                result = subprocess.run([*command, "inspect-cms-certificates", str(stamped)],
                                        capture_output=True, text=True, check=True)
                timestamp = json.loads(result.stdout)[0]["timestamps"][0]
                assert timestamp["signature"] == expected, timestamp
                assert timestamp["chain_trusted"] is (False if expected == "verified" else None), timestamp
                timestamp_file = directory / "document-timestamp.tsr"
                timestamp_file.write_bytes(token.dump())
                document_result = subprocess.run(
                    [*command, "inspect-document-timestamp", str(imprint_input), str(timestamp_file)],
                    capture_output=True, text=True, check=True,
                )
                assert json.loads(document_result.stdout)["signature"] == expected, document_result.stdout
        print("PASS: GOST-256 and GOST-512 timestamp imprints accepted only when bound to the signature.")


def check_pades(directory, dotnet, assembly):
    source = fixture(True)
    output = directory / "pades.pdf"
    report, = sign_pdf(source, output, "Baseline", False, dotnet, assembly, pades=True)
    assert report["subfilter"] == "/ETSI.CAdES.detached"
    assert all(report["pades_baseline_markers"].values())
    assert output.read_bytes().startswith(source)
    with output.open("rb") as stream:
        signature, = PdfFileReader(stream).embedded_signatures
        context = ValidationContext(trust_roots=[signature.signer_cert], allow_fetching=False)
        status = asyncio.run(async_validate_pdf_signature(signature, signer_validation_context=context))
        assert status.intact and status.valid and status.coverage.name == "ENTIRE_FILE", status
        offline, = inspect_lta(output.read_bytes(), [signature.signer_cert])
        assert offline["result"] == "insufficient_embedded_evidence"
    altered = output.read_bytes().replace(b"30 30 re", b"31 30 re", 1)
    assert altered != output.read_bytes()
    check, = inspect_signatures(PdfFileReader(io.BytesIO(altered)))
    assert not check["intact"]
    assert check["pades_baseline_markers"]["cms_certificate_binding"]


def check_public_gost512(directory, command):
    # RFC 9215 Appendix D.3.2. The public certificate signs its own TBSCertificate.
    # Wrap those original bytes and signature as a detached CMS without signing new data.
    certificate = x509.Certificate.load(base64.b64decode("""
        MIIBqjCCARagAwIBAgIBCzAKBggqhQMHAQEDAzASMRAwDgYDVQQDEwdFeGFtcGxl
        MCAXDTAxMDEwMTAwMDAwMFoYDzIwNTAxMjMxMDAwMDAwWjASMRAwDgYDVQQDEwdF
        eGFtcGxlMIGgMBcGCCqFAwcBAQECMAsGCSqFAwcBAgECAAOBhAAEgYDh7zDVLGEz
        3dmdHVxBRVz3302LTJJbvGmvFDPRVlhRWt0hRoUMMlxbgcEzvmVaqMTUQOe5io1Z
        SHsMdpa8xV0R7L53NqnsNX/y/TmTH04RTLjNo1knCsfw5/9D2UGUGeph/Sq3f12f
        Y1I9O1CgT2PioM9Rt8E63CFWDwvUDMnHN6MTMBEwDwYDVR0TAQH/BAUwAwEB/zAK
        BggqhQMHAQEDAwOBgQBBVwPYkvGl8/aMQ1MYmn7iB7gLVjHvnUlSmk1rVCws+hWq
        LqzxH0cP3n2VSFaQPDX9j5Ve8wDZXHdTSnJKDu5wL4b6YKCBCRoj3XleHjxonuUS
        o8gu4NzCZDx47qj8rNNUklWEhrIPHJ7Bl8kGmYUCYMk7y82cXDMX4ZNE4XOuNg==
    """))
    digest_algorithm = {"algorithm": "1.2.643.7.1.1.2.3"}
    signer = {
        "version": "v1",
        "sid": {"issuer_and_serial_number": {
            "issuer": certificate.issuer, "serial_number": certificate.serial_number,
        }},
        "digest_algorithm": digest_algorithm,
        "signature_algorithm": certificate["signature_algorithm"],
        "signature": certificate["signature_value"].native,
    }
    detached = cms.ContentInfo({"content_type": "signed_data", "content": {
        "version": "v1", "digest_algorithms": [digest_algorithm],
        "encap_content_info": {"content_type": "data"},
        "certificates": [certificate], "signer_infos": [signer],
    }})
    data = directory / "rfc9215-tbs.der"
    signature = directory / "rfc9215-gost512.p7s"
    original = certificate["tbs_certificate"].dump()
    data.write_bytes(original)
    signature.write_bytes(detached.dump())
    subprocess.run([*command, "verify-detached", str(data), str(signature)], check=True)
    data.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    invalid = subprocess.run([*command, "verify-detached", str(data), str(signature)], capture_output=True)
    assert invalid.returncode == 1, invalid
    print("PASS: verified the public RFC 9215 GOST-512 signature and rejected altered bytes.")


def check_gost512_pdf(dotnet, assembly):
    sample = Path(__file__).with_name("fixtures") / "pades-gost512.pdf.gz.b64"
    original = gzip.decompress(base64.b64decode(sample.read_bytes()))
    report, = inspect_signatures(PdfFileReader(io.BytesIO(original)), dotnet, assembly)
    assert report["subfilter"] == "/ETSI.CAdES.detached", report
    assert report["digest_oid"] == "1.2.643.7.1.1.2.3", report
    assert report["coverage"] == "ENTIRE_FILE", report
    assert report["intact"] and report["cryptographically_valid"], report
    assert all(value is True for value in report["pades_baseline_markers"].values()), report

    changed = original.replace(b"30 30 re", b"31 30 re", 1)
    assert changed != original
    report, = inspect_signatures(PdfFileReader(io.BytesIO(changed)), dotnet, assembly)
    assert report["coverage"] == "ENTIRE_FILE" and report["intact"] is False, report
    print("PASS: verified a complete PDF with synthetic GOST-512 PAdES and rejected a changed page.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--assembly", required=True, type=Path)
    parser.add_argument("--check-csp", action="store_true", help="Run optional tests on installed CryptoPro CSP.")
    args = parser.parse_args()
    check_rotated_geometry()
    command = [args.dotnet, str(args.assembly)]
    with tempfile.TemporaryDirectory() as root:
        directory = Path(root)
        check_stamp(directory, args.dotnet, args.assembly)
        check_pades(directory, args.dotnet, args.assembly)
        for xref_stream in (False, True):
            input_pdf = fixture(xref_stream)
            first = directory / f"first-{xref_stream}.pdf"
            second = directory / f"second-{xref_stream}.pdf"
            sign_pdf(input_pdf, first, "Existing", True, args.dotnet, args.assembly)
            assert first.read_bytes().startswith(input_pdf)
            results = sign_pdf(first.read_bytes(), second, "Supplement", False, args.dotnet, args.assembly)
            assert second.read_bytes().startswith(first.read_bytes())
            assert [report["coverage"] for report in results] == ["ENTIRE_REVISION", "ENTIRE_FILE"]
            reader = PdfFileReader(io.BytesIO(second.read_bytes()))
            assert reader.root["/Pages"]["/Count"] == 2

            changed = second.read_bytes().replace(b"30 30 re", b"31 30 re", 1)
            assert changed != second.read_bytes()
            reports = inspect_signatures(PdfFileReader(io.BytesIO(changed)))
            assert all(not report["intact"] for report in reports)
            expect_rejection(directory, changed, args.dotnet, args.assembly)
        expect_rejection(directory, b"broken document", args.dotnet, args.assembly)
        expect_rejection(directory, fixture(True, encrypted=True), args.dotnet, args.assembly)
        expect_rejection(directory, fixture(True, permissions=True), args.dotnet, args.assembly)
        check_hybrid_rejection(directory, args.dotnet, args.assembly)

        data = directory / "fixture.bin"
        data.write_bytes(b"synthetic document")
        for extension in (".sig", ".p7s"):
            signature = data.with_suffix(extension)
            subprocess.run([*command, "sign-detached-test-rsa", str(data), str(signature)], check=True)
            subprocess.run([*command, "verify-detached", str(data), str(signature)], check=True)
            changed = directory / "changed.bin"
            changed.write_bytes(b"changed document")
            invalid = subprocess.run([*command, "verify-detached", str(changed), str(signature)],
                                     capture_output=True)
            assert invalid.returncode == 1
        check_certificates(directory, command, signature, args.check_csp)
        if args.check_csp:
            check_public_gost512(directory, command)
            check_gost512_pdf(args.dotnet, args.assembly)
    print("PASS: both xref types, existing field, two revisions, tampering, unsupported PDFs, SIG/P7S.")


if __name__ == "__main__":
    main()
