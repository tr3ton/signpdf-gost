"""Exercise local PAdES LTA evidence with synthetic trust and a synthetic TSA."""

import argparse
import asyncio
import base64
from datetime import datetime, timedelta, timezone
import io
import gzip
import json
import logging
from pathlib import Path

from asn1crypto import crl, keys, ocsp, x509
from cryptography import x509 as crypto
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.fields import SigSeedSubFilter
from pyhanko.sign.signers import PdfSignatureMetadata, PdfSigner, PdfTimeStamper, SimpleSigner
from pyhanko.sign.timestamps import DummyTimeStamper
from pyhanko.sign.validation.dss import DocumentSecurityStore
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.registry import SimpleCertificateStore

from pades_lta import CspSignatureValidator, check_archived_revocation, inspect_lta, inspect_signer_at
from pdf_workbench import inspect_signatures
from stage2_selftest import fixture


def subject(name):
    return crypto.Name([crypto.NameAttribute(NameOID.COMMON_NAME, name)])


def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_certificate(name, owner, authority, authority_key, now, ca=False, tsa=False, path_length=0):
    request = (crypto.CertificateBuilder().subject_name(name).issuer_name(authority)
               .public_key(owner.public_key()).serial_number(crypto.random_serial_number())
               .not_valid_before(now - timedelta(days=30)).not_valid_after(now + timedelta(days=120))
               .add_extension(crypto.BasicConstraints(ca=ca, path_length=path_length if ca else None), critical=True)
               .add_extension(crypto.SubjectKeyIdentifier.from_public_key(owner.public_key()), critical=False)
               .add_extension(crypto.AuthorityKeyIdentifier.from_issuer_public_key(authority_key.public_key()), critical=False)
               .add_extension(crypto.KeyUsage(digital_signature=not ca, content_commitment=not ca,
                                              key_encipherment=False, data_encipherment=False, key_agreement=False,
                                              key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False),
                              critical=True))
    if tsa:
        request = request.add_extension(crypto.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
    return x509.Certificate.load(request.sign(authority_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))


def private_data(owner):
    return keys.PrivateKeyInfo.load(owner.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))


def check_dss_intermediate(dotnet, assembly):
    now = datetime.now(timezone.utc)
    root_name = subject("Synthetic intermediate test root")
    issuer_name = subject("Synthetic intermediate available in DSS")
    root_key, issuer_key, signer_key = key(), key(), key()
    root = make_certificate(root_name, root_key, root_name, root_key, now, ca=True, path_length=1)
    issuer = make_certificate(issuer_name, issuer_key, root_name, root_key, now, ca=True)
    signer_cert = make_certificate(subject("Synthetic signer"), signer_key, issuer_name, issuer_key, now)
    signer = SimpleSigner(signer_cert, private_data(signer_key), SimpleCertificateStore())
    signed = PdfSigner(PdfSignatureMetadata(field_name="DssDemo"), signer).sign_pdf(
        IncrementalPdfFileWriter(io.BytesIO(fixture(True)))
    ).getvalue()
    for include_issuer in (False, True):
        writer = IncrementalPdfFileWriter(io.BytesIO(signed))
        DocumentSecurityStore.supply_dss_in_writer(writer, None, certs=[issuer if include_issuer else root])
        output = io.BytesIO()
        writer.write(output)
        reader = PdfFileReader(io.BytesIO(output.getvalue()))
        signature, = reader.embedded_signatures
        dss = DocumentSecurityStore.read_dss(reader)
        result = inspect_signer_at(signature, now.isoformat(), [root], dss, dotnet, assembly)
        assert result["chain_trusted"] is include_issuer, result
    print("PASS: Windows historical chain uses the embedded DSS intermediate with an explicit root.")


def check_archived_crl():
    time = datetime.now(timezone.utc) - timedelta(days=7)
    issuer_name = subject("Synthetic archival CRL issuer")
    issuer_key = key()
    root = make_certificate(issuer_name, issuer_key, issuer_name, issuer_key, time, ca=True)
    original = gzip.decompress(base64.b64decode(
        (Path(__file__).with_name("fixtures") / "pades-gost512.pdf.gz.b64").read_bytes()
    ))
    gost_certificate = PdfFileReader(io.BytesIO(original)).embedded_signatures[0].signer_cert
    rsa_template = make_certificate(subject("Synthetic archived GOST signer"), key(), issuer_name, issuer_key, time)
    tbs = rsa_template["tbs_certificate"]
    tbs["subject_public_key_info"] = gost_certificate["tbs_certificate"]["subject_public_key_info"]
    leaf = x509.Certificate({
        "tbs_certificate": tbs, "signature_algorithm": rsa_template["signature_algorithm"],
        "signature_value": issuer_key.sign(tbs.dump(), padding.PKCS1v15(), hashes.SHA256()),
    })
    builder = (crypto.CertificateRevocationListBuilder().issuer_name(issuer_name)
               .last_update(time - timedelta(days=1)).next_update(time + timedelta(days=1))
               .add_extension(crypto.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False))
    entry = (crypto.RevokedCertificateBuilder().serial_number(leaf.serial_number)
             .revocation_date(time - timedelta(hours=4)).build())
    scenarios = [
        (builder, issuer_key, time, "good_at_timestamp"),
        (builder.add_revoked_certificate(entry), issuer_key, time, "revoked"),
        (builder, key(), time, "not_established"),
        (builder, issuer_key, time + timedelta(days=2), "not_established"),
    ]
    for template, signer_key, check_time, expected in scenarios:
        revocation = crl.CertificateList.load(template.sign(signer_key, hashes.SHA256()).public_bytes(
            serialization.Encoding.DER
        ))
        writer = IncrementalPdfFileWriter(io.BytesIO(original))
        DocumentSecurityStore.supply_dss_in_writer(writer, None, crls=[revocation])
        output = io.BytesIO()
        writer.write(output)
        store = DocumentSecurityStore.read_dss(PdfFileReader(io.BytesIO(output.getvalue())))
        result = check_archived_revocation(leaf, [], check_time, [root], store)
        assert result == expected, (expected, result)
    print("PASS: historical DSS CRL for a GOST public key under an RSA issuer.")


def check_gost_crl(dotnet, assembly, original):
    sample = Path(__file__).with_name("fixtures") / "gost512-crl.json"
    parts = {name: base64.b64decode(value) for name, value in json.loads(sample.read_text()).items()}
    root = x509.Certificate.load(parts["issuer"])
    leaf = x509.Certificate.load(parts["leaf"])
    time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    signature_validator = CspSignatureValidator(dotnet, assembly)
    good = parts["good_crl"]
    for encoded, expected in ((good, "good_at_timestamp"), (parts["revoked_crl"], "revoked"),
                              (good[:-1] + bytes([good[-1] ^ 1]), "not_established")):
        writer = IncrementalPdfFileWriter(io.BytesIO(original))
        DocumentSecurityStore.supply_dss_in_writer(writer, None, crls=[crl.CertificateList.load(encoded)])
        output = io.BytesIO()
        writer.write(output)
        store = DocumentSecurityStore.read_dss(PdfFileReader(io.BytesIO(output.getvalue())))
        result = check_archived_revocation(leaf, [], time, [root], store, signature_validator=signature_validator)
        assert result == expected, (expected, result)
    print("PASS: installed CSP verified GOST-512 certificate and CRL signatures and rejected a corrupt CRL.")


def check_gost_ocsp(dotnet, assembly, original):
    sample = Path(__file__).with_name("fixtures") / "gost512-ocsp.json"
    parts = {name: base64.b64decode(value) for name, value in json.loads(sample.read_text()).items()}
    root = x509.Certificate.load(parts["issuer"])
    leaf = x509.Certificate.load(parts["leaf"])
    time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    signature_validator = CspSignatureValidator(dotnet, assembly)
    good = parts["good"]
    response = ocsp.OCSPResponse.load(good)
    basic = response["response_bytes"]["response"].parsed
    valid_signature = basic["signature"].native
    basic["signature"] = valid_signature[:-1] + bytes([valid_signature[-1] ^ 1])
    response["response_bytes"]["response"] = basic
    corrupt = response.dump()
    assert corrupt != good
    cases = (
        (good, time, "good_at_timestamp"),
        (parts["revoked"], time, "revoked"),
        (parts["unknown"], time, "not_established"),
        (parts["different_certificate"], time, "not_established"),
        (corrupt, time, "not_established"),
        (good, time + timedelta(days=2), "not_established"),
    )
    for encoded, check_time, expected in cases:
        writer = IncrementalPdfFileWriter(io.BytesIO(original))
        DocumentSecurityStore.supply_dss_in_writer(writer, None, ocsps=[ocsp.OCSPResponse.load(encoded)])
        output = io.BytesIO()
        writer.write(output)
        store = DocumentSecurityStore.read_dss(PdfFileReader(io.BytesIO(output.getvalue())))
        result = check_archived_revocation(leaf, [], check_time, [root], store, signature_validator=signature_validator)
        assert result == expected, (expected, result)
    print("PASS: installed CSP verified archived OCSP signed with GOST-512.")


def check_gost_timestamp(dotnet, assembly):
    sample = Path(__file__).with_name("fixtures") / "gost512-timestamp.json"
    parts = json.loads(sample.read_text(encoding="ascii"))
    pdf = gzip.decompress(base64.b64decode(parts["pdf_gzip"]))
    root = x509.Certificate.load(base64.b64decode(parts["root"]))
    changed = pdf.replace(b"30 30 re", b"31 30 re", 1)
    assert changed != pdf
    for data, roots, expected in (
        (pdf, [root], "verified_with_selected_roots"),
        (pdf, [], "not_established"),
        (changed, [root], "not_established"),
    ):
        report, = inspect_lta(data, roots, dotnet=dotnet, assembly=assembly)
        stamp, = report["document_timestamp_integrity"]
        signature_stamp, = report["signature_timestamp_integrity"]
        assert signature_stamp["signature"] == "verified", report
        assert signature_stamp["tsa_trust"] == expected, report
        assert datetime.fromisoformat(signature_stamp["time"]) < datetime.fromisoformat(
            "2026-11-30T00:00:00+00:00"
        ), report
        assert stamp["tsa_trust"] == expected, report
        assert report["result"] == "algorithm_not_supported_for_lta", report
        if expected == "verified_with_selected_roots":
            signer = report["signer_at_trusted_document_timestamp"]
            assert signer["time"] == stamp["time"] and signer["chain_trusted"] is True, report
            assert signer["revocation_using_embedded_evidence"] == "good_at_timestamp", report
            historical = report["signer_at_trusted_signature_timestamp"]
            assert historical["time"] == signature_stamp["time"] and historical["chain_trusted"] is True, report
            assert historical["revocation_using_embedded_evidence"] == "good_at_timestamp", report
        else:
            assert report["signer_at_trusted_signature_timestamp"]["result"] == "not_established", report
        assert report["archival_evidence"] == expected, report
        if data == changed:
            assert report["pdf_signature_integrity"]["cryptographically_valid"] is False, report
    revoked_tsa = gzip.decompress(base64.b64decode(parts["revoked_513_gzip"]))
    report, = inspect_lta(revoked_tsa, [root], dotnet=dotnet, assembly=assembly)
    stamp, = report["document_timestamp_integrity"]
    assert stamp["signature"] == "verified" and stamp["tsa_trust"] == "not_established", report
    assert report["archival_evidence"] == "not_established", report
    revoked_signer = gzip.decompress(base64.b64decode(parts["revoked_514_gzip"]))
    report, = inspect_lta(revoked_signer, [root], dotnet=dotnet, assembly=assembly)
    stamp, = report["document_timestamp_integrity"]
    assert stamp["tsa_trust"] == "verified_with_selected_roots", report
    assert report["signer_at_trusted_document_timestamp"]["revocation_using_embedded_evidence"] == "revoked", report
    assert report["signer_at_trusted_signature_timestamp"]["revocation_using_embedded_evidence"] == "good_at_timestamp", report
    assert report["archival_evidence"] == "signer_revoked", report
    writer = IncrementalPdfFileWriter(io.BytesIO(pdf))
    DocumentSecurityStore.supply_dss_in_writer(writer, None, certs=[root])
    output = io.BytesIO()
    writer.write(output)
    assert output.getvalue() != pdf
    report, = inspect_lta(output.getvalue(), [root], dotnet=dotnet, assembly=assembly)
    assert report["document_timestamp_integrity"][0]["coverage"] == "ENTIRE_REVISION", report
    assert report["archival_evidence"] == "not_established", report
    print("PASS: verified the GOST-512 timestamp and its archived trust chain with installed CSP.")


def check_lta(dotnet="dotnet", assembly=None, *, check_csp=False):
    now = datetime.now(timezone.utc)
    ca_name = subject("Synthetic LTA root")
    ca_key, signer_key, tsa_key = key(), key(), key()
    root = make_certificate(ca_name, ca_key, ca_name, ca_key, now, ca=True)
    cert = make_certificate(subject("Synthetic LTA signer"), signer_key, ca_name, ca_key, now)
    tsa = make_certificate(subject("Synthetic LTA TSA"), tsa_key, ca_name, ca_key, now, tsa=True)
    list_builder = (crypto.CertificateRevocationListBuilder().issuer_name(ca_name)
                    .last_update(now - timedelta(days=1)).next_update(now + timedelta(days=20))
                    .add_extension(crypto.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    revocation = crl.CertificateList.load(list_builder.sign(ca_key, hashes.SHA256())
                                        .public_bytes(serialization.Encoding.DER))
    context = ValidationContext(trust_roots=[root], crls=[revocation], allow_fetching=False, revocation_mode="require")
    registry = SimpleCertificateStore()
    registry.register(root)
    metadata = PdfSignatureMetadata(field_name="LtaDemo", subfilter=SigSeedSubFilter.PADES,
                                    use_pades_lta=True, embed_validation_info=True, validation_context=context)
    signer = SimpleSigner(cert, private_data(signer_key), registry)
    timestamper = DummyTimeStamper(tsa, private_data(tsa_key), certs_to_embed=registry)
    result = PdfSigner(metadata, signer, timestamper=timestamper).sign_pdf(
        IncrementalPdfFileWriter(io.BytesIO(fixture(True)))
    ).getvalue()
    report, = inspect_lta(result, [root])
    assert report["dss"]["crls"] > 0 and report["later_document_timestamps"] == 1, report
    assert report["result"] == "OK" and report["validated_evidence_time"], report
    # The untrusted pass intentionally emits path-building diagnostics.
    logging.disable(logging.CRITICAL)
    try:
        untrusted, = inspect_lta(result, [])
    finally:
        logging.disable(logging.NOTSET)
    assert untrusted["result"] != "OK", untrusted
    regular, document_timestamp = inspect_signatures(PdfFileReader(io.BytesIO(result)),
                                                     dotnet, assembly)
    assert regular["cryptographically_valid"] and regular["coverage"] == "ENTIRE_REVISION"
    assert document_timestamp["coverage"] == "ENTIRE_REVISION", document_timestamp
    if assembly is not None:
        check_dss_intermediate(dotnet, assembly)
        timestamp = document_timestamp["document_timestamp"]
        assert timestamp["signature"] == "verified" and timestamp["chain_trusted"] is False, timestamp
        changed = bytearray(result)
        changed[7] = ord("6") if changed[7] != ord("6") else ord("7")
        _, modified_timestamp = inspect_signatures(PdfFileReader(io.BytesIO(changed)),
                                                   dotnet, assembly)
        assert modified_timestamp["document_timestamp"]["signature"] == "unverified", modified_timestamp
    check_archived_crl()
    if check_csp:
        check_gost_timestamp(dotnet, assembly)
        sample = Path(__file__).with_name("fixtures") / "pades-gost512.pdf.gz.b64"
        original = gzip.decompress(base64.b64decode(sample.read_bytes()))
        check_gost_crl(dotnet, assembly, original)
        check_gost_ocsp(dotnet, assembly, original)
        writer = IncrementalPdfFileWriter(io.BytesIO(original))
        DocumentSecurityStore.supply_dss_in_writer(writer, None, certs=[tsa], crls=[revocation])
        timestamped = asyncio.run(PdfTimeStamper(timestamper).async_timestamp_pdf(writer, "sha256")).getvalue()
        report, = inspect_lta(timestamped, [root], dotnet=dotnet, assembly=assembly)
        assert report["result"] == "algorithm_not_supported_for_lta", report
        assert report["pdf_signature_integrity"]["cryptographically_valid"] is True, report
        timestamp, = report["document_timestamp_integrity"]
        assert timestamp["signature"] == "verified", report
        assert timestamp["tsa_trust"] == "verified_with_selected_roots", report
        historical = report["signer_at_trusted_document_timestamp"]
        assert historical["result"] == "checked" and historical["time"] == timestamp["time"], report
        assert historical["within_certificate_validity"] is True and historical["chain_trusted"] is False, report
        assert historical["revocation_using_windows_cache"] == "unavailable", report
        assert historical["revocation_using_embedded_evidence"] == "not_established", report
        signer_certificate = PdfFileReader(io.BytesIO(original)).embedded_signatures[0].signer_cert
        pinned, = inspect_lta(timestamped, [root, signer_certificate], dotnet=dotnet, assembly=assembly)
        assert pinned["signer_at_trusted_document_timestamp"]["chain_trusted"] is True, pinned
        untrusted, = inspect_lta(timestamped, [], dotnet=dotnet, assembly=assembly)
        assert untrusted["document_timestamp_integrity"][0]["tsa_trust"] == "not_established", untrusted
        assert untrusted["signer_at_trusted_document_timestamp"]["result"] == "not_established", untrusted
        unstored = asyncio.run(PdfTimeStamper(timestamper).async_timestamp_pdf(
            IncrementalPdfFileWriter(io.BytesIO(original)), "sha256"
        )).getvalue()
        writer = IncrementalPdfFileWriter(io.BytesIO(unstored))
        DocumentSecurityStore.supply_dss_in_writer(writer, None, certs=[tsa], crls=[revocation])
        output = io.BytesIO()
        writer.write(output)
        late, = inspect_lta(output.getvalue(), [root], dotnet=dotnet, assembly=assembly)
        assert late["dss"]["crls"] > 0, late
        assert late["document_timestamp_integrity"][0]["signature"] == "verified", late
        assert late["document_timestamp_integrity"][0]["tsa_trust"] == "not_established", late
        assert late["signer_at_trusted_document_timestamp"]["result"] == "not_established", late
        covered = asyncio.run(PdfTimeStamper(timestamper).async_timestamp_pdf(
            IncrementalPdfFileWriter(io.BytesIO(output.getvalue())), "sha256"
        )).getvalue()
        renewed, = inspect_lta(covered, [root], dotnet=dotnet, assembly=assembly)
        assert [stamp["tsa_trust"] for stamp in renewed["document_timestamp_integrity"]] == [
            "not_established", "verified_with_selected_roots",
        ], renewed
        changed = timestamped.replace(b"30 30 re", b"31 30 re", 1)
        assert changed != timestamped
        altered, = inspect_lta(changed, [root], dotnet=dotnet, assembly=assembly)
        assert altered["pdf_signature_integrity"]["cryptographically_valid"] is False, altered
        assert altered["document_timestamp_integrity"][0]["tsa_trust"] == "not_established", altered
        assert altered["signer_at_trusted_document_timestamp"]["result"] == "not_established", altered
        print("PASS: GOST-512 PDF integrity and separately trusted RSA document timestamp with embedded CRL.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--assembly", type=Path)
    parser.add_argument("--check-csp", action="store_true")
    args = parser.parse_args()
    if args.check_csp and args.assembly is None:
        parser.error("--check-csp requires --assembly")
    check_lta(args.dotnet, args.assembly, check_csp=args.check_csp)
    print("PASS: synthetic PAdES LTA, embedded CRL, document timestamp and explicit trust roots.")
