"""Exercise local PAdES LTA evidence with synthetic trust and a synthetic TSA."""

import argparse
from datetime import datetime, timedelta, timezone
import io
import logging
from pathlib import Path

from asn1crypto import crl, keys, x509
from cryptography import x509 as crypto
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.fields import SigSeedSubFilter
from pyhanko.sign.signers import PdfSignatureMetadata, PdfSigner, SimpleSigner
from pyhanko.sign.timestamps import DummyTimeStamper
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.registry import SimpleCertificateStore

from pades_lta import inspect_lta
from pdf_workbench import inspect_signatures
from stage2_selftest import fixture


def subject(name):
    return crypto.Name([crypto.NameAttribute(NameOID.COMMON_NAME, name)])


def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_certificate(name, owner, authority, authority_key, now, ca=False, tsa=False):
    request = (crypto.CertificateBuilder().subject_name(name).issuer_name(authority)
               .public_key(owner.public_key()).serial_number(crypto.random_serial_number())
               .not_valid_before(now - timedelta(days=30)).not_valid_after(now + timedelta(days=120))
               .add_extension(crypto.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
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


def check_lta(dotnet="dotnet", assembly=None):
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
        timestamp = document_timestamp["document_timestamp"]
        assert timestamp["signature"] == "verified" and timestamp["chain_trusted"] is False, timestamp
        changed = bytearray(result)
        changed[7] = ord("6") if changed[7] != ord("6") else ord("7")
        _, modified_timestamp = inspect_signatures(PdfFileReader(io.BytesIO(changed)),
                                                   dotnet, assembly)
        assert modified_timestamp["document_timestamp"]["signature"] == "unverified", modified_timestamp


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--assembly", type=Path)
    args = parser.parse_args()
    check_lta(args.dotnet, args.assembly)
    print("PASS: synthetic PAdES LTA, embedded CRL, document timestamp and explicit trust roots.")
