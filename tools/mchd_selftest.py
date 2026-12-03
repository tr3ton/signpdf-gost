"""Check MChD parsing, detached verification and export against the official XSD."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID, ObjectIdentifier

from mchd_bundle import export_bundle
from pdf_workbench import backend_command, sign_pdf
from stage2_selftest import fixture


def sample_xml():
    return """<?xml version="1.0" encoding="UTF-8"?>
<Доверенность xmlns="urn://x-artefacts/EMCHD_1" ВерсФорм="EMCHD_1" ПрЭлФорм="00000000" ИдФайл="synthetic-example">
 <Документ><Довер>
  <СвДов ВидДовер="1" ПрПередов="1" ВнНомДовер="TEST" НомДовер="11111111-2222-4333-8444-555555555555"
   ДатаВыдДовер="2025-01-01" СрокДейст="2035-12-31"><СведСист>Тестовая система</СведСист></СвДов>
  <СвДоверит ТипДоверит="4"><Доверит><ФЛДовер СНИЛС="000-000-000 01"><СведФЛ>
   <ФИО Фамилия="Тестовый" Имя="Доверитель"/>
  </СведФЛ></ФЛДовер></Доверит></СвДоверит>
  <СвУпПред ТипПред="3"><Пред><СведФизЛ ИННФЛ="990000000001" СНИЛС="000-000-000 02"><СведФЛ>
   <ФИО Фамилия="Тестовый" Имя="Представитель"/>
  </СведФЛ></СведФизЛ></Пред></СвУпПред>
  <СвПолн ТипПолн="0" ПрСовмПолн="1"><МашПолн КодПолн="SYNTHETIC-DEMO" НаимПолн="Тестовое полномочие"/></СвПолн>
 </Довер></Документ>
</Доверенность>
""".encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", required=True, type=Path)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--assembly", required=True, type=Path)
    args = parser.parse_args()
    command = backend_command(args.dotnet, args.assembly)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        xml = root / "synthetic.xml"
        signature = root / "synthetic.sig"
        certificate = root / "representative.cer"
        xml_bytes = sample_xml()
        xml.write_bytes(xml_bytes)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        common = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic representative"),
                            x509.NameAttribute(ObjectIdentifier("1.2.643.3.131.1.1"), "990000000001")])
        cert = (x509.CertificateBuilder().subject_name(common).issuer_name(common).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(minutes=5)).sign(key, hashes.SHA256()))
        certificate.write_bytes(cert.public_bytes(serialization.Encoding.DER))
        signature.write_bytes(pkcs7.PKCS7SignatureBuilder().set_data(xml_bytes)
                              .add_signer(cert, key, hashes.SHA256())
                              .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary,
                                                                pkcs7.PKCS7Options.DetachedSignature]))
        inspect = [*command, "inspect-mchd", str(xml), str(signature), str(args.schema),
                   "--representative-cert", str(certificate), "--power", "SYNTHETIC-DEMO"]
        result = json.loads(subprocess.check_output(inspect))
        assert result["schema_valid"] and result["signature_integrity"] == "verified", result
        assert result["representative_match"] == "identifier_matches", result
        assert result["requested_power"] == "declared"
        assert result["authority_status"] == "not_established"

        pdf = root / "signed.pdf"
        sign_pdf(fixture(True), pdf, "Document", False, args.dotnet, args.assembly)
        bundle = root / "bundle.zip"
        report = export_bundle(pdf, xml, signature, args.schema, bundle, args.dotnet, args.assembly)
        assert report["representative_match"] == "certificate_identifiers_missing"
        with zipfile.ZipFile(bundle) as archive:
            for name, digest in report["sha256"].items():
                assert hashlib.sha256(archive.read(name)).hexdigest() == digest
        xml.write_bytes(xml_bytes + b"\n")
        result = json.loads(subprocess.check_output(inspect))
        assert result["schema_valid"] and result["signature_integrity"] == "invalid", result
        xml.write_bytes(b'<!DOCTYPE test SYSTEM "file:///C:/test"><test/>')
        assert subprocess.run(inspect, capture_output=True).returncode == 1
    print("PASS: official EMCHD_1 schema, detached RSA, certificate identifier, package integrity and XML rejection.")


if __name__ == "__main__":
    main()
