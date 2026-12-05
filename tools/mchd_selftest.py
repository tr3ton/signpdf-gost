"""Check MChD parsing, detached verification and export against the official XSD."""

import argparse
import base64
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


def tax_xml(delegated):
    kind, grantor = "Довер", """<СвДов ДатаНач="01.01.2025" ДатаОкон="31.12.2035" ПрПередов="2"/>
   <СвДоверит><НПФЛ СНИЛС="000-000-000 01"><УдЛичн КодВидДок="21" СерНомДок="00 00 000001" ДатаДок="01.01.2020"/></НПФЛ></СвДоверит>"""
    if delegated:
        kind, grantor = "Передов", """<СвДовП РегНомДовN="11111111-2222-4333-8444-555555555556" ДатаНач="01.01.2025" ПрПередов="2" ДатаОкон="31.12.2035">
    <СвОснДов РегНомДов0="11111111-2222-4333-8444-555555555557"><СвДоверитОсн>
     <ДоверитФЛ СНИЛС="000-000-000 03"><ФИО Фамилия="Тестовый" Имя="Доверитель"/>
      <УдЛичн КодВидДок="21" СерНомДок="00 00 000003" ДатаДок="01.01.2020"/>
     </ДоверитФЛ>
    </СвДоверитОсн></СвОснДов>
   </СвДовП>
   <СвДоверщ><СвФЛ СНИЛС="000-000-000 01"><УдЛичн КодВидДок="21" СерНомДок="00 00 000001" ДатаДок="01.01.2020"/></СвФЛ></СвДоверщ>"""
    return f"""<?xml version="1.0" encoding="windows-1251"?>
<Файл ИдФайл="synthetic-example" ВерсПрог="SignPDF" ВерсФорм="5.03">
 <Документ КНД="1110310" РегНомДовер="11111111-2222-4333-8444-555555555555" КодНО="9900">
  <{kind}>
   {grantor}
   <СвУпПред><СведФизЛ ИННФЛ="990000000001" СНИЛС="000-000-000 02">
    <ФИО Фамилия="Тестовый" Имя="Представитель"/>
    <УдЛичн КодВидДок="21" СерНомДок="00 00 000002" ДатаДок="01.01.2020"/>
   </СведФизЛ></СвУпПред>
   <ПрОблПолн>01</ПрОблПолн>
  </{kind}>
  <Подписант Фамилия="Тестовый" Имя="Доверитель"/>
 </Документ>
</Файл>
""".encode("cp1251")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", required=True, type=Path)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--assembly", required=True, type=Path)
    parser.add_argument("--portable-payload", type=Path)
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--tax", action="store_true", help="Test the FNS 5.03 schema and CP1251 XML.")
    profile.add_argument("--tax-delegated", action="store_true", help="Test the FNS 5.03 delegation variant.")
    parser.add_argument("--check-gost", action="store_true", help="Verify a synthetic GOST-512 signature using the installed CSP.")
    args = parser.parse_args()
    if args.check_gost and not args.tax:
        parser.error("--check-gost requires --tax")
    is_tax = args.tax or args.tax_delegated
    command = backend_command(args.dotnet, args.assembly)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        xml = root / "synthetic.xml"
        signature = root / "synthetic.sig"
        certificate = root / "representative.cer"
        xml_bytes = tax_xml(args.tax_delegated) if is_tax else sample_xml()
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
                   "--representative-cert", str(certificate), "--power", "01" if is_tax else "SYNTHETIC-DEMO"]
        result = json.loads(subprocess.check_output(inspect))
        assert result["schema_valid"] and result["signature_integrity"] == "verified", result
        assert result["representative_match"] == "identifier_matches", result
        assert result["requested_power"] == "declared"
        assert result["authority_status"] == "not_established"
        if is_tax:
            assert result["format"] == "FNS_5.03"
            assert result["registration_id"] == "11111111-2222-4333-8444-555555555555"
            assert result["issued"] is None and result["effective_from"] == "01.01.2025"
            assert result["expires"] == "31.12.2035"
        if args.tax_delegated:
            assert result["document_type"] == "delegation" and result["delegation_chain"] == "not_checked", result
            assert result["parent_registration_id"] == "11111111-2222-4333-8444-555555555556", result
            assert result["original_registration_id"] == "11111111-2222-4333-8444-555555555557", result

        pdf = root / "signed.pdf"
        sign_pdf(fixture(True), pdf, "Document", False, args.dotnet, args.assembly)
        bundle = root / "bundle.zip"
        if args.portable_payload:
            report = json.loads(subprocess.check_output([
                str(args.portable_payload / "python/python.exe"), "-B",
                str(args.portable_payload / "tools/mchd_bundle.py"),
                str(pdf), str(xml), str(signature), str(args.schema), str(bundle),
                "--assembly", str(args.assembly),
            ]))
        else:
            report = export_bundle(pdf, xml, signature, args.schema, bundle, args.dotnet, args.assembly)
        assert report["representative_match"] == "certificate_identifiers_missing"
        with zipfile.ZipFile(bundle) as archive:
            manifest = json.loads(archive.read("verification.json"))
            assert manifest == report
            assert manifest["registry_status"] == "not_checked"
            if args.tax_delegated:
                assert manifest["delegation_chain"] == "not_checked"
                assert manifest["mchd_parent_registration_id"] == result["parent_registration_id"]
                assert manifest["mchd_original_registration_id"] == result["original_registration_id"]
            for name, digest in report["sha256"].items():
                assert hashlib.sha256(archive.read(name)).hexdigest() == digest
        xml.write_bytes(xml_bytes + b"\n")
        result = json.loads(subprocess.check_output(inspect))
        assert result["schema_valid"] and result["signature_integrity"] == "invalid", result
        xml.write_bytes(b'<!DOCTYPE test SYSTEM "file:///C:/test"><test/>')
        assert subprocess.run(inspect, capture_output=True).returncode == 1
        if args.check_gost:
            gost_fixture = Path(__file__).with_name("fixtures") / "fns-503-gost512.sig.b64"
            signature.write_bytes(base64.b64decode(gost_fixture.read_bytes()))
            xml.write_bytes(xml_bytes)
            result = json.loads(subprocess.check_output(inspect))
            assert result["schema_valid"] and result["signature_integrity"] == "verified", result
            xml.write_bytes(xml_bytes + b"\n")
            result = json.loads(subprocess.check_output(inspect))
            assert result["schema_valid"] and result["signature_integrity"] == "invalid", result
            print("PASS: installed CSP verified the synthetic FNS 5.03 GOST-512 signature and rejected altered XML.")
    profile = "FNS 5.03 delegation" if args.tax_delegated else "FNS 5.03" if is_tax else "EMCHD_1"
    print(f"PASS: official {profile} schema, detached RSA, certificate identifier, package integrity and XML rejection.")


if __name__ == "__main__":
    main()
