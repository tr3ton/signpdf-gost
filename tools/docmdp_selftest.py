"""Exercise permitted and forbidden incremental updates of certified PDFs."""

import argparse
from datetime import datetime, timezone
import io
from pathlib import Path
import tempfile
from unittest.mock import patch

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.fields import (
    FieldMDPAction, FieldMDPSpec, MDPPerm, SigFieldSpec, append_signature_field, enumerate_sig_fields,
)
from pyhanko.sign.signers import PdfSignatureMetadata, PdfSigner, SimpleSigner
from pyhanko_certvalidator.registry import SimpleCertificateStore

from pades_lta_selftest import key, make_certificate, private_data, subject
from pdf_workbench import sign_pdf
from stage2_selftest import fixture


def check_docmdp(dotnet, assembly):
    name = subject("Synthetic PDF certification")
    signing_key = key()
    cert = make_certificate(name, signing_key, name, signing_key, datetime.now(timezone.utc))
    signer = SimpleSigner(cert, private_data(signing_key), SimpleCertificateStore())
    for allowed in (False, True):
        metadata = PdfSignatureMetadata(field_name="Certification", certify=True,
                                        docmdp_permissions=MDPPerm.FILL_FORMS if allowed else MDPPerm.NO_CHANGES)
        certified = PdfSigner(metadata, signer).sign_pdf(
            IncrementalPdfFileWriter(io.BytesIO(fixture(True)))
        ).getvalue()
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "second.pdf"
            try:
                reports = sign_pdf(certified, output, "Existing", True, dotnet, assembly)
            except ValueError:
                if allowed:
                    raise
                assert not output.exists()
            else:
                assert allowed
                assert output.read_bytes().startswith(certified)
                assert [item["coverage"] for item in reports] == ["ENTIRE_REVISION", "ENTIRE_FILE"]
                assert all(item["docmdp_ok"] and item["cryptographically_valid"] for item in reports)
            another = Path(work) / "new-field.pdf"
            try:
                sign_pdf(certified, another, "NewField", False, dotnet, assembly)
            except ValueError:
                assert not another.exists()
            else:
                raise AssertionError("A new field bypassed the certification policy.")


def check_fieldmdp(dotnet, assembly):
    name = subject("Synthetic PDF field lock")
    signing_key = key()
    cert = make_certificate(name, signing_key, name, signing_key, datetime.now(timezone.utc))
    signer = SimpleSigner(cert, private_data(signing_key), SimpleCertificateStore())
    scenarios = (
        (FieldMDPAction.ALL, None, False),
        (FieldMDPAction.INCLUDE, ["Existing"], False),
        (FieldMDPAction.INCLUDE, ["Certification"], True),
        (FieldMDPAction.EXCLUDE, ["Existing"], True),
        (FieldMDPAction.EXCLUDE, ["Certification"], False),
    )
    for action, fields, allowed in scenarios:
        for certify in (False, True):
            metadata = PdfSignatureMetadata(field_name="Certification", certify=certify,
                                            docmdp_permissions=MDPPerm.FILL_FORMS)
            spec = SigFieldSpec("Certification", field_mdp_spec=FieldMDPSpec(action, fields))
            signed = PdfSigner(metadata, signer, new_field_spec=spec).sign_pdf(
                IncrementalPdfFileWriter(io.BytesIO(fixture(True)))
            ).getvalue()
            with tempfile.TemporaryDirectory() as work:
                output = Path(work) / "second.pdf"
                if allowed:
                    reports = sign_pdf(signed, output, "Existing", True, dotnet, assembly)
                    assert output.read_bytes().startswith(signed)
                    assert all(item["docmdp_ok"] and item["cryptographically_valid"] for item in reports)
                else:
                    try:
                        sign_pdf(signed, output, "Existing", True, dotnet, assembly)
                    except ValueError as error:
                        assert "unlocked field" in str(error), error
                        assert not output.exists()
                    else:
                        raise AssertionError("A locked field was signed.")


def check_own_field_lock(dotnet, assembly):
    writer = IncrementalPdfFileWriter(io.BytesIO(fixture(True)))
    lock = FieldMDPSpec(FieldMDPAction.INCLUDE, ["Existing"])
    append_signature_field(writer, SigFieldSpec("Locking", field_mdp_spec=lock))
    append_signature_field(writer, SigFieldSpec("Unlocked"))
    stream = io.BytesIO()
    writer.write(stream)
    with tempfile.TemporaryDirectory() as work:
        first = Path(work) / "first.pdf"
        sign_pdf(stream.getvalue(), first, "Locking", True, dotnet, assembly)
        source = first.read_bytes()
        signed, = PdfFileReader(io.BytesIO(source)).embedded_signatures
        assert signed.fieldmdp.is_locked("Existing")
        denied = Path(work) / "denied.pdf"
        try:
            sign_pdf(source, denied, "Existing", True, dotnet, assembly)
        except ValueError as error:
            assert "unlocked field" in str(error), error
            assert not denied.exists()
        else:
            raise AssertionError("The newly signed lock was ignored.")
        second = Path(work) / "second.pdf"
        reports = sign_pdf(source, second, "Unlocked", True, dotnet, assembly)
        assert second.read_bytes().startswith(source)
        assert all(report["cryptographically_valid"] and report["docmdp_ok"] for report in reports)


def check_seed_requirements(dotnet, assembly):
    for subfilter, digest, reasons, certification, error in (
        ("/adbe.pkcs7.detached", "/SHA256", None, None, None),
        ("/ETSI.CAdES.detached", "/SHA256", None, None, "different signature format"),
        ("/adbe.pkcs7.detached", "/SHA512", None, None, "selected digest algorithm"),
        ("/adbe.pkcs7.detached", "/SHA256", ["."], 0, None),
        ("/adbe.pkcs7.detached", "/SHA256", ["Подтверждаю"], 0, "explicit signing reason"),
        ("/adbe.pkcs7.detached", "/SHA256", None, 2, "certification signature"),
    ):
        writer = IncrementalPdfFileWriter(io.BytesIO(fixture(True)))
        _, _, reference = next(enumerate_sig_fields(writer, with_name="Existing"))
        name = generic.pdf_name
        seed = generic.DictionaryObject({
            name("/Type"): name("/SV"),
            name("/Ff"): generic.NumberObject(66 | (8 if reasons is not None else 0)),
            name("/SubFilter"): generic.ArrayObject([name(subfilter)]),
            name("/DigestMethod"): generic.ArrayObject([name(digest)]),
        })
        if reasons is not None:
            seed[name("/Reasons")] = generic.ArrayObject([generic.TextStringObject(reason) for reason in reasons])
        if certification is not None:
            seed[name("/MDP")] = generic.DictionaryObject({name("/P"): generic.NumberObject(certification)})
        reference.get_object()[name("/SV")] = writer.add_object(seed)
        writer.mark_update(reference)
        stream = io.BytesIO()
        writer.write(stream)
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "signed.pdf"
            args = (stream.getvalue(), output, "Existing", True, dotnet, assembly)
            if error is None:
                report, = sign_pdf(*args)
                assert report["cryptographically_valid"] and report["coverage"] == "ENTIRE_FILE"
                signature, = PdfFileReader(io.BytesIO(output.read_bytes())).embedded_signatures
                assert "/Reason" not in signature.sig_object and "/Perms" not in signature.reader.root
            else:
                with patch("pdf_workbench.subprocess.run") as backend:
                    try:
                        sign_pdf(*args)
                    except ValueError as rejected:
                        assert error in str(rejected), rejected
                    else:
                        raise AssertionError("A mandatory seed value was ignored.")
                    backend.assert_not_called()
                assert not output.exists()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--assembly", required=True, type=Path)
    args = parser.parse_args()
    check_docmdp(args.dotnet, args.assembly)
    check_fieldmdp(args.dotnet, args.assembly)
    check_own_field_lock(args.dotnet, args.assembly)
    check_seed_requirements(args.dotnet, args.assembly)
    print("PASS: existing fields respect DocMDP, FieldMDP, and supported mandatory seed values.")
