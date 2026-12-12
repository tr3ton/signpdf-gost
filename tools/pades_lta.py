"""Check embedded PAdES LTA evidence against explicitly selected offline roots."""

import argparse
import asyncio
from datetime import datetime
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import tempfile

from asn1crypto import algos, core, pem, x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_timestamp
from pyhanko.sign.validation.ades import ades_lta_validation
from pyhanko.sign.validation.dss import DocumentSecurityStore, NoDSSFoundError
from pyhanko.sign.validation.policy_decl import (
    CertificateFetchingRule, PdfSignatureValidationSpec, RevinfoOnlineFetchingRule,
    RevocationInfoGatheringSpec, SignatureValidationSpec,
)
from pyhanko.sign.validation.errors import SignatureValidationError
from pyhanko.sign.general import extract_certificate_info
from pyhanko_certvalidator import CertificateValidator
from pyhanko_certvalidator.context import CertValidationPolicySpec
from pyhanko_certvalidator.errors import PathError, RevokedError, ValidationError
from pyhanko_certvalidator.policy_decl import CertRevTrustPolicy, REQUIRE_REVINFO
from pyhanko_certvalidator.registry import SimpleTrustManager
from pyhanko_certvalidator.sig_validate import DEFAULT_VALIDATION_CONTEXT, DefaultSignatureValidator

from pdf_workbench import CREATE_NO_WINDOW, GOST_DIGESTS, backend_command, cms_payload, inspect_signatures


class SignedDer(core.Sequence):
    _fields = [
        ("data", core.Any),
        ("algorithm", algos.SignedDigestAlgorithm),
        ("signature", core.OctetBitString),
    ]


class CspSignatureValidator(DefaultSignatureValidator):
    def __init__(self, dotnet, assembly):
        self.command = backend_command(dotnet, assembly)

    def validate_signature(self, signature, signed_data, public_key_info, signature_algorithm,
                           context=DEFAULT_VALIDATION_CONTEXT):
        if signature_algorithm["algorithm"].dotted not in ("1.2.643.7.1.1.3.2", "1.2.643.7.1.1.3.3"):
            return super().validate_signature(signature, signed_data, public_key_info, signature_algorithm, context)
        if context.prehashed:
            raise UnsupportedAlgorithm("GOST verification requires the original DER payload.")
        encoded = SignedDer({
            "data": core.Any.load(signed_data, strict=True),
            "algorithm": signature_algorithm,
            "signature": signature,
        }).dump()
        with tempfile.TemporaryDirectory(prefix="signpdf-verify-der-") as directory:
            payload = Path(directory) / "signed.der"
            issuer = Path(directory) / "issuer.der"
            payload.write_bytes(encoded)
            issuer.write_bytes(public_key_info.dump())
            result = subprocess.run([*self.command, "verify-signed-der", str(payload), str(issuer)],
                                    capture_output=True, creationflags=CREATE_NO_WINDOW)
        if result.returncode:
            raise InvalidSignature("Windows could not verify the GOST signature.")


def read_root(path):
    data = path.read_bytes()
    if pem.detect(data):
        label, _, data = pem.unarmor(data)
        if label != "CERTIFICATE":
            raise ValueError("Expected a PEM or DER root certificate.")
    return x509.Certificate.load(data, strict=True)


def check_timestamp_trust(stamp, native_status, dss, roots, dotnet, assembly):
    if native_status["signature"] != "verified" or dss is None or not roots:
        return "not_established"
    if stamp.signer_info["digest_algorithm"]["algorithm"].dotted in GOST_DIGESTS:
        return check_timestamp_certificate_trust(stamp.signed_data, native_status, dss, roots, dotnet, assembly)
    try:
        context = dss.as_validation_context(dict(trust_roots=roots, allow_fetching=False, revocation_mode="require"))
        status = validate_pdf_timestamp(stamp, validation_context=context, skip_diff=True)
    except (SignatureValidationError, ValueError, NotImplementedError):
        return "not_established"
    if not (status.intact and status.valid and status.trusted):
        return "not_established"
    return "verified_with_selected_roots"


def check_timestamp_certificate_trust(signed_data, native_status, dss, roots, dotnet, assembly):
    certificate_info = extract_certificate_info(signed_data)
    certificate = certificate_info.signer_cert
    if sha256(certificate.dump()).hexdigest().upper() != native_status.get("certificate_sha256"):
        return "not_established"
    revocation = check_archived_revocation(
        certificate, certificate_info.other_certs, datetime.fromisoformat(native_status["time"]), roots, dss,
        signature_validator=CspSignatureValidator(dotnet, assembly),
    )
    return "verified_with_selected_roots" if revocation == "good_at_timestamp" else "not_established"


def inspect_signer_at(signature, time, roots, dss, dotnet, assembly):
    with tempfile.TemporaryDirectory(prefix="signpdf-historical-chain-") as directory:
        root = Path(directory)
        cms = root / "signature.p7s"
        cms.write_bytes(cms_payload(signature))
        paths = []
        for index, certificate in enumerate(roots):
            path = root / f"root-{index}.cer"
            path.write_bytes(certificate.dump())
            paths.append(str(path))
        paths.append("--intermediates")
        for index, certificate in enumerate(dss.load_certs()):
            path = root / f"intermediate-{index}.cer"
            path.write_bytes(certificate.dump())
            paths.append(str(path))
        process = subprocess.run(
            [*backend_command(dotnet, assembly), "inspect-cms-certificates-at", str(cms), time, *paths],
            capture_output=True, creationflags=CREATE_NO_WINDOW,
        )
    if process.returncode:
        return {"result": "unavailable", "time": time}
    signer, = json.loads(process.stdout)
    certificate_info = extract_certificate_info(signature.signed_data)
    return {
        "result": "checked",
        "time": time,
        "within_certificate_validity": signer["currently_valid"],
        "chain_trusted": signer["chain_trusted"],
        "revocation_using_windows_cache": signer["revocation"],
        "revocation_using_embedded_evidence": check_archived_revocation(
            certificate_info.signer_cert, certificate_info.other_certs, datetime.fromisoformat(time), roots, dss,
            signature_validator=CspSignatureValidator(dotnet, assembly)
        ),
        "chain_flags": signer["chain_flags"],
    }


def inspect_signature_timestamps(signature, dotnet, assembly, roots, archive=None):
    signer = signature.signer_info
    tokens = [token for attribute in signer["unsigned_attrs"]
              if attribute["type"].native == "signature_time_stamp_token"
              for token in attribute["values"]]
    if not tokens:
        return []
    reports = []
    with tempfile.TemporaryDirectory(prefix="signpdf-signature-timestamp-") as directory:
        stamped = Path(directory) / "signature.bin"
        token_path = Path(directory) / "timestamp.der"
        stamped.write_bytes(signer["signature"].native)
        command = [*backend_command(dotnet, assembly), "inspect-document-timestamp", str(stamped), str(token_path)]
        for token in tokens:
            token_path.write_bytes(token.dump())
            result = subprocess.run(command, capture_output=True, creationflags=CREATE_NO_WINDOW)
            report = json.loads(result.stdout) if result.returncode == 0 else {"signature": "unavailable"}
            report["tsa_trust"] = "not_established"
            if archive is not None and report["signature"] == "verified":
                archive_time, dss = archive
                if datetime.fromisoformat(report["time"]) <= datetime.fromisoformat(archive_time):
                    report["tsa_trust"] = check_timestamp_certificate_trust(
                        token["content"], report, dss, roots, dotnet, assembly
                    )
            reports.append(report)
    return reports


def check_archived_revocation(certificate, intermediates, time, roots, dss, *, signature_validator=None):
    if not (dss.crls or dss.ocsps):
        return "not_established"
    try:
        context = dss.as_validation_context(dict(
            trust_roots=roots, other_certs=list(intermediates), moment=time,
            allow_fetching=False, revocation_mode="require", signature_validator=signature_validator,
        ))
        validator = CertificateValidator(certificate, validation_context=context)
        path = asyncio.run(validator.async_validate_path())
    except RevokedError:
        return "revoked"
    except (PathError, ValidationError, ValueError, NotImplementedError, UnsupportedAlgorithm):
        return "not_established"
    return "good_at_timestamp" if path.pkix_len else "not_established"


def inspect_lta(source, roots, *, dotnet=None, assembly=None):
    reader = PdfFileReader(io.BytesIO(source), strict=True)
    if reader.security_handler is not None:
        raise ValueError("Encrypted PDFs require separate handling.")
    try:
        dss = DocumentSecurityStore.read_dss(reader)
        evidence = {"certificates": len(dss.certs), "crls": len(dss.crls), "ocsps": len(dss.ocsps)}
    except NoDSSFoundError:
        dss = None
        evidence = None
    signatures = reader.embedded_signatures
    stamps = [(index, item) for index, item in enumerate(signatures)
              if item.sig_object.get("/Type") == "/DocTimeStamp"]
    timestamp_dss = {}
    policy = CertValidationPolicySpec(SimpleTrustManager.build(trust_roots=roots),
                                      CertRevTrustPolicy(REQUIRE_REVINFO))
    offline = RevocationInfoGatheringSpec(
        online_fetching_rule=RevinfoOnlineFetchingRule.LOCAL_ONLY,
        certificate_fetching_rule=CertificateFetchingRule.NEVER_FETCH,
    )
    spec = PdfSignatureValidationSpec(SignatureValidationSpec(policy, revinfo_gathering_policy=offline))
    reports = []
    integrity = None
    for index, item in enumerate(signatures):
        if item.sig_object.get("/Type") == "/DocTimeStamp":
            continue
        later = [position for position, stamp in stamps if stamp.signed_revision > item.signed_revision]
        entry = {"field": item.field_name, "dss": evidence,
                 "later_document_timestamps": len(later)}
        reports.append(entry)
        oid = item.signer_info["digest_algorithm"]["algorithm"].dotted
        if oid in GOST_DIGESTS:
            entry["result"] = "algorithm_not_supported_for_lta"
            entry["archival_evidence"] = "not_established"
            if assembly is not None:
                if integrity is None:
                    integrity = inspect_signatures(reader, dotnet, assembly)
                signature = integrity[index]
                for position in later:
                    if position not in timestamp_dss:
                        revision = signatures[position].signed_revision
                        try:
                            timestamp_dss[position] = DocumentSecurityStore.read_dss(
                                reader.get_historical_resolver(revision)
                            )
                        except NoDSSFoundError:
                            timestamp_dss[position] = None
                entry["pdf_signature_integrity"] = {
                    "coverage": signature["coverage"],
                    "cryptographically_valid": signature["cryptographically_valid"],
                    "permitted_changes": signature["docmdp_ok"],
                }
                entry["document_timestamp_integrity"] = [
                    {
                        "field": integrity[position]["field"],
                        "revision": integrity[position]["revision"],
                        "coverage": integrity[position]["coverage"],
                        "signature": integrity[position]["document_timestamp"]["signature"],
                        "time": integrity[position]["document_timestamp"].get("time"),
                        "tsa_trust": check_timestamp_trust(
                            signatures[position], integrity[position]["document_timestamp"],
                            timestamp_dss[position], roots, dotnet, assembly
                        ),
                    }
                    for position in later
                ]
                entry["signer_at_trusted_document_timestamp"] = {"result": "not_established"}
                trusted_times = [(stamp["time"], position)
                                 for stamp, position in zip(entry["document_timestamp_integrity"], later)
                                 if stamp["time"] and stamp["tsa_trust"] == "verified_with_selected_roots"]
                markers = signature["pades_baseline_markers"]
                archive = None
                if (signature["cryptographically_valid"] is True and trusted_times
                        and markers and markers["cms_certificate_binding"] is True):
                    time, position = min(trusted_times, key=lambda pair: datetime.fromisoformat(pair[0]))
                    archive = time, timestamp_dss[position]
                    entry["signer_at_trusted_document_timestamp"] = inspect_signer_at(
                        item, time, roots, timestamp_dss[position], dotnet, assembly
                    )
                    signer = entry["signer_at_trusted_document_timestamp"]
                    revocation = signer.get("revocation_using_embedded_evidence")
                    if revocation == "revoked":
                        entry["archival_evidence"] = "signer_revoked"
                    elif (revocation == "good_at_timestamp" and signature["docmdp_ok"] is True
                          and signer.get("within_certificate_validity") is True
                          and signer.get("chain_trusted") is True
                          and integrity[position]["coverage"] == "ENTIRE_FILE"):
                        entry["archival_evidence"] = "verified_with_selected_roots"
                entry["signature_timestamp_integrity"] = inspect_signature_timestamps(
                    item, dotnet, assembly, roots, archive
                )
                entry["signer_at_trusted_signature_timestamp"] = {"result": "not_established"}
                signature_times = [stamp["time"] for stamp in entry["signature_timestamp_integrity"]
                                   if stamp["tsa_trust"] == "verified_with_selected_roots"]
                if archive is not None and signature_times:
                    entry["signer_at_trusted_signature_timestamp"] = inspect_signer_at(
                        item, min(signature_times, key=datetime.fromisoformat), roots, archive[1], dotnet, assembly
                    )
        elif item.sig_object.get("/SubFilter") != "/ETSI.CAdES.detached":
            entry["result"] = "not_pades_cades_subfilter"
        elif evidence is None or not entry["later_document_timestamps"]:
            entry["result"] = "insufficient_embedded_evidence"
        else:
            result = asyncio.run(ades_lta_validation(item, spec))
            timestamp = result.oldest_evidence_record_timestamp
            entry["validated_evidence_time"] = timestamp.isoformat() if timestamp else None
            entry["result"] = ("document_timestamp_not_verified"
                               if result.ades_subindic.name == "OK" and timestamp is None
                               else result.ades_subindic.name)
            entry["detail"] = result.failure_msg
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--trust-root", action="append", type=Path, required=True)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--assembly", type=Path, help="Also report Windows CMS and timestamp integrity for GOST.")
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    try:
        source = args.input.read_bytes()
        if args.expected_sha256 and sha256(source).hexdigest() != args.expected_sha256.lower():
            raise ValueError("PDF changed after it was opened. Open it again.")
        result = inspect_lta(source, [read_root(path) for path in args.trust_root],
                             dotnet=args.dotnet, assembly=args.assembly)
        print(json.dumps(result, indent=2))
    except Exception as error:
        parser.exit(1, f"{type(error).__name__}: {error}\n")


if __name__ == "__main__":
    main()
