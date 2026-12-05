"""Check embedded PAdES LTA evidence against explicitly selected offline roots."""

import argparse
import asyncio
import io
import json
from pathlib import Path

from asn1crypto import pem, x509
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_timestamp
from pyhanko.sign.validation.ades import ades_lta_validation
from pyhanko.sign.validation.dss import DocumentSecurityStore, NoDSSFoundError
from pyhanko.sign.validation.policy_decl import (
    CertificateFetchingRule, PdfSignatureValidationSpec, RevinfoOnlineFetchingRule,
    RevocationInfoGatheringSpec, SignatureValidationSpec,
)
from pyhanko.sign.validation.errors import SignatureValidationError
from pyhanko_certvalidator.context import CertValidationPolicySpec
from pyhanko_certvalidator.policy_decl import CertRevTrustPolicy, REQUIRE_REVINFO
from pyhanko_certvalidator.registry import SimpleTrustManager

from pdf_workbench import GOST_DIGESTS, inspect_signatures


def read_root(path):
    data = path.read_bytes()
    if pem.detect(data):
        label, _, data = pem.unarmor(data)
        if label != "CERTIFICATE":
            raise ValueError("Expected a PEM or DER root certificate.")
    return x509.Certificate.load(data, strict=True)


def check_timestamp_trust(stamp, native_status, dss, roots):
    if native_status["signature"] != "verified" or dss is None or not roots:
        return "not_established"
    if stamp.signer_info["digest_algorithm"]["algorithm"].dotted in GOST_DIGESTS:
        return "unsupported_algorithm"
    try:
        context = dss.as_validation_context(dict(trust_roots=roots, allow_fetching=False, revocation_mode="require"))
        status = validate_pdf_timestamp(stamp, validation_context=context, skip_diff=True)
    except (SignatureValidationError, ValueError, NotImplementedError):
        return "not_established"
    if not (status.intact and status.valid and status.trusted):
        return "not_established"
    return "verified_with_selected_roots"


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
            if assembly is not None:
                if integrity is None:
                    integrity = inspect_signatures(reader, dotnet, assembly)
                signature = integrity[index]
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
                        "tsa_trust": check_timestamp_trust(
                            signatures[position], integrity[position]["document_timestamp"], dss, roots
                        ),
                    }
                    for position in later
                ]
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
    args = parser.parse_args()
    try:
        result = inspect_lta(args.input.read_bytes(), [read_root(path) for path in args.trust_root],
                             dotnet=args.dotnet, assembly=args.assembly)
        print(json.dumps(result, indent=2))
    except Exception as error:
        parser.exit(1, f"{type(error).__name__}: {error}\n")


if __name__ == "__main__":
    main()
