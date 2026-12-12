"""Local PDF prototype. PDF revisions use pyHanko, test CMS uses SignPdfGost."""

import argparse
import base64
import binascii
from datetime import datetime
import hashlib
import io
import json
import math
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

from asn1crypto import parser as asn1_parser
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.layout import AxisAlignment, Margins, SimpleBoxLayoutRule
from pyhanko.sign.diff_analysis import DEFAULT_DIFF_POLICY
from pyhanko.sign.fields import FieldMDPSpec, MDPPerm, SigFieldSpec, SigSeedSubFilter, SigSeedValFlags, enumerate_sig_fields
from pyhanko.sign.general import extract_certificate_info
from pyhanko.sign.signers.cms_embedder import PdfCMSEmbedder, SigAppearanceSetup, SigIOSetup, SigMDPSetup, SigObjSetup
from pyhanko.sign.signers.pdf_byterange import SignatureObject
from pyhanko.sign.validation.generic_cms import validate_sig_integrity
from pyhanko.sign.validation.status import ModificationInfo, ModificationLevel, SignatureCoverageLevel
from pyhanko.stamp import StaticStampStyle


GOST_DIGESTS = {"1.2.643.2.2.9", "1.2.643.7.1.1.2.2", "1.2.643.7.1.1.2.3"}


CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
SIGNING_CANCELLED_EXIT_CODE = 3
SIGNING_AUTHENTICATION_EXIT_CODE = 4


class SigningCancelled(Exception):
    """The operator cancelled the cryptographic provider's signing operation."""


class SigningAuthenticationError(Exception):
    """The token refused or did not receive authentication."""


def backend_command(dotnet, assembly):
    binary = Path(assembly)
    if binary.suffix.lower() == ".exe":
        return [str(binary)]
    return [dotnet or "dotnet", str(binary)]

def inspect_signatures(reader, dotnet=None, assembly=None, *, certificates=False):
    reports = []
    for signature in reader.embedded_signatures:
        if signature.sig_object.get("/Type") == "/DocTimeStamp":
            reports.append(inspect_document_timestamp(signature, dotnet, assembly))
            continue
        if signature.sig_object.get("/SubFilter") not in ("/adbe.pkcs7.detached", "/ETSI.CAdES.detached"):
            raise ValueError(f"{signature.field_name}: unsupported PDF signature format.")
        encap = signature.signed_data["encap_content_info"]
        if encap["content_type"].native != "data" or encap["content"].native is not None:
            raise ValueError(f"{signature.field_name}: expected detached CMS data.")
        digest_oid = signature.signer_info["digest_algorithm"]["algorithm"].dotted
        verification_error = None
        if digest_oid in GOST_DIGESTS:
            if reader.strict and reader.xrefs.hybrid_xrefs_present:
                raise ValueError("Hybrid-reference PDF signatures are unsupported.")
            coverage = signature.evaluate_signature_coverage()
            signature.coverage = coverage
            signature.diff_result = signature.evaluate_modifications(DEFAULT_DIFF_POLICY)
            if coverage in (SignatureCoverageLevel.ENTIRE_FILE, SignatureCoverageLevel.ENTIRE_REVISION):
                intact, valid, verification_error = windows_verify_pdf(signature, dotnet, assembly)
            else:
                intact, valid, verification_error = None, None, "Incomplete signature coverage."
            modification_level = getattr(signature.diff_result, "modification_level", ModificationLevel.OTHER)
            permission = signature.docmdp_level
            status = ModificationInfo(
                coverage=coverage, diff_result=signature.diff_result,
                docmdp_ok=(modification_level != ModificationLevel.OTHER
                           and (permission is None or modification_level.value <= permission.value)),
            )
        else:
            signature.compute_integrity_info()
            status = ModificationInfo(**signature.summarise_integrity_info())
            intact, valid = validate_sig_integrity(
                signature.signer_info, signature.signer_cert, "data", signature.compute_digest(),
            )
        reports.append({
            "field": signature.field_name,
            "subfilter": str(signature.sig_object.get("/SubFilter")),
            "pades_baseline_markers": pades_baseline_markers(signature, dotnet, assembly),
            "revision": signature.signed_revision + 1,
            "digest_oid": digest_oid,
            "verification_error": verification_error,
            "coverage": status.coverage.name,
            "intact": intact,
            "cryptographically_valid": valid,
            "modification_level": status.modification_level.name if status.modification_level else None,
            "docmdp_ok": status.docmdp_ok,
            "certificates": inspect_pdf_certificates(signature, dotnet, assembly) if certificates else None,
        })
    return reports


def pades_baseline_markers(signature, dotnet=None, assembly=None):
    if signature.sig_object.get("/SubFilter") != "/ETSI.CAdES.detached":
        return None
    attrs = signature.signer_info["signed_attrs"]
    by_oid = {}
    if attrs.native is not None:
        for attribute in attrs:
            by_oid.setdefault(attribute["type"].dotted, []).append(attribute)
    ess_oid = "1.2.840.113549.1.9.16.2.47"
    references = by_oid.get(ess_oid, [])
    binding = None
    if len(references) == 1 and len(references[0]["values"]) == 1:
        entries = references[0]["values"][0]["certs"]
        if len(entries):
            algorithm = entries[0]["hash_algorithm"]["algorithm"]
            certificate = extract_certificate_info(signature.signed_data).signer_cert.dump()
            digest = None
            if algorithm.native == "sha256":
                digest = hashlib.sha256(certificate).digest()
            elif algorithm.dotted in ("1.2.643.7.1.1.2.2", "1.2.643.7.1.1.2.3") and assembly is not None:
                with tempfile.TemporaryDirectory(prefix="signpdf-cert-reference-") as directory:
                    path = Path(directory) / "signer.cer"
                    path.write_bytes(certificate)
                    result = subprocess.run([*backend_command(dotnet, assembly), "gost-hash-public", str(path),
                                             algorithm.dotted], capture_output=True, text=True,
                                            creationflags=CREATE_NO_WINDOW)
                if result.returncode == 0:
                    digest = bytes.fromhex(result.stdout.strip())
            if digest is not None:
                binding = entries[0]["cert_hash"].native == digest
    content_type = by_oid.get("1.2.840.113549.1.9.3", [])
    message_digest = by_oid.get("1.2.840.113549.1.9.4", [])
    return {
        "pdf_claimed_time": "/M" in signature.sig_object,
        "cms_content_type_data": (len(content_type) == 1 and len(content_type[0]["values"]) == 1
                                  and content_type[0]["values"][0].native == "data"),
        "cms_message_digest": len(message_digest) == 1 and len(message_digest[0]["values"]) == 1,
        "cms_certificate_binding": binding,
    }

def cms_payload(signature):
    encoded = signature.pkcs7_content
    size = asn1_parser.peek(encoded)
    if any(encoded[size:]):
        raise ValueError("Nonzero padding after signature CMS.")
    return encoded[:size]


def inspect_pdf_certificates(signature, dotnet, assembly):
    if assembly is None:
        return None
    with tempfile.TemporaryDirectory(prefix="signpdf-certificates-") as directory:
        path = Path(directory) / "signature.p7s"
        path.write_bytes(cms_payload(signature))
        result = subprocess.run([*backend_command(dotnet, assembly), "inspect-cms-certificates", str(path)],
                                capture_output=True, text=True, creationflags=CREATE_NO_WINDOW)
    return json.loads(result.stdout) if result.returncode == 0 else None

def run_pdf_verification(signature, dotnet, assembly, operation):
    start1, length1, start2, length2 = map(int, signature.byte_range)
    reader = signature.reader.stream
    with tempfile.TemporaryDirectory(prefix="signpdf-verify-") as directory:
        data = Path(directory) / "range.bin"
        cms = Path(directory) / "signature.p7s"
        with data.open("wb") as buffer:
            for start, length in ((start1, length1), (start2, length2)):
                reader.seek(start)
                while length:
                    chunk = reader.read(min(length, 1024 * 1024))
                    if not chunk:
                        raise ValueError("PDF byte range exceeds file size.")
                    buffer.write(chunk)
                    length -= len(chunk)
        cms.write_bytes(cms_payload(signature))
        return subprocess.run([*backend_command(dotnet, assembly), operation, str(data), str(cms)],
                              capture_output=True, text=True, creationflags=CREATE_NO_WINDOW)


def inspect_document_timestamp(signature, dotnet, assembly):
    if signature.sig_object.get("/SubFilter") != "/ETSI.RFC3161":
        raise ValueError(f"{signature.field_name}: unsupported document timestamp format.")
    if signature.reader.xrefs.hybrid_xrefs_present:
        raise ValueError("Hybrid-reference PDF timestamps are unsupported.")
    coverage = signature.evaluate_signature_coverage()
    complete = coverage in (SignatureCoverageLevel.ENTIRE_FILE, SignatureCoverageLevel.ENTIRE_REVISION)
    timestamp = {"signature": "unavailable"}
    if assembly is not None and complete:
        response = run_pdf_verification(signature, dotnet, assembly, "inspect-document-timestamp")
        if response.returncode == 0:
            timestamp = json.loads(response.stdout)
    return {
        "field": signature.field_name,
        "subfilter": "/ETSI.RFC3161",
        "revision": signature.signed_revision + 1,
        "coverage": coverage.name,
        "document_timestamp": timestamp,
    }


def windows_verify_pdf(signature, dotnet, assembly):
    if assembly is None:
        return None, None, "Windows CMS verification requires --assembly."
    result = run_pdf_verification(signature, dotnet, assembly, "verify-detached")
    if result.returncode == 0:
        return True, True, None
    reason = result.stderr.strip()
    if any(code in reason.lower() for code in ("0x80091007", "0x80096010", "0x80090006")):
        return False, False, reason
    return None, None, reason or "Windows verification did not complete."


def check_fieldmdp_list(policy):
    if policy.fields is not None and (
        not isinstance(policy.fields, generic.ArrayObject)
        or not all(isinstance(name, generic.TextStringObject) and name for name in policy.fields)
    ):
        raise ValueError("Invalid FieldMDP field list.")


def read_field_lock(lock, reader):
    if lock is None:
        return None, None
    if (not isinstance(lock, generic.DictionaryObject) or set(lock) - {"/Type", "/Action", "/Fields", "/P"}
            or lock.get("/Type", "/SigFieldLock") != "/SigFieldLock"):
        raise ValueError("Unsupported signature field lock.")
    policy = FieldMDPSpec.from_pdf_object(lock)
    check_fieldmdp_list(policy)
    if "/P" not in lock:
        return policy, None
    value = lock["/P"]
    if reader.input_version < (2, 0) or not isinstance(value, int) or value not in (1, 2, 3):
        raise ValueError("Invalid PDF 2.0 signature field lock permission.")
    return policy, MDPPerm(value)


def check_document_permissions(reader, field, existing):
    permission_reference = None
    if "/Perms" in reader.root:
        permissions = reader.root["/Perms"]
        if not existing or set(permissions.keys()) != {"/DocMDP"}:
            raise ValueError("Certified PDFs require a previously created, permitted signature field.")
        permission_reference = permissions.get_value_as_reference("/DocMDP")
    certification_found = False
    active_permission = None
    for previous in reader.embedded_signatures:
        refs = previous.sig_object["/Reference"] if "/Reference" in previous.sig_object else ()
        transforms = [ref.get_object().get("/TransformMethod") for ref in refs]
        is_certification = permission_reference is not None and previous.sig_object.container_ref == permission_reference
        allowed = {"/DocMDP", "/FieldMDP"} if is_certification else {"/FieldMDP"}
        if set(transforms) - allowed or len(transforms) != len(set(transforms)):
            raise ValueError("Unsupported or duplicate signature transforms.")
        if is_certification:
            if certification_found or "/DocMDP" not in transforms:
                raise ValueError("Unsupported certification transforms.")
            if previous.docmdp_level not in (MDPPerm.FILL_FORMS, MDPPerm.ANNOTATE):
                raise ValueError("The PDF certification prevents signing an existing field.")
            certification_found = True
            active_permission = previous.docmdp_level
        historical = reader.get_historical_resolver(previous.signed_revision)
        signed_field = historical.get_object(previous.sig_field.container_ref)
        signed_lock = read_field_lock(signed_field["/Lock"] if "/Lock" in signed_field else None, reader)
        current_lock = previous.sig_field["/Lock"] if "/Lock" in previous.sig_field else None
        if signed_lock != read_field_lock(current_lock, reader):
            raise ValueError("The signature field lock changed after signing.")
        lock_policy, permission = signed_lock
        if "/FieldMDP" in transforms:
            policy = previous.fieldmdp
            check_fieldmdp_list(policy)
            if lock_policy is not None:
                if lock_policy != policy:
                    raise ValueError("The signature field lock differs from the signed policy.")
                if permission is not None:
                    if (is_certification and previous.docmdp_level != permission
                            or active_permission is not None and permission.value > active_permission.value):
                        raise ValueError("The signature field lock conflicts with the document permissions.")
                    if permission == MDPPerm.NO_CHANGES:
                        raise ValueError("The signature field lock prevents further signatures.")
                    active_permission = permission
            if not existing or policy.is_locked(field):
                raise ValueError("FieldMDP only permits signing an existing, unlocked field.")
        elif lock_policy is not None or ("/Reference" in previous.sig_object and not transforms):
            raise ValueError("Unsupported signature lock or empty transform list.")
    if permission_reference is not None and not certification_found:
        raise ValueError("The referenced certification signature could not be established.")
    return active_permission

def check_seed_values(seed, subfilter, gost):
    if (not isinstance(seed, generic.DictionaryObject)
            or set(seed) - {"/Type", "/Ff", "/SubFilter", "/DigestMethod", "/Reasons", "/MDP"}
            or seed.get("/Type", "/SV") != "/SV"):
        raise ValueError("Unsupported signature seed requirements.")
    subfilter_flag = SigSeedValFlags.SUBFILTER.value
    digest_flag = SigSeedValFlags.DIGEST_METHOD.value
    reasons_flag = SigSeedValFlags.REASONS.value
    flags = seed["/Ff"] if "/Ff" in seed else 0
    if not isinstance(flags, int) or flags & ~(subfilter_flag | digest_flag | reasons_flag):
        raise ValueError("Unsupported mandatory signature seed requirements.")
    if "/MDP" in seed:
        mdp = seed["/MDP"]
        if (not isinstance(mdp, generic.DictionaryObject) or set(mdp) - {"/P"}
                or not isinstance(mdp.get("/P", 0), int)):
            raise ValueError("Invalid signature seed MDP policy.")
        if mdp.get("/P", 0) != 0:
            raise ValueError("The signature field requires a certification signature.")
    if "/Reasons" in seed:
        reasons = seed["/Reasons"]
        if not isinstance(reasons, generic.ArrayObject) or not all(
            isinstance(reason, generic.TextStringObject) for reason in reasons
        ):
            raise ValueError("Invalid signature seed reason list.")
        if flags & reasons_flag and list(reasons) != ["."]:
            raise ValueError("The signature field requires an explicit signing reason.")
    for key, flag in (("/SubFilter", subfilter_flag), ("/DigestMethod", digest_flag)):
        if key not in seed and not flags & flag:
            continue
        values = seed[key] if key in seed else None
        if not isinstance(values, generic.ArrayObject) or not all(isinstance(value, generic.NameObject) for value in values):
            raise ValueError(f"Invalid signature seed list {key}.")
        if not flags & flag:
            continue
        if key == "/SubFilter":
            supported = (SigSeedSubFilter.ADOBE_PKCS7_DETACHED.value, SigSeedSubFilter.PADES.value)
            if next((value for value in values if value in supported), None) != subfilter.value:
                raise ValueError("The signature field requires a different signature format.")
        elif gost or "/SHA256" not in values:
            raise ValueError("The signature field does not permit the selected digest algorithm.")


def prepare_pdf(source, field, existing, page, box, viewport_box, font, certificate, stamp, pades, gost):
    writer = IncrementalPdfFileWriter(io.BytesIO(source), strict=True)
    if writer.prev.security_handler is not None:
        raise ValueError("Encrypted PDFs are outside the signing prototype.")
    active_permission = check_document_permissions(writer.prev, field, existing)

    if not existing and any(enumerate_sig_fields(writer, with_name=field)):
        raise ValueError("Field already exists. Select it with --existing.")
    if page < 1:
        raise ValueError("Page numbers start at 1.")
    appearance = None
    if box is not None or viewport_box is not None:
        if existing:
            raise ValueError("Placement coordinates require a new signature field.")
        page_ref, _ = writer.prev.find_page_for_modification(page - 1)
        bounds, rotation = page_geometry(page_ref.get_object())
        if viewport_box is not None:
            box = pdf_rectangle(viewport_box, bounds, rotation)
        validate_placement(bounds, box)
        appearance = demo_appearance(font, box, rotation, certificate, stamp)
    spec = None if existing else SigFieldSpec(field, on_page=page - 1, box=box)
    embedder = PdfCMSEmbedder(new_field_spec=spec).write_cms(
        field, writer, existing_fields_only=existing,
    )
    field_ref = next(embedder)
    selected = field_ref.get_object()
    subfilter = SigSeedSubFilter.PADES if pades else SigSeedSubFilter.ADOBE_PKCS7_DETACHED
    if "/SV" in selected:
        check_seed_values(selected["/SV"], subfilter, gost)
    mdp_setup = None
    if "/Lock" in selected:
        policy, permission = read_field_lock(selected["/Lock"], writer.prev)
        if permission is not None and active_permission is not None and permission.value > active_permission.value:
            raise ValueError("The signature field lock would relax the document permissions.")
        mdp_setup = SigMDPSetup(md_algorithm="sha256", field_lock=policy)
    # Check inherited constraints, too. A malformed parent chain must fail closed.
    seen = set()
    while selected is not None:
        if id(selected) in seen:
            raise ValueError("Cycle in signature field parents.")
        seen.add(id(selected))
        if len(seen) > 1 and ("/Lock" in selected or "/SV" in selected):
            raise ValueError("Inherited field locks or seed values require separate policy checks.")
        selected = selected["/Parent"] if "/Parent" in selected else None
    embedder.send(SigObjSetup(SignatureObject(
        subfilter=subfilter,
        timestamp=datetime.now().astimezone() if pades else None,
        bytes_reserved=65536,
    ), mdp_setup=mdp_setup, appearance_setup=appearance))
    # pyHanko computes a SHA-256 digest while reserving the PDF byte range.
    # Only the offsets and the actual PDF bytes are passed to Windows CryptoAPI.
    prepared, stream = embedder.send(SigIOSetup(md_algorithm="sha256"))
    return embedder, prepared, stream


def page_geometry(page):
    inherited = {}
    seen = set()
    while page is not None:
        if id(page) in seen:
            raise ValueError("Cycle in page tree.")
        seen.add(id(page))
        for key in ("/CropBox", "/MediaBox", "/Rotate"):
            if key not in inherited and key in page:
                inherited[key] = page[key]
        page = page["/Parent"] if "/Parent" in page else None

    media = tuple(map(float, inherited["/MediaBox"]))
    crop = tuple(map(float, inherited.get("/CropBox", media)))
    left = max(media[0], crop[0])
    bottom = max(media[1], crop[1])
    right = min(media[2], crop[2])
    top = min(media[3], crop[3])
    rotation = int(inherited.get("/Rotate", 0)) % 360
    if not all(map(math.isfinite, (left, bottom, right, top))) or left >= right or bottom >= top:
        raise ValueError("Invalid visible page bounds.")
    if rotation not in (0, 90, 180, 270):
        raise ValueError("Unsupported page rotation.")
    return (left, bottom, right, top), rotation


def pdf_rectangle(viewport_box, bounds, rotation):
    x, y, width, height = viewport_box
    if not (0 <= x < x + width <= 1.000000000001 and 0 <= y < y + height <= 1.000000000001):
        raise ValueError("Preview rectangle must fit the whole page.")
    right, bottom = min(1, x + width), min(1, y + height)
    if rotation == 0:
        u0, v0, u1, v1 = x, 1 - bottom, right, 1 - y
    elif rotation == 90:
        u0, v0, u1, v1 = y, x, bottom, right
    elif rotation == 180:
        u0, v0, u1, v1 = 1 - right, y, 1 - x, bottom
    else:
        u0, v0, u1, v1 = 1 - bottom, 1 - right, 1 - y, 1 - x
    left, low, high, top = bounds
    return (math.ceil(left + u0 * (high - left)),
            math.ceil(low + v0 * (top - low)),
            math.floor(left + u1 * (high - left)),
            math.floor(low + v1 * (top - low)))


def validate_placement(bounds, box):
    left, bottom, right, top = bounds
    x0, y0, x1, y1 = box
    if not (left <= x0 < x1 <= right and bottom <= y0 < y1 <= top):
        raise ValueError("Signature rectangle is too small or extends outside the visible page.")


def read_stamp(profile):
    if profile is None:
        return {}
    stream = sys.stdin.buffer if str(profile) == "-" else profile.open("rb")
    try:
        raw = stream.read(4 * 1024 * 1024)
        if stream.read(1):
            raise ValueError("Stamp profile is too large.")
    finally:
        if stream is not sys.stdin.buffer:
            stream.close()
    profile_data = json.loads(raw)
    if not isinstance(profile_data, dict):
        raise ValueError("Invalid stamp profile.")
    return profile_data


def read_logo(raw):
    from PIL import Image, UnidentifiedImageError

    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("Logo exceeds two megabytes.")
    try:
        logo = Image.open(io.BytesIO(raw))
    except UnidentifiedImageError:
        logo = Image.open(io.BytesIO(rasterize_svg_logo(raw)))
    with logo:
        if logo.format not in ("PNG", "JPEG") or logo.width * logo.height > 8_000_000:
            raise ValueError("Logo must be PNG, JPEG or SVG with at most eight megapixels.")
        return logo.convert("RGBA")


def rasterize_svg_logo(raw):
    from lxml import etree
    from resvg_py import svg_to_bytes

    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, remove_comments=True, remove_pis=True)
    root = etree.fromstring(raw, parser=parser)
    namespace = "http://www.w3.org/2000/svg"
    if root.tag != f"{{{namespace}}}svg" or root.getroottree().docinfo.doctype:
        raise ValueError("Expected standalone SVG artwork without a document type.")
    shapes = {
        "svg", "g", "defs", "symbol", "use", "path", "rect", "circle", "ellipse", "line",
        "polyline", "polygon", "linearGradient", "radialGradient", "stop", "clipPath",
        "mask", "pattern", "title", "desc",
    }
    for count, node in enumerate(root.iter()):
        if count > 2500 or not isinstance(node.tag, str):
            raise ValueError("SVG logo is too complex or includes unsupported elements.")
        tag = etree.QName(node.tag)
        if tag.namespace != namespace or tag.localname not in shapes:
            raise ValueError("SVG logo must contain standalone vector artwork.")
        for raw_name, value in node.attrib.items():
            name = etree.QName(raw_name).localname.lower()
            if name in ("style", "base") or name.startswith("on"):
                raise ValueError("SVG stylesheets and events are unsupported.")
            if name == "href" and not re.fullmatch(r"#[a-zA-Z0-9_.:-]+", value):
                raise ValueError("SVG logo must not reference external files.")
            if "url" in value.lower() and not re.fullmatch(r"url\(#[a-zA-Z0-9_.:-]+\)", value.strip()):
                raise ValueError("SVG resource references must point to a local element.")
    return bytes(svg_to_bytes(svg_string=etree.tostring(root, encoding="unicode"),
                              width=512, height=512, skip_system_fonts=True))

def stamp_image(font, box, rotation, certificate, profile):
    from PIL import Image, ImageDraw, ImageFont

    if font is None:
        fonts = {"Arial": "arial.ttf", "Segoe UI": "segoeui.ttf",
                 "Calibri": "calibri.ttf", "Times New Roman": "times.ttf"}
        family = profile.get("font_family", "Arial")
        if family not in fonts:
            raise ValueError("Selected font family is unsupported.")
        font = Path(os.environ["WINDIR"]) / "Fonts" / fonts[family]
    if not font.is_file():
        raise ValueError("Provide a TrueType or OpenType font with --font.")
    x0, y0, x1, y1 = box
    box_width, box_height = x1 - x0, y1 - y0
    if rotation in (90, 270):
        box_width, box_height = box_height, box_width
    scale = min(3, 1500 / max(box_width, box_height))
    width, height = round(box_width * scale), round(box_height * scale)
    if width < 50 or height < 30:
        raise ValueError("Signature rectangle is too small for the demonstration stamp.")

    organization = profile.get("organization", "").strip()
    if len(organization) > 60 or any(ord(char) < 32 for char in organization):
        raise ValueError("Organization must fit on one line of at most 60 characters.")
    points = int(profile.get("font_size", 13))
    if not 8 <= points <= 22:
        raise ValueError("Stamp text size must be from 8 to 22 points.")
    border = profile.get("border", "#375E82")
    ink = profile.get("text", "#173B60")
    background = profile.get("background", "#EDF3F8")
    if any(re.fullmatch(r"#[a-fA-F0-9]{6}", color) is None for color in (border, ink, background)):
        raise ValueError("Use #RRGGBB colors for the stamp.")
    opacity = int(profile.get("background_opacity", 100))
    if not 0 <= opacity <= 100:
        raise ValueError("Background opacity must be from 0 to 100.")
    rgb = tuple(bytes.fromhex(background[1:]))
    image = Image.new("RGBA", (width, height), (*rgb, round(opacity * 255 / 100)))
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, width - 1, height - 1), outline=border, width=max(1, round(scale)))

    content_left = round(width * 0.05)
    content_right = width - content_left
    if logo_b64 := profile.get("logo"):
        try:
            raw_logo = base64.b64decode(logo_b64, validate=True)
        except (ValueError, binascii.Error) as error:
            raise ValueError("Invalid logo data.") from error
        logo = read_logo(raw_logo)
        logo.thumbnail((round(width * 0.22), round(height * 0.72)), Image.Resampling.LANCZOS)
        image.alpha_composite(logo, (content_left, (height - logo.height) // 2))
        content_left += logo.width + round(width * 0.05)
    algorithm = "ГОСТ 2012" if certificate is not None else "RSA"
    text = f"ТЕСТОВАЯ ЭЛЕКТРОННАЯ ПОДПИСЬ\nАлгоритм: {algorithm}"
    if certificate is not None:
        text += (f"\nВладелец: {certificate['name']}\nСертификат № {certificate['serial']}"
                 f"\nДействует: {certificate['start']} — {certificate['end']}")
    if organization:
        text += f"\nОрганизация (введено вручную): {organization}"
    size = min(round(points * scale), height // 3)
    while size >= 8:
        face = ImageFont.truetype(str(font), size)
        spacing = max(2, size // 3)
        left, top, right, bottom = draw.multiline_textbbox((0, 0), text, font=face, spacing=spacing)
        if right - left <= content_right - content_left and bottom - top <= height * 0.83:
            break
        size -= 1
    else:
        raise ValueError("Signature text does not fit the selected rectangle.")
    draw.multiline_text(
        ((content_left + content_right - right - left) / 2, (height - bottom - top) / 2),
        text, fill=ink, font=face, spacing=spacing, align="center",
    )
    return image


def demo_appearance(font, box, rotation, certificate, stamp):
    from pyhanko.pdf_utils.images import PdfImage

    image = stamp_image(font, box, rotation, certificate, stamp)
    style = StaticStampStyle(
        border_width=0,
        background=PdfImage(image.rotate(rotation, expand=True)),
        background_layout=SimpleBoxLayoutRule(AxisAlignment.ALIGN_MID, AxisAlignment.ALIGN_MID, Margins.uniform(0)),
    )
    return SigAppearanceSetup(style, datetime.now().astimezone(), name=None)


def preview_stamp(source, page, viewport_box, font, stamp, certificate=None):
    reader = PdfFileReader(io.BytesIO(source), strict=True)
    if reader.security_handler is not None or page < 1:
        raise ValueError("Preview requires a readable page of an unencrypted PDF.")
    page_ref, _ = reader.find_page_for_modification(page - 1)
    bounds, rotation = page_geometry(page_ref.get_object())
    box = pdf_rectangle(viewport_box, bounds, rotation)
    validate_placement(bounds, box)
    image = stamp_image(font, box, rotation, certificate, stamp)
    output = io.BytesIO()
    image.save(output, format="PNG")
    return base64.b64encode(output.getvalue()).decode("ascii")

def save_new(path, data):
    # Publish only after all checks, without overwriting existing files.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(data)
            file.close()
            os.link(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def describe_test_certificate(dotnet, assembly, thumbprint):
    if assembly is None or re.fullmatch(r"[a-fA-F0-9]{40}", thumbprint) is None:
        raise ValueError("Expected the thumbprint of an authorised test certificate.")
    result = subprocess.run([*backend_command(dotnet, assembly), "describe-test-gost", thumbprint],
                            capture_output=True, text=True, creationflags=CREATE_NO_WINDOW)
    if result.returncode:
        raise ValueError(result.stderr.strip() or "Test certificate is unavailable.")
    return json.loads(result.stdout)

def sign_pdf(source, output, field, existing, dotnet, assembly, *,
             page=1, box=None, viewport_box=None, font=None, gost_thumbprint=None, stamp=None, pades=False):
    gost = gost_thumbprint is not None
    if gost and re.fullmatch(r"[a-fA-F0-9]{40}", gost_thumbprint) is None:
        raise ValueError("Expected the thumbprint of an authorised test certificate.")
    if output.exists():
        raise FileExistsError(output)
    reader = PdfFileReader(io.BytesIO(source), strict=True)
    if reader.xrefs.hybrid_xrefs_present:
        raise ValueError("Signing hybrid-reference PDFs is unsupported.")
    if any(item.sig_object.get("/Type") == "/DocTimeStamp" for item in reader.embedded_signatures):
        raise ValueError("Adding a signature after a document timestamp is unsupported.")
    initial = inspect_signatures(reader, dotnet, assembly)
    for report in initial:
        if (not report["intact"] or not report["cryptographically_valid"]
                or (report["pades_baseline_markers"] is not None
                    and report["pades_baseline_markers"]["cms_certificate_binding"] is not True)
                or report["coverage"] not in ("ENTIRE_FILE", "ENTIRE_REVISION")
                or report["docmdp_ok"] is not True):
            raise ValueError("Existing signature has unverified integrity or changes.")

    certificate = describe_test_certificate(dotnet, assembly, gost_thumbprint) if gost else None
    embedder, prepared, stream = prepare_pdf(source, field, existing, page, box, viewport_box, font,
                                             certificate, stamp or {}, pades, gost)
    with stream:
        placeholder = stream.getvalue()
        signed_bytes = (
            placeholder[:prepared.reserved_region_start]
            + placeholder[prepared.reserved_region_end:]
        )
        with tempfile.TemporaryDirectory(prefix="signpdf-") as directory:
            data = Path(directory) / "range.bin"
            cms = Path(directory) / "signature.p7s"
            data.write_bytes(signed_bytes)
            command = backend_command(dotnet, assembly)
            if gost:
                command_name = "sign-detached-test-pades-gost" if pades else "sign-detached-test-gost"
                sign_args = [command_name, str(data), gost_thumbprint, str(cms), "--confirm-test-key"]
            else:
                command_name = "sign-detached-test-pades-rsa" if pades else "sign-detached-test-rsa"
                sign_args = [command_name, str(data), str(cms)]
            for arguments in (sign_args, ["verify-detached", str(data), str(cms)]):
                result = subprocess.run([*command, *arguments], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.PIPE, text=True, creationflags=CREATE_NO_WINDOW)
                if result.returncode:
                    if gost and arguments is sign_args:
                        if result.returncode == SIGNING_CANCELLED_EXIT_CODE:
                            raise SigningCancelled(result.stderr.strip() or "Signing cancelled by the operator.")
                        if result.returncode == SIGNING_AUTHENTICATION_EXIT_CODE:
                            raise SigningAuthenticationError(result.stderr.strip() or "Token authentication failed.")
                    raise ValueError(result.stderr.strip() or f"CMS backend failed (exit {result.returncode}).")
            embedder.send(cms.read_bytes())
        result = stream.getvalue()

    if not result.startswith(source):
        raise ValueError("PDF writer changed the original revision.")
    reports = inspect_signatures(PdfFileReader(io.BytesIO(result), strict=True), dotnet, assembly)
    if len(reports) != len(initial) + 1 or reports[-1]["field"] != field:
        raise ValueError("Unexpected signature fields after incremental update.")
    for report in reports:
        if (not report["intact"] or not report["cryptographically_valid"]
                or (report["pades_baseline_markers"] is not None
                    and report["pades_baseline_markers"]["cms_certificate_binding"] is not True)
                or report["coverage"] not in ("ENTIRE_FILE", "ENTIRE_REVISION")
                or report["docmdp_ok"] is not True):
            raise ValueError("PDF signature integrity or revision checks failed.")
    if reports[-1]["coverage"] != SignatureCoverageLevel.ENTIRE_FILE.name:
        raise ValueError("New signature does not cover the current PDF revision.")
    if gost and reports[-1]["digest_oid"] not in GOST_DIGESTS - {"1.2.643.2.2.9"}:
        raise ValueError("The signature does not use a GOST 2012 digest.")
    if pades and not all((reports[-1]["pades_baseline_markers"] or {}).get(key) is True for key in
                         ("pdf_claimed_time", "cms_content_type_data", "cms_message_digest",
                          "cms_certificate_binding")):
        raise ValueError("Expected PAdES markers were not found in the generated PDF.")
    save_new(output, result)
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    tokens = commands.add_parser("list-token-certificates")
    tokens.add_argument("--dotnet", default="dotnet")
    tokens.add_argument("--assembly", required=True, type=Path)
    inspect = commands.add_parser("inspect")
    inspect.add_argument("input", type=Path)
    inspect.add_argument("--dotnet", default="dotnet")
    inspect.add_argument("--assembly", type=Path)
    inspect.add_argument("--expected-sha256")
    inspect.add_argument("--certificates", action="store_true")
    fields = commands.add_parser("list-empty-fields")
    fields.add_argument("input", type=Path)
    fields.add_argument("--expected-sha256")
    preview = commands.add_parser("stamp-preview")
    preview.add_argument("input", type=Path)
    preview.add_argument("--expected-sha256")
    preview.add_argument("--page", type=int, required=True)
    preview.add_argument("--viewport-box", nargs=4, type=float, required=True)
    preview.add_argument("--font", type=Path)
    preview.add_argument("--stamp-profile", type=Path)
    preview.add_argument("--test-thumbprint")
    preview.add_argument("--dotnet", default="dotnet")
    preview.add_argument("--assembly", type=Path)
    sign = commands.add_parser("sign-test-rsa", aliases=["sign-test-gost"])
    sign.add_argument("input", type=Path)
    sign.add_argument("output", type=Path)
    sign.add_argument("--field", required=True)
    sign.add_argument("--existing", action="store_true")
    sign.add_argument("--page", type=int, default=1, help="1-based page number")
    placement = sign.add_mutually_exclusive_group()
    placement.add_argument("--box", nargs=4, type=int, metavar=("X0", "Y0", "X1", "Y1"),
                      help="Visible signature rectangle in PDF points")
    placement.add_argument("--viewport-box", nargs=4, type=float, metavar=("X", "Y", "WIDTH", "HEIGHT"),
                           help="Fractions of displayed page measured from the top left")
    sign.add_argument("--font", type=Path, help="Font for the visible signature")
    sign.add_argument("--stamp-profile", type=Path)
    sign.add_argument("--dotnet", default="dotnet")
    sign.add_argument("--assembly", required=True, type=Path)
    sign.add_argument("--expected-sha256")
    sign.add_argument("--test-thumbprint")
    sign.add_argument("--confirm-test-key", action="store_true")
    sign.add_argument("--pades-b-b", action="store_true", help="Build and check baseline PAdES markers")
    args = parser.parse_args()
    try:
        if args.command == "list-token-certificates":
            result = subprocess.run([*backend_command(args.dotnet, args.assembly), "list-token-certificates"],
                                    capture_output=True, text=True, creationflags=CREATE_NO_WINDOW)
            if result.returncode:
                raise ValueError(result.stderr.strip() or "Token discovery failed.")
            print(result.stdout.strip())
            return 0
        source = args.input.read_bytes()
        if args.expected_sha256 and hashlib.sha256(source).hexdigest() != args.expected_sha256.lower():
            raise ValueError("PDF changed after it was opened. Open it again.")
        if args.command in ("inspect", "list-empty-fields"):
            reader = PdfFileReader(io.BytesIO(source), strict=True)
            if reader.security_handler is not None:
                raise ValueError("Encrypted PDF inspection requires password support.")
            if args.command == "inspect":
                result = inspect_signatures(reader, args.dotnet, args.assembly, certificates=args.certificates)
            else:
                result = [name for name, _, _ in enumerate_sig_fields(reader, filled_status=False)]
        elif args.command == "stamp-preview":
            certificate = (describe_test_certificate(args.dotnet, args.assembly, args.test_thumbprint)
                           if args.test_thumbprint else None)
            result = preview_stamp(source, args.page, args.viewport_box, args.font, read_stamp(args.stamp_profile),
                                   certificate)
        else:
            if args.command == "sign-test-gost":
                if not args.test_thumbprint or not args.confirm_test_key:
                    raise ValueError("Specify --test-thumbprint and confirm an authorised test key.")
            elif args.test_thumbprint or args.confirm_test_key:
                raise ValueError("Test certificate options require sign-test-gost.")
            result = sign_pdf(
                source, args.output, args.field, args.existing, args.dotnet, args.assembly,
                page=args.page, box=args.box, viewport_box=args.viewport_box, font=args.font,
                gost_thumbprint=args.test_thumbprint, stamp=read_stamp(args.stamp_profile), pades=args.pades_b_b,
            )
    except SigningCancelled as error:
        print(str(error), file=sys.stderr)
        return SIGNING_CANCELLED_EXIT_CODE
    except SigningAuthenticationError as error:
        print(str(error), file=sys.stderr)
        return SIGNING_AUTHENTICATION_EXIT_CODE
    except Exception as error:
        print(f"{type(error).__name__}: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
