"""PDF layer for signing (Contract 3, Member 3).

Writes and reads the embedded PDF signature: signature field, signature
dictionary (K3), fixed-width ``/ByteRange`` and the hex ``/Contents``
placeholder. pypdf is used only to read and write the PDF structure (K4,
K11); the ByteRange arithmetic, the coverage check and every decision about
which bytes are covered are ours.

Rules (K4): no ``cryptography``, ``openssl``, ``pdfsig``, pyHanko or endesive
here. Every parsing failure becomes ``PdfError`` with a generic message.

Byte layout written by ``prepare_for_signing`` (one indirect object)::

    << /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached
       /ByteRange [ 0 a b c          ]      <- fixed width, space padded
       /Contents <3082....000000>           <- gap [a, b), 2*size hex chars
       /M (D:YYYYMMDDHHmmSSZ) /Name (...) /Reason (...) >>

``a`` is the offset of ``<``, ``b`` the offset just after ``>`` and
``b + c`` the length of the file, so everything except the hex string is
covered by the digest.
"""

import hashlib
import io
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Tuple

from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    ArrayObject,
    ByteStringObject,
    DictionaryObject,
    IndirectObject,
    NameObject,
    NumberObject,
    TextStringObject,
)

__all__ = [
    "DEFAULT_SIGNATURE_SIZE",
    "ExtractedSignature",
    "PdfError",
    "PreparedPdf",
    "embed_signature",
    "extract_signature",
    "has_signature",
    "prepare_for_signing",
]

# Bytes reserved for the CMS in /Contents (hex: twice as many characters).
# Member 2 measured 1683-1770 bytes for usernames of 3-32 characters.
DEFAULT_SIGNATURE_SIZE = 8192

# Each /ByteRange number is written with this fixed width so filling in the
# real offsets never shifts the bytes after it. 10 digits cover files up to
# 9.3 GB, far above the 50 MiB upload limit.
BYTE_RANGE_WIDTH = 10

# Smallest and largest placeholder we accept (bytes of CMS).
MIN_SIGNATURE_SIZE = 256
MAX_SIGNATURE_SIZE = 65536

# How deep we follow /Kids in the AcroForm field tree.
MAX_FIELD_DEPTH = 32

GENERIC_ERROR = "PDF tidak dapat diproses"

SIGNATURE_FIELD_NAME = "MedVaultSignature"

# An invisible widget: Print (4) + Locked (128).
WIDGET_FLAGS = 132

ByteRange = Tuple[int, int, int, int]

# pypdf warnings quote bytes of the parsed file; keep document content out
# of the application log.
logging.getLogger("pypdf").setLevel(logging.ERROR)

_PLACEHOLDER_NUMBER = int("9" * BYTE_RANGE_WIDTH)
_BYTE_RANGE_RE = re.compile(
    rb"/ByteRange\s*\[\s*(\d{1,20})\s+(\d{1,20})\s+(\d{1,20})\s+(\d{1,20})\s*\]"
)
_HEX_CONTENTS_RE = re.compile(rb"/Contents\s*<([0-9A-Fa-f]*)>")


class PdfError(ValueError):
    """Any PDF that cannot be prepared, embedded or read. Generic message."""

    def __init__(self, message: str = GENERIC_ERROR):
        super().__init__(message)


@dataclass(frozen=True)
class PreparedPdf:
    """PDF with a zero-filled ``/Contents`` placeholder and a final ByteRange."""

    data: bytes
    byte_range: ByteRange

    def covered_digest(self) -> bytes:
        """SHA-256 over ``data[0:a]`` and ``data[b:b+c]`` (32 raw bytes)."""
        return _covered_digest(self.data, self.byte_range)


@dataclass(frozen=True)
class ExtractedSignature:
    """What ``extract_signature`` read from a signed PDF."""

    cms_der: bytes            # cut to the DER length; the rest was all zeros
    byte_range: ByteRange
    covered_digest: bytes     # SHA-256 over the bytes the raw ByteRange claims
    covers_whole_file: bool
    signature_count: int


# --- public API -------------------------------------------------------------


def prepare_for_signing(
    pdf: bytes,
    *,
    name: str,
    reason: str,
    signing_time: datetime,
    signature_size: int = DEFAULT_SIGNATURE_SIZE,
) -> PreparedPdf:
    """Add a signature field and dictionary, rewrite the file, fill ByteRange.

    The PDF is checked BEFORE anything is rewritten: encrypted PDFs and PDFs
    that already hold a signature field or a ``/ByteRange`` are refused
    (K1, K10, K11).
    """
    _require_bytes(pdf)
    pdf = bytes(pdf)
    if(not isinstance(name, str) or not isinstance(reason, str)):
        raise PdfError()
    if(not isinstance(signing_time, datetime)):
        raise PdfError()
    if(
        isinstance(signature_size, bool)
        or not isinstance(signature_size, int)
        or not MIN_SIGNATURE_SIZE <= signature_size <= MAX_SIGNATURE_SIZE
    ):
        raise PdfError()

    # Cheap byte check first: a signed PDF is never rewritten (K11).
    if(b"/ByteRange" in pdf):
        raise PdfError()

    reader = _open(pdf)
    try:
        if(len(reader.pages) < 1):
            raise PdfError()
        if(_signature_fields(reader, with_value_only=False)):
            raise PdfError()

        writer = PdfWriter(clone_from=reader)
        # pypdf writes its own %PDF-1.3 header; keep the source's version.
        writer.pdf_header = reader.pdf_header
        sig_ref = writer._add_object(_signature_dictionary(
            name=name,
            reason=reason,
            signing_time=signing_time,
            signature_size=signature_size,
        ))
        _add_signature_field(writer, sig_ref)

        out = io.BytesIO()
        writer.write(out)
        data = out.getvalue()
    except(PdfError):
        raise
    except Exception:
        # pypdf raises many types (PdfReadError, PdfStreamError, KeyError,
        # RecursionError ...); none of their text leaves this module.
        raise PdfError() from None

    return _fill_byte_range(data, signature_size)


def embed_signature(prepared: PreparedPdf, cms_der: bytes) -> bytes:
    """Write ``cms_der`` as lowercase hex into the ``/Contents`` gap.

    Only the hex digits between ``<`` and ``>`` change; every other byte,
    including the ByteRange, stays exactly as prepared.
    """
    if(not isinstance(prepared, PreparedPdf)):
        raise PdfError()
    if(not isinstance(cms_der, (bytes, bytearray)) or not cms_der):
        raise PdfError()

    data = prepared.data
    _, a, b, _ = prepared.byte_range
    if(not 0 < a < b <= len(data)):
        raise PdfError()
    if(data[a:a + 1] != b"<" or data[b - 1:b] != b">"):
        raise PdfError()

    gap_length = b - a - 2
    placeholder = data[a + 1:b - 1]
    if(placeholder.strip(b"0") != b""):
        # Not an empty placeholder: already embedded or not ours.
        raise PdfError()

    hex_cms = bytes(cms_der).hex().encode("ascii")
    if(len(hex_cms) > gap_length):
        raise PdfError()

    signed = data[:a + 1] + hex_cms.ljust(gap_length, b"0") + data[b - 1:]
    if(len(signed) != len(data)):
        raise PdfError()
    return signed


def extract_signature(pdf: bytes) -> ExtractedSignature:
    """Read the signature from a PDF without trusting pypdf for coverage.

    pypdf only proves the file parses and counts the signature fields. The
    ByteRange, the CMS and the covered bytes all come from the raw bytes.
    """
    _require_bytes(pdf)
    pdf = bytes(pdf)

    reader = _open(pdf)
    try:
        parsed_count = len(_signature_fields(reader, with_value_only=True))
    except Exception:
        # pypdf cannot read a (tampered) signature dictionary: the raw
        # /ByteRange scan below still counts it.
        parsed_count = 0

    raw_count = pdf.count(b"/ByteRange")
    if(raw_count == 0):
        # No signature dictionary we can read from the bytes.
        raise PdfError()

    match = _BYTE_RANGE_RE.search(pdf)
    if(match is None):
        raise PdfError()
    byte_range = tuple(int(group) for group in match.groups())

    cms_der, contents_at = _raw_contents(pdf, byte_range, match.start())
    covered_digest = _covered_digest(pdf, byte_range)
    covers_whole_file = (
        _covers_whole_file(pdf, byte_range)
        and contents_at == byte_range[1]
    )
    return ExtractedSignature(
        cms_der=cms_der,
        byte_range=byte_range,
        covered_digest=covered_digest,
        covers_whole_file=covers_whole_file,
        signature_count=max(parsed_count, raw_count),
    )


def has_signature(pdf: bytes) -> bool:
    """True if the PDF carries a signature, readable or not (K10): a raw
    ``/ByteRange [...]`` array, or a ``/FT /Sig`` field with a value."""
    if(not isinstance(pdf, (bytes, bytearray)) or not pdf):
        return False
    if(_BYTE_RANGE_RE.search(pdf) is not None):
        return True
    try:
        reader = _open(bytes(pdf))
        return bool(_signature_fields(reader, with_value_only=True))
    except Exception:
        return False


# --- helpers --------------------------------------------------------------


def _require_bytes(pdf) -> None:
    if(not isinstance(pdf, (bytes, bytearray)) or not pdf):
        raise PdfError()


def _open(pdf: bytes) -> PdfReader:
    """Parse with pypdf; any failure, and any encrypted PDF, is ``PdfError``."""
    if(not pdf.startswith(b"%PDF-")):
        raise PdfError()
    try:
        reader = PdfReader(io.BytesIO(pdf), strict=False)
        encrypted = reader.is_encrypted
        if(not encrypted):
            # Touch the page tree now so a broken file fails here.
            len(reader.pages)
    except Exception:
        raise PdfError() from None
    if(encrypted):
        raise PdfError()
    return reader


def _signature_dictionary(
    *, name: str, reason: str, signing_time: datetime, signature_size: int
) -> DictionaryObject:
    placeholder = ArrayObject(
        [NumberObject(0)] + [NumberObject(_PLACEHOLDER_NUMBER)] * 3
    )
    return DictionaryObject({
        NameObject("/Type"): NameObject("/Sig"),
        NameObject("/Filter"): NameObject("/Adobe.PPKLite"),
        NameObject("/SubFilter"): NameObject("/adbe.pkcs7.detached"),
        NameObject("/ByteRange"): placeholder,
        # pypdf writes a ByteStringObject as a hex string <...>.
        NameObject("/Contents"): ByteStringObject(b"\x00" * signature_size),
        NameObject("/M"): TextStringObject(_pdf_date(signing_time)),
        # pypdf escapes ( ) \ and non-ASCII text when it writes strings.
        NameObject("/Name"): TextStringObject(name),
        NameObject("/Reason"): TextStringObject(reason),
    })


def _add_signature_field(writer: PdfWriter, sig_ref: IndirectObject) -> None:
    """Invisible widget on page 1 that is also the signature field."""
    page = writer.pages[0]
    page_ref = page.indirect_reference

    widget = DictionaryObject({
        NameObject("/Type"): NameObject("/Annot"),
        NameObject("/Subtype"): NameObject("/Widget"),
        NameObject("/FT"): NameObject("/Sig"),
        NameObject("/T"): TextStringObject(SIGNATURE_FIELD_NAME),
        NameObject("/V"): sig_ref,
        NameObject("/F"): NumberObject(WIDGET_FLAGS),
        NameObject("/Rect"): ArrayObject([NumberObject(0)] * 4),
    })
    if(page_ref is not None):
        widget[NameObject("/P")] = page_ref
    widget_ref = writer._add_object(widget)

    annots = page.get("/Annots")
    if(annots is None):
        page[NameObject("/Annots")] = ArrayObject([widget_ref])
    else:
        annots = annots.get_object()
        if(not isinstance(annots, ArrayObject)):
            raise PdfError()
        annots.append(widget_ref)

    root = writer._root_object
    acroform = root.get("/AcroForm")
    if(acroform is None):
        acroform = DictionaryObject()
        root[NameObject("/AcroForm")] = writer._add_object(acroform)
    else:
        acroform = acroform.get_object()
        if(not isinstance(acroform, DictionaryObject)):
            raise PdfError()

    fields = acroform.get("/Fields")
    if(fields is None):
        acroform[NameObject("/Fields")] = ArrayObject([widget_ref])
    else:
        fields = fields.get_object()
        if(not isinstance(fields, ArrayObject)):
            raise PdfError()
        fields.append(widget_ref)
    # SignaturesExist (1) + AppendOnly (2).
    acroform[NameObject("/SigFlags")] = NumberObject(3)


def _fill_byte_range(data: bytes, signature_size: int) -> PreparedPdf:
    """Find the placeholders in the written bytes and fill in the ByteRange."""
    contents = b"<" + b"0" * (2 * signature_size) + b">"
    contents_matches = [
        m for m in _HEX_CONTENTS_RE.finditer(data)
        if m.group(0).endswith(contents)
    ]
    if(len(contents_matches) != 1):
        raise PdfError()
    a = contents_matches[0].end() - len(contents)
    b = contents_matches[0].end()
    c = len(data) - b

    range_matches = list(_BYTE_RANGE_RE.finditer(data))
    if(len(range_matches) != 1):
        raise PdfError()
    found = range_matches[0]
    expected = (0,) + (_PLACEHOLDER_NUMBER,) * 3
    if(tuple(int(g) for g in found.groups()) != expected):
        raise PdfError()

    # Replace only the array itself: "[ 0 9999999999 ... ]" keeps its width.
    array_start = data.index(b"[", found.start())
    array_end = found.end()
    width = array_end - array_start
    filled = ("[ 0 %d %d %d" % (a, b, c)).encode("ascii")
    if(len(filled) + 1 > width):
        raise PdfError()
    filled = filled.ljust(width - 1, b" ") + b"]"

    result = data[:array_start] + filled + data[array_end:]
    if(len(result) != len(data)):
        raise PdfError()
    byte_range = (0, a, b, c)
    if(not _covers_whole_file(result, byte_range)):
        raise PdfError()
    return PreparedPdf(data=result, byte_range=byte_range)


def _raw_contents(pdf: bytes, byte_range: ByteRange, range_at: int):
    """The CMS from the raw ``/Contents <hex>`` that starts at ByteRange[1].

    Returns ``(cms_der, offset_of_the_opening_bracket)``. A signature whose
    ``/Contents`` is missing, not hex or not one DER element followed by
    zeros gives ``(b"", offset or -1)``: the PDF is still a signed PDF, so
    the caller reports ``valid=False`` (``bad_format``) instead of 422.
    """
    candidates: List[Tuple[int, bytes]] = []
    for m in _HEX_CONTENTS_RE.finditer(pdf):
        candidates.append((m.start(1) - 1, m.group(1)))

    chosen = next((c for c in candidates if c[0] == byte_range[1]), None)
    if(chosen is None):
        return b"", -1
    at, hex_text = chosen

    if(not hex_text or len(hex_text) % 2):
        return b"", at
    raw = bytes.fromhex(hex_text.decode("ascii"))
    try:
        length = _der_total_length(raw)
    except(PdfError):
        return b"", at
    if(length > len(raw) or raw[length:].strip(b"\x00") != b""):
        return b"", at
    return raw[:length], at


def _covered_digest(data: bytes, byte_range: ByteRange) -> bytes:
    """SHA-256 over exactly the two ranges the ByteRange claims."""
    start1, length1, start2, length2 = byte_range
    sha = hashlib.sha256()
    sha.update(data[start1:start1 + length1])
    sha.update(data[start2:start2 + length2])
    return sha.digest()


def _covers_whole_file(data: bytes, byte_range: ByteRange) -> bool:
    """Four non-negative ints, b0 == 0, a <= b, gap [a, b) is exactly
    ``<hex>``, c >= 0 and b + c == len(data)."""
    if(len(byte_range) != 4):
        return False
    for value in byte_range:
        if(isinstance(value, bool) or not isinstance(value, int) or value < 0):
            return False
    start1, a, b, c = byte_range
    if(start1 != 0):
        return False
    if(not a < b):
        return False
    if(b + c != len(data)):
        return False
    gap = data[a:b]
    if(len(gap) < 2 or gap[:1] != b"<" or gap[-1:] != b">"):
        return False
    inner = gap[1:-1]
    if(not inner or len(inner) % 2):
        return False
    return re.fullmatch(rb"[0-9A-Fa-f]+", inner) is not None


def _der_total_length(data: bytes) -> int:
    """Length of the first DER element (tag + length + value); indefinite,
    long-form tags and truncated length headers are ``PdfError``."""
    if(len(data) < 2):
        raise PdfError()
    if(data[0] & 0x1F == 0x1F):
        raise PdfError()
    first = data[1]
    if(first < 0x80):
        return 2 + first
    count = first & 0x7F
    if(count == 0 or count > 4 or len(data) < 2 + count):
        raise PdfError()
    return 2 + count + int.from_bytes(data[2:2 + count], "big")


def _pdf_date(moment: datetime) -> str:
    """``D:YYYYMMDDHHmmSSZ`` in UTC (naive means UTC)."""
    if(moment.tzinfo is None):
        moment = moment.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    return moment.strftime("D:%Y%m%d%H%M%SZ")


def _signature_fields(reader: PdfReader, *, with_value_only: bool) -> set:
    """Identity of every ``/FT /Sig`` field (AcroForm tree and page widgets).

    With ``with_value_only`` only fields that carry a ``/V`` count, keyed by
    the signature dictionary, so one dictionary reached twice counts once.
    """
    found = set()
    seen = set()

    def key_of(ref, obj):
        if(isinstance(ref, IndirectObject)):
            return ("ref", ref.idnum, ref.generation)
        return ("obj", id(obj))

    def visit(ref, depth):
        if(depth > MAX_FIELD_DEPTH):
            return
        obj = ref.get_object() if ref is not None else None
        if(not isinstance(obj, DictionaryObject)):
            return
        mark = key_of(ref, obj)
        if(mark in seen):
            return
        seen.add(mark)

        if(obj.get("/FT") == "/Sig"):
            if(not with_value_only):
                found.add(mark)
            elif("/V" in obj):
                value_ref = obj.raw_get("/V")
                value = value_ref.get_object()
                if(isinstance(value, DictionaryObject)):
                    found.add(key_of(value_ref, value))

        kids = obj.get("/Kids")
        if(kids is not None):
            kids = kids.get_object()
            if(isinstance(kids, ArrayObject)):
                for kid in kids:
                    visit(kid, depth + 1)

    root = reader.trailer["/Root"].get_object()
    acroform = root.get("/AcroForm")
    if(acroform is not None):
        acroform = acroform.get_object()
        if(isinstance(acroform, DictionaryObject)):
            fields = acroform.get("/Fields")
            if(fields is not None):
                fields = fields.get_object()
                if(isinstance(fields, ArrayObject)):
                    for field in fields:
                        visit(field, 0)

    for page in reader.pages:
        annots = page.get("/Annots")
        if(annots is None):
            continue
        annots = annots.get_object()
        if(not isinstance(annots, ArrayObject)):
            continue
        for annot in annots:
            visit(annot, 0)
    return found
