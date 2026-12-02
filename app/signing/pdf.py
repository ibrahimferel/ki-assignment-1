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

DEFAULT_SIGNATURE_SIZE = 8192
BYTE_RANGE_WIDTH = 10
MIN_SIGNATURE_SIZE = 256
MAX_SIGNATURE_SIZE = 65536
MAX_FIELD_DEPTH = 32
GENERIC_ERROR = "PDF tidak dapat diproses"
SIGNATURE_FIELD_NAME = "MedVaultSignature"
WIDGET_FLAGS = 132

ByteRange = Tuple[int, int, int, int]
logging.getLogger("pypdf").setLevel(logging.ERROR)

_PLACEHOLDER_NUMBER = int("9" * BYTE_RANGE_WIDTH)
_BYTE_RANGE_RE = re.compile(
    rb"/ByteRange\s*\[\s*(\d{1,20})\s+(\d{1,20})\s+(\d{1,20})\s+(\d{1,20})\s*\]"
)
_HEX_CONTENTS_RE = re.compile(rb"/Contents\s*<([0-9A-Fa-f]*)>")

class PdfError(ValueError):
    def __init__(self, message: str = GENERIC_ERROR):
        super().__init__(message)

@dataclass(frozen=True)
class PreparedPdf:
    data: bytes
    byte_range: ByteRange

    def covered_digest(self) -> bytes:
        return _covered_digest(self.data, self.byte_range)

@dataclass(frozen=True)
class ExtractedSignature:
    cms_der: bytes
    byte_range: ByteRange
    covered_digest: bytes
    covers_whole_file: bool
    signature_count: int

def prepare_for_signing(
    pdf: bytes,
    *,
    name: str,
    reason: str,
    signing_time: datetime,
    signature_size: int = DEFAULT_SIGNATURE_SIZE,
) -> PreparedPdf:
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

    if(b"/ByteRange" in pdf):
        raise PdfError()

    reader = _open(pdf)
    try:
        if(len(reader.pages) < 1):
            raise PdfError()
        if(_signature_fields(reader, with_value_only=False)):
            raise PdfError()

        writer = PdfWriter(clone_from=reader)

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
        raise PdfError() from None

    return _fill_byte_range(data, signature_size)

def embed_signature(prepared: PreparedPdf, cms_der: bytes) -> bytes:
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
        raise PdfError()

    hex_cms = bytes(cms_der).hex().encode("ascii")
    if(len(hex_cms) > gap_length):
        raise PdfError()

    signed = data[:a + 1] + hex_cms.ljust(gap_length, b"0") + data[b - 1:]
    if(len(signed) != len(data)):
        raise PdfError()
    return signed

def extract_signature(pdf: bytes) -> ExtractedSignature:
    _require_bytes(pdf)
    pdf = bytes(pdf)

    reader = _open(pdf)
    try:
        parsed_count = len(_signature_fields(reader, with_value_only=True))
    except Exception:
        parsed_count = 0

    raw_count = pdf.count(b"/ByteRange")
    if(raw_count == 0):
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
    if(not isinstance(pdf, (bytes, bytearray)) or not pdf):
        return False
    if(_BYTE_RANGE_RE.search(pdf) is not None):
        return True
    try:
        reader = _open(bytes(pdf))
        return bool(_signature_fields(reader, with_value_only=True))
    except Exception:
        return False

def _require_bytes(pdf) -> None:
    if(not isinstance(pdf, (bytes, bytearray)) or not pdf):
        raise PdfError()

def _open(pdf: bytes) -> PdfReader:
    if(not pdf.startswith(b"%PDF-")):
        raise PdfError()
    try:
        reader = PdfReader(io.BytesIO(pdf), strict=False)
        encrypted = reader.is_encrypted
        if(not encrypted):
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

        NameObject("/Contents"): ByteStringObject(b"\x00" * signature_size),
        NameObject("/M"): TextStringObject(_pdf_date(signing_time)),

        NameObject("/Name"): TextStringObject(name),
        NameObject("/Reason"): TextStringObject(reason),
    })

def _add_signature_field(writer: PdfWriter, sig_ref: IndirectObject) -> None:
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

    acroform[NameObject("/SigFlags")] = NumberObject(3)

def _fill_byte_range(data: bytes, signature_size: int) -> PreparedPdf:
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
    start1, length1, start2, length2 = byte_range
    sha = hashlib.sha256()
    sha.update(data[start1:start1 + length1])
    sha.update(data[start2:start2 + length2])
    return sha.digest()

def _covers_whole_file(data: bytes, byte_range: ByteRange) -> bool:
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
    if(moment.tzinfo is None):
        moment = moment.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    return moment.strftime("D:%Y%m%d%H%M%SZ")

def _signature_fields(reader: PdfReader, *, with_value_only: bool) -> set:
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