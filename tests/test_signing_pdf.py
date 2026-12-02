"""Contract 3: the PDF layer (``app/signing/pdf.py``), Member 3 Tugas 2-3.

Only the PDF layer is tested here; the CMS is a dummy DER element, so these
tests need no key and no database.
"""

import hashlib
import io
import random
import re
import subprocess
from datetime import datetime, timedelta, timezone

import pytest
from pypdf import PdfReader

from app.signing import pdf as signing_pdf
from app.signing.pdf import (
    DEFAULT_SIGNATURE_SIZE,
    PdfError,
    PreparedPdf,
    embed_signature,
    extract_signature,
    has_signature,
    prepare_for_signing,
)
from signing_support import (
    FIXED_TIME,
    PDFINFO,
    append_incremental_update,
    append_second_signature,
    byte_range_of,
    empty_signature_field_pdf,
    encrypted_pdf,
    incremental_unsigned_pdf,
    make_pdf,
    needs_pdfinfo,
    placeholder_signed,
    pypdf_pdf,
    remove_signature_dictionary,
    set_byte_range,
    set_contents_hex,
    text_field_pdf,
    truncate,
)

DUMMY_CMS = b"\x30\x03\x02\x01\x01"
SIGNABLE = {
    "hand-written, 1 page": lambda: make_pdf(),
    "hand-written, 3 pages": lambda: make_pdf(pages=3),
    "made by pypdf": pypdf_pdf,
    "with a text field": text_field_pdf,
    "with an incremental update": incremental_unsigned_pdf,
}


def prepare(pdf=None, **kwargs):
    kwargs.setdefault("name", "alice")
    kwargs.setdefault("reason", "test")
    kwargs.setdefault("signing_time", FIXED_TIME)
    return prepare_for_signing(make_pdf() if pdf is None else pdf, **kwargs)


def signature_dictionary(pdf, reader=None):
    reader = reader or PdfReader(io.BytesIO(pdf))
    for ref in reader.trailer["/Root"]["/AcroForm"]["/Fields"]:
        field = ref.get_object()
        if field.get("/FT") == "/Sig":
            return field, field["/V"].get_object()
    raise AssertionError("no signature field")


# ------------------------------------------------------ prepare_for_signing


def test_prepare_returns_a_fixed_layout():
    prepared = prepare()
    data = prepared.data
    start1, a, b, c = prepared.byte_range

    assert isinstance(prepared, PreparedPdf)
    assert start1 == 0 and b + c == len(data)
    assert data[a:b] == b"<" + b"0" * (2 * DEFAULT_SIGNATURE_SIZE) + b">"
    assert byte_range_of(data) == prepared.byte_range


def test_prepare_writes_the_k3_signature_dictionary_and_field():
    data = prepare().data
    reader = PdfReader(io.BytesIO(data))
    field, sig = signature_dictionary(data, reader)
    root = reader.trailer["/Root"]

    assert sig["/Type"] == "/Sig"
    assert sig["/Filter"] == "/Adobe.PPKLite"
    assert sig["/SubFilter"] == "/adbe.pkcs7.detached"
    assert sig["/M"] == "D:20261201080000Z"
    assert sig["/Name"] == "alice"
    assert sig["/Reason"] == "test"
    assert root["/AcroForm"]["/SigFlags"] == 3
    assert field["/Subtype"] == "/Widget"
    assert [float(v) for v in field["/Rect"]] == [0, 0, 0, 0]  # invisible
    widget_ids = {a.idnum for a in reader.pages[0]["/Annots"]}
    assert field.indirect_reference.idnum in widget_ids


def test_covered_digest_is_sha256_of_both_ranges():
    prepared = prepare()
    _, a, b, c = prepared.byte_range
    expected = hashlib.sha256(prepared.data[:a] + prepared.data[b:b + c])
    assert prepared.covered_digest() == expected.digest()


def test_the_signing_time_is_written_in_utc():
    jakarta = timezone(timedelta(hours=7))
    data = prepare(signing_time=datetime(2026, 12, 1, 15, 0, 0,
                                         tzinfo=jakarta)).data
    assert signature_dictionary(data)[1]["/M"] == "D:20261201080000Z"
    naive = prepare(signing_time=datetime(2026, 12, 1, 8, 0, 0)).data
    assert signature_dictionary(naive)[1]["/M"] == "D:20261201080000Z"


def test_special_characters_in_name_and_reason_are_escaped():
    name, reason = "a(b)\\c", "why (not)"
    sig = signature_dictionary(prepare(name=name, reason=reason).data)[1]
    assert sig["/Name"] == name and sig["/Reason"] == reason


@pytest.mark.parametrize("label", sorted(SIGNABLE))
def test_different_kinds_of_pdf_can_be_prepared_and_read_back(label):
    prepared, signed = placeholder_signed(SIGNABLE[label]())
    extracted = extract_signature(signed)
    assert extracted.covers_whole_file is True
    assert extracted.signature_count == 1
    assert len(PdfReader(io.BytesIO(signed)).pages) >= 1


@pytest.mark.parametrize("make, label", [
    (encrypted_pdf, "encrypted"),
    (empty_signature_field_pdf, "already has a signature field"),
    (lambda: placeholder_signed()[1], "already signed"),
    (lambda: b"not a pdf at all", "not a PDF"),
    (lambda: make_pdf()[:-30], "no %%EOF"),
    (lambda: b"%PDF-1.7\n", "header only"),
])
def test_prepare_refuses_pdfs_it_must_not_rewrite(make, label):
    with pytest.raises(PdfError) as caught:
        prepare(make())
    assert str(caught.value) == signing_pdf.GENERIC_ERROR, label


@pytest.mark.parametrize("bad", [
    {"pdf": b""},
    {"pdf": "a string"},
    {"name": 5},
    {"reason": None},
    {"signing_time": "2026-12-01"},
    {"signature_size": 10},
    {"signature_size": 10 ** 6},
    {"signature_size": True},
])
def test_prepare_refuses_bad_arguments(bad):
    kwargs = {"pdf": make_pdf(), "name": "alice", "reason": "r",
              "signing_time": FIXED_TIME}
    kwargs.update(bad)
    pdf = kwargs.pop("pdf")
    with pytest.raises(PdfError):
        prepare_for_signing(pdf, **kwargs)


# --------------------------------------------------------- embed_signature


def test_embed_changes_only_the_hex_inside_contents():
    prepared = prepare()
    signed = embed_signature(prepared, DUMMY_CMS)
    _, a, b, _ = prepared.byte_range

    assert len(signed) == len(prepared.data)
    assert signed[:a + 1] == prepared.data[:a + 1]
    assert signed[b - 1:] == prepared.data[b - 1:]
    inner = signed[a + 1:b - 1]
    assert inner.startswith(DUMMY_CMS.hex().encode("ascii"))
    assert inner[len(DUMMY_CMS) * 2:].strip(b"0") == b""
    assert inner == inner.lower()


def test_embed_accepts_a_cms_that_fills_the_placeholder_exactly():
    prepared = prepare(signature_size=256)
    cms = b"\x04\x82\x00\xfc" + b"\x11" * 252  # 256 bytes
    assert len(embed_signature(prepared, cms)) == len(prepared.data)


@pytest.mark.parametrize("cms", [
    b"\x30" * (DEFAULT_SIGNATURE_SIZE + 1),  # too large
    b"",
    "3003020101",
    None,
])
def test_embed_refuses_a_bad_cms(cms):
    with pytest.raises(PdfError):
        embed_signature(prepare(), cms)


def test_embed_refuses_to_write_twice_or_a_foreign_object():
    prepared = prepare()
    signed = embed_signature(prepared, DUMMY_CMS)
    with pytest.raises(PdfError):
        embed_signature(PreparedPdf(signed, prepared.byte_range), DUMMY_CMS)
    with pytest.raises(PdfError):
        embed_signature(prepared.data, DUMMY_CMS)
    with pytest.raises(PdfError):
        embed_signature(PreparedPdf(prepared.data, (0, 5, 9, 1)), DUMMY_CMS)


@needs_pdfinfo
def test_a_signed_pdf_opens_in_pdfinfo():
    _, signed = placeholder_signed(make_pdf(pages=2))
    result = subprocess.run([PDFINFO, "-"], input=signed, capture_output=True,
                            timeout=60)
    assert result.returncode == 0, result.stderr
    assert re.search(rb"Pages:\s+2\n", result.stdout)


# ------------------------------------------------------- extract_signature


def test_extract_reads_back_what_was_embedded():
    prepared, signed = placeholder_signed()
    extracted = extract_signature(signed)
    assert extracted.cms_der == DUMMY_CMS
    assert extracted.byte_range == prepared.byte_range
    assert extracted.covered_digest == prepared.covered_digest()
    assert extracted.covers_whole_file is True
    assert extracted.signature_count == 1


def test_extract_cuts_the_cms_at_its_der_length():
    long_form = b"\x04\x81\x80" + b"\x01" * 128
    extracted = extract_signature(placeholder_signed(cms=long_form)[1])
    assert extracted.cms_der == long_form


@pytest.mark.parametrize("make", [
    lambda: make_pdf(),
    lambda: b"plain text",
    lambda: remove_signature_dictionary(placeholder_signed()[1]),
    lambda: truncate(placeholder_signed()[1]),
], ids=["unsigned", "not a PDF", "signature dictionary removed", "truncated"])
def test_extract_raises_pdf_error_without_a_readable_signature(make):
    with pytest.raises(PdfError):
        extract_signature(make())


def test_a_changed_byte_range_is_not_whole_file_coverage():
    _, signed = placeholder_signed()
    _, a, b, c = byte_range_of(signed)
    for values in [(0, a - 1, b, c), (0, a, b + 1, c - 1), (0, a, b, c - 1),
                   (1, a, b, c), (0, b, b, c)]:
        extracted = extract_signature(set_byte_range(signed, values))
        assert extracted.covers_whole_file is False, values


def test_byte_range_pointing_at_other_bytes_is_hashed_as_claimed():
    _, signed = placeholder_signed()
    _, a, b, c = byte_range_of(signed)
    forged = set_byte_range(signed, (0, 100, b, c))
    expected = hashlib.sha256(forged[:100] + forged[b:b + c]).digest()
    extracted = extract_signature(forged)
    assert extracted.covered_digest == expected
    assert extracted.covers_whole_file is False


def test_bytes_after_the_signed_end_break_coverage():
    _, signed = placeholder_signed()
    assert extract_signature(signed + b"\n%%EOF\n").covers_whole_file is False
    assert extract_signature(append_incremental_update(signed)) \
        .covers_whole_file is False


def test_a_second_signature_is_counted():
    _, signed = placeholder_signed()
    assert extract_signature(append_second_signature(signed)) \
        .signature_count == 2


def test_a_gap_that_is_not_hex_breaks_coverage_and_cms():
    _, signed = placeholder_signed()
    extracted = extract_signature(set_contents_hex(signed, 3, b"g"))
    assert extracted.covers_whole_file is False
    assert extracted.cms_der == b""


@pytest.mark.parametrize("cms, label", [
    (b"\x30\x84\x00\x01\x00\x00", "DER length longer than /Contents"),
    (b"\x30\x80\x00\x00", "indefinite length"),
    (b"\x30\x03\x02\x01\x01\x07", "non-zero byte after the DER element"),
])
def test_a_broken_cms_inside_contents_gives_empty_cms(cms, label):
    extracted = extract_signature(placeholder_signed(cms=cms)[1])
    assert extracted.cms_der == b"", label
    assert extracted.covers_whole_file is True


def test_extract_only_ever_raises_pdf_error():
    """Tugas 3: no input makes extract_signature raise anything else."""
    _, signed = placeholder_signed(make_pdf(pages=2))
    rng = random.Random(20261201)
    for _ in range(300):
        data = bytearray(signed)
        kind = rng.randrange(3)
        if kind == 0:
            for _ in range(rng.randrange(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
        elif kind == 1:
            del data[rng.randrange(len(data)):]
        else:
            at = rng.randrange(len(data))
            data[at:at] = bytes(rng.randrange(256) for _ in range(20))
        try:
            extract_signature(bytes(data))
        except PdfError:
            pass


def test_has_signature_sees_readable_and_unreadable_signatures():
    _, signed = placeholder_signed()
    assert has_signature(signed) is True
    assert has_signature(set_contents_hex(signed, 3, b"g")) is True
    assert has_signature(make_pdf()) is False
    assert has_signature(empty_signature_field_pdf()) is False
    assert has_signature(b"") is False
    assert has_signature("text") is False


def test_prepare_keeps_the_pdf_version_of_the_source():
    # pypdf's writer defaults to %PDF-1.3; prepare_for_signing copies the
    # header of the source.
    source = make_pdf()
    assert source.startswith(b"%PDF-1.7")
    assert prepare(source).data[:8] == b"%PDF-1.7"
