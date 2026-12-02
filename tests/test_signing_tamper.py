"""PDF-level tamper matrix (section 12, scenario 5; Member 3 Tugas 9).

One valid signed PDF from the real API is changed in one way per case and
checked through both verify paths: the uploaded file (POST /signing/verify)
and, where storage accepts the file, the stored record (GET .../verify).
No case may answer 500.
"""

import pytest

from app.extensions import db
from app.models import SigningKey
from signing_support import (  # noqa: F401  (pytest finds fixtures by name)
    CRYPTO_FAILURES,
    append_incremental_update,
    append_second_signature,
    byte_range_of,
    flip_page_text,
    make_pdf,
    remove_signature_dictionary,
    set_byte_range,
    set_contents_hex,
    signing_api,
    swap_certificate,
    truncate,
)


def _other_certificate(api):
    api.sign_ok("b", api.upload("b", make_pdf()))
    with api.app.app_context():
        return bytes(db.session.get(SigningKey, api.party("b").id)
                     .certificate_der)


def _shift_byte_range(pdf):
    _, a, b, c = byte_range_of(pdf)
    return set_byte_range(pdf, (0, a, b, c - 10))


# name -> (tamper(pdf, api), expected). ``expected`` is either 422, or the
# dict of fields the 200 answer must have; "reason" may be a set.
CASES = {
    "untouched": (
        lambda pdf, api: pdf,
        {"valid": True, "integrity": True, "coverage": True, "reason": "ok"}),
    "one byte of page content": (
        lambda pdf, api: flip_page_text(pdf),
        {"valid": False, "integrity": False, "coverage": True,
         "reason": "digest_mismatch"}),
    "one hex digit in the signature value": (
        # Near the end of the CMS: inside the RSA signature octets.
        lambda pdf, api: set_contents_hex(pdf, len(_cms_hex(pdf)) - 20),
        {"valid": False, "integrity": False, "coverage": True,
         "reason": "bad_signature"}),
    "one hex digit in the CMS header": (
        lambda pdf, api: set_contents_hex(pdf, 1, b"0"),
        {"valid": False, "integrity": False, "coverage": True,
         "reason": "bad_format"}),
    "non-hex character in /Contents": (
        lambda pdf, api: set_contents_hex(pdf, 40, b"g"),
        {"valid": False, "integrity": False, "coverage": False,
         "reason": "bad_format"}),
    "bytes appended after %%EOF": (
        lambda pdf, api: pdf + b"\n% appended\n",
        {"valid": False, "integrity": True, "coverage": False,
         "reason": "not_covered"}),
    "incremental update appended": (
        lambda pdf, api: append_incremental_update(pdf),
        {"valid": False, "integrity": True, "coverage": False,
         "reason": "not_covered"}),
    "second signature appended": (
        lambda pdf, api: append_second_signature(pdf),
        {"valid": False, "integrity": True, "coverage": False,
         "reason": "multiple_signatures"}),
    "ByteRange shortened": (
        lambda pdf, api: _shift_byte_range(pdf),
        {"valid": False, "integrity": False, "coverage": False,
         "reason": "digest_mismatch"}),
    "certificate of another user": (
        lambda pdf, api: swap_certificate(pdf, _other_certificate(api)),
        {"valid": False, "integrity": False, "coverage": True,
         "signer_known": False, "reason": CRYPTO_FAILURES}),
    "signature dictionary removed": (
        lambda pdf, api: remove_signature_dictionary(pdf), 422),
    "file truncated": (lambda pdf, api: truncate(pdf, 300), 422),
    "not a PDF": (lambda pdf, api: b"GIF89a synthetic image", 422),
}


def _cms_hex(pdf):
    _, a, b, _ = byte_range_of(pdf)
    return pdf[a + 1:b - 1].rstrip(b"0")


def _check(response, expected, case):
    assert response.status_code != 500, case
    if expected == 422:
        assert response.status_code == 422, case
        return
    assert response.status_code == 200, case
    body = response.get_json()
    got = {"valid": body["valid"], **body["checks"], "reason": body["reason"]}
    for key, want in expected.items():
        if isinstance(want, set):
            assert got[key] in want, (case, key, got)
        else:
            assert got[key] == want, (case, key, got)
    if not body["checks"]["integrity"]:
        # Nothing unproven is shown (handoff: only for reason ok).
        assert body["signed_at"] is None
        assert body["signer"] == {"username": None, "common_name": None}


@pytest.mark.parametrize("case", sorted(CASES))
def test_uploaded_tampered_pdf(signing_api, case):
    tamper, expected = CASES[case]
    _, _, signed = signing_api.signed_pdf("a")
    tampered = tamper(signed, signing_api)
    _check(signing_api.verify_upload("a", tampered), expected, case)


# Storage only accepts a file that starts with %PDF- and ends with %%EOF,
# so the stored path runs the cases that still look like a PDF.
STORABLE = sorted(set(CASES) - {"not a PDF", "file truncated",
                                "bytes appended after %%EOF"})


@pytest.mark.parametrize("case", STORABLE)
def test_stored_tampered_pdf(signing_api, case):
    tamper, expected = CASES[case]
    _, _, signed = signing_api.signed_pdf("a")
    record = signing_api.upload("a", tamper(signed, signing_api), "t.pdf")
    _check(signing_api.verify("a", record), expected, case)


def test_every_tampered_pdf_refuses_to_be_signed_again(signing_api):
    """K10: a PDF with a (broken) signature is never rewritten."""
    _, _, signed = signing_api.signed_pdf("a")
    for case in ("one byte of page content", "non-hex character in /Contents",
                 "incremental update appended", "second signature appended"):
        record = signing_api.upload("a", CASES[case][0](signed, signing_api),
                                    "t.pdf")
        assert signing_api.sign("a", record).status_code == 409, case
