"""Sign and verify services (``app/signing/services.py``), Member 3 Tugas 4-5.

Real storage, real crypto (pooled RSA keys) and real SQLite foreign keys.
The services read ``current_user``, so each call runs in a request context
with the user logged in.
"""

import logging
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

import pytest
from flask_login import login_user
from werkzeug.exceptions import NotFound

from app.crypto import SigningKeyOpenError, certificate_info, verify_digest_cms
from app.extensions import db
from app.models import PdfSignature, SigningKey, StoredFile, User
from app.signing import services
from app.signing.pdf import PdfError, extract_signature
from app.signing.throttle import SignLimiter
from app.storage.services import create_record, decrypt_record
from app.storage.validation import UploadTooLarge, ValidationError
from signing_support import (
    CRYPTO_FAILURES,
    encrypted_pdf,
    make_pdf,
    needs_openssl,
    openssl_signed_pdf,
    placeholder_signed,
    sha256_hex,
    swap_certificate,
)

WRONG = "definitely not the password"


@contextmanager
def as_user(app, party):
    with app.test_request_context("/"):
        user = db.session.get(User, party.id)
        login_user(user)
        yield user


def add_record(app, party, data, kind="document", name="report.pdf",
               content_type="application/pdf"):
    with as_user(app, party):
        return create_record(plaintext=data, kind=kind, filename=name,
                             content_type=content_type).id


def sign(app, party, record_id, password=None):
    with as_user(app, party) as user:
        return services.sign_document(
            user, record_id, party.password if password is None else password
        )


def verify_stored(app, party, record_id):
    with as_user(app, party) as user:
        return services.verify_stored(user, record_id)


def verify_upload(app, party, data):
    with as_user(app, party) as user:
        return services.verify_upload(user, data)


def counts():
    return (db.session.query(StoredFile).count(),
            db.session.query(PdfSignature).count(),
            db.session.query(SigningKey).count())


def files_on_disk(app):
    folder = Path(app.config["STORAGE_DIR"])
    return set(folder.iterdir()) if folder.exists() else set()


@pytest.fixture()
def clock(app):
    """A replaceable clock for the app's SignLimiter (no sleeping)."""
    now = [1000.0]
    app.extensions["sign_limiter"] = SignLimiter(clock=lambda: now[0])
    return now


# -------------------------------------------------------------------- sign


def test_first_signing_creates_the_key_and_a_new_record(app, trio):
    source = add_record(app, trio.a, make_pdf())
    result = sign(app, trio.a, source)

    assert set(result) == {"signed_file_id", "name", "signed_at", "key_created"}
    assert result["key_created"] is True
    assert result["name"] == "report-signed.pdf"
    key = db.session.get(SigningKey, trio.a.id)
    assert key.key_sha256 == certificate_info(bytes(key.certificate_der)).key_sha256
    assert b"ENCRYPTED PRIVATE KEY" in bytes(key.encrypted_private_key)

    row = db.session.query(PdfSignature).one()
    signed = db.session.get(StoredFile, result["signed_file_id"])
    assert (row.signed_file_id, row.source_file_id, row.signer_id) == (
        signed.id, source, trio.a.id)
    assert signed.kind == "document" and signed.content_type == "application/pdf"
    assert result["signed_at"] == row.signed_at.isoformat() + "Z"

    data = decrypt_record(signed, "AES")
    extracted = extract_signature(data)
    assert row.digest_sha256 == extracted.covered_digest.hex()
    check = verify_digest_cms(extracted.cms_der, extracted.covered_digest)
    assert check.valid and check.signing_time == row.signed_at
    # The original record is unchanged (K6).
    original = db.session.get(StoredFile, source)
    assert decrypt_record(original, "AES") == make_pdf()


def test_a_second_signing_reuses_the_key(app, trio):
    first = sign(app, trio.a, add_record(app, trio.a, make_pdf()))
    second = sign(app, trio.a, add_record(app, trio.a, make_pdf(pages=2)))
    assert first["key_created"] is True and second["key_created"] is False
    assert db.session.query(SigningKey).count() == 1


def test_wrong_password_at_the_first_signing_makes_no_key(app, trio):
    source = add_record(app, trio.a, make_pdf())
    before, disk = counts(), files_on_disk(app)
    with pytest.raises(SigningKeyOpenError):
        sign(app, trio.a, source, WRONG)
    assert counts() == before and files_on_disk(app) == disk


def test_wrong_password_with_an_existing_key_makes_no_record(app, trio):
    sign(app, trio.a, add_record(app, trio.a, make_pdf()))
    source = add_record(app, trio.a, make_pdf(pages=2))
    before, disk = counts(), files_on_disk(app)
    with pytest.raises(SigningKeyOpenError):
        sign(app, trio.a, source, WRONG)
    assert counts() == before and files_on_disk(app) == disk


def test_the_sixth_wrong_password_is_blocked_until_the_window_ends(
        app, trio, clock):
    source = add_record(app, trio.a, make_pdf())
    for _ in range(5):
        with pytest.raises(SigningKeyOpenError):
            sign(app, trio.a, source, WRONG)
    with pytest.raises(services.SignThrottled) as blocked:
        sign(app, trio.a, source, WRONG)
    assert 1 <= blocked.value.retry_after <= 15 * 60
    with pytest.raises(services.SignThrottled):
        sign(app, trio.a, source)  # the right password is blocked too
    clock[0] += 15 * 60 + 1
    assert sign(app, trio.a, source)["key_created"] is True


def test_the_limit_is_per_user(app, trio, clock):
    source_a = add_record(app, trio.a, make_pdf())
    for _ in range(5):
        with pytest.raises(SigningKeyOpenError):
            sign(app, trio.a, source_a, WRONG)
    source_b = add_record(app, trio.b, make_pdf())
    assert sign(app, trio.b, source_b)["key_created"] is True


def test_failures_that_are_not_passwords_are_not_counted(app, trio, clock):
    broken = add_record(app, trio.a, make_pdf()[:-30] + b"%%EOF\n")
    for _ in range(8):
        with pytest.raises(PdfError):
            sign(app, trio.a, broken)
    assert sign(app, trio.a, add_record(app, trio.a, make_pdf()))


def test_a_success_clears_earlier_wrong_passwords(app, trio, clock):
    source = add_record(app, trio.a, make_pdf())
    for _ in range(4):
        with pytest.raises(SigningKeyOpenError):
            sign(app, trio.a, source, WRONG)
    sign(app, trio.a, source)
    for _ in range(5):
        with pytest.raises(SigningKeyOpenError):
            sign(app, trio.a, source, WRONG)


@pytest.mark.parametrize("make, error", [
    (encrypted_pdf, PdfError),
    (lambda: make_pdf()[:-30] + b"%%EOF\n", PdfError),
    (lambda: placeholder_signed()[1], services.AlreadySigned),
])
def test_pdfs_that_cannot_be_signed(app, trio, make, error):
    source = add_record(app, trio.a, make())
    before, disk = counts(), files_on_disk(app)
    with pytest.raises(error):
        sign(app, trio.a, source)
    assert counts() == before and files_on_disk(app) == disk


def test_a_broken_pdf_at_the_first_signing_leaves_no_key(app, trio):
    source = add_record(app, trio.a, make_pdf()[:-30] + b"%%EOF\n")
    with pytest.raises(PdfError):
        sign(app, trio.a, source)
    assert db.session.query(SigningKey).count() == 0


def test_the_signed_record_cannot_be_signed_again(app, trio):
    signed = sign(app, trio.a, add_record(app, trio.a, make_pdf()))
    with pytest.raises(services.AlreadySigned):
        sign(app, trio.a, signed["signed_file_id"])


@pytest.mark.parametrize("kind, name, content_type, data", [
    ("id_card", "card.png", "image/png", b"\x89PNG\r\n\x1a\nxIEND\xaeB`\x82"),
    ("document", "notes.docx", "application/vnd.openxmlformats-"
     "officedocument.wordprocessingml.document", b"PK\x03\x04synthetic"),
])
def test_records_that_are_not_pdf_documents(app, trio, kind, name,
                                            content_type, data):
    source = add_record(app, trio.a, data, kind, name, content_type)
    with pytest.raises(services.NotSignable):
        sign(app, trio.a, source)


def test_a_record_of_another_user_is_not_found(app, trio):
    source = add_record(app, trio.a, make_pdf())
    with pytest.raises(NotFound):
        sign(app, trio.b, source, trio.b.password)
    with pytest.raises(NotFound):
        sign(app, trio.a, 999999)
    assert db.session.query(SigningKey).count() == 0


@pytest.mark.parametrize("password", ["", None, 5, "x" * 1025])
def test_a_bad_password_value_is_a_validation_error(app, trio, password):
    source = add_record(app, trio.a, make_pdf())
    with as_user(app, trio.a) as user:
        with pytest.raises(ValidationError):
            services.sign_document(user, source, password)


def test_a_signed_pdf_over_the_limit_is_refused_before_a_key(
        app, trio, monkeypatch):
    source = add_record(app, trio.a, make_pdf())
    monkeypatch.setattr(services, "max_file_bytes", lambda: 4096)
    with pytest.raises(UploadTooLarge):
        sign(app, trio.a, source)
    assert counts()[1:] == (0, 0)


def test_a_failure_while_storing_leaves_nothing_behind(app, trio, monkeypatch):
    source = add_record(app, trio.a, make_pdf())
    sign(app, trio.a, add_record(app, trio.a, make_pdf(pages=2)))  # key exists
    before, disk = counts(), files_on_disk(app)

    real_add = db.session.add

    def failing_add(obj, *args, **kwargs):
        if isinstance(obj, PdfSignature):
            raise RuntimeError("simulated failure")
        return real_add(obj, *args, **kwargs)

    monkeypatch.setattr(db.session, "add", failing_add)
    with pytest.raises(RuntimeError):
        sign(app, trio.a, source)
    monkeypatch.undo()
    assert counts() == before and files_on_disk(app) == disk


def test_a_failure_in_embedding_leaves_nothing_behind(app, trio, monkeypatch):
    source = add_record(app, trio.a, make_pdf())
    before, disk = counts(), files_on_disk(app)

    def boom(prepared, cms):
        raise PdfError()

    monkeypatch.setattr(services, "embed_signature", boom)
    with pytest.raises(PdfError):
        sign(app, trio.a, source)
    assert counts()[:2] == before[:2] and files_on_disk(app) == disk


def test_nothing_secret_is_logged(app, trio, caplog):
    caplog.set_level(logging.DEBUG)
    source = add_record(app, trio.a, make_pdf())
    with pytest.raises(SigningKeyOpenError):
        sign(app, trio.a, source, "zq9-wrong-sentinel")
    sign(app, trio.a, source)
    text = caplog.text
    assert "zq9-wrong-sentinel" not in text
    assert trio.a.password not in text
    assert "PRIVATE KEY" not in text and "report.pdf" not in text


# ------------------------------------------------------------------ verify


def test_verify_stored_reports_a_valid_signature(app, trio):
    signed = sign(app, trio.a, add_record(app, trio.a, make_pdf()))
    result = verify_stored(app, trio.a, signed["signed_file_id"])
    assert result == {
        "valid": True,
        "checks": {"integrity": True, "coverage": True, "signer_known": True},
        "signer": {"username": trio.a.username, "common_name": trio.a.username},
        "signed_at": signed["signed_at"],
        "reason": "ok",
    }


def test_verify_stored_is_owner_only(app, trio):
    signed = sign(app, trio.a, add_record(app, trio.a, make_pdf()))
    with pytest.raises(NotFound):
        verify_stored(app, trio.b, signed["signed_file_id"])


def test_verify_an_unsigned_pdf_is_a_pdf_error(app, trio):
    with pytest.raises(PdfError):
        verify_stored(app, trio.a, add_record(app, trio.a, make_pdf()))
    with pytest.raises(PdfError):
        verify_upload(app, trio.a, make_pdf())


def test_verify_upload_stores_nothing(app, trio):
    signed = sign(app, trio.a, add_record(app, trio.a, make_pdf()))
    with as_user(app, trio.a):
        data = decrypt_record(
            db.session.get(StoredFile, signed["signed_file_id"]), "AES")
    before, disk = counts(), files_on_disk(app)
    result = verify_upload(app, trio.b, data)
    assert result["valid"] is True
    assert result["signer"]["username"] == trio.a.username
    assert counts() == before and files_on_disk(app) == disk


@pytest.mark.parametrize("data, error", [
    (b"", ValidationError),
    (None, ValidationError),
    (b"GIF89a not a pdf", services.NotSignable),
])
def test_verify_upload_refuses_bad_input(app, trio, data, error):
    with pytest.raises(error):
        verify_upload(app, trio.a, data)


def test_verify_upload_has_a_size_limit(app, trio, monkeypatch):
    monkeypatch.setattr(services, "max_file_bytes", lambda: 100)
    with pytest.raises(UploadTooLarge):
        verify_upload(app, trio.a, make_pdf())


def test_a_swapped_certificate_is_not_accepted(app, trio):
    """Tugas 5, proof 1: another user's certificate in the CMS."""
    signed = sign(app, trio.a, add_record(app, trio.a, make_pdf()))
    sign(app, trio.b, add_record(app, trio.b, make_pdf()))
    with as_user(app, trio.a):
        data = decrypt_record(
            db.session.get(StoredFile, signed["signed_file_id"]), "AES")
    other = bytes(db.session.get(SigningKey, trio.b.id).certificate_der)

    result = verify_upload(app, trio.a, swap_certificate(data, other))
    assert result["valid"] is False
    assert result["checks"]["signer_known"] is False
    assert result["signer"] == {"username": None, "common_name": None}
    assert result["reason"] in CRYPTO_FAILURES


@needs_openssl
def test_a_certificate_with_a_known_name_but_unknown_key(app, trio, tmp_path):
    """Tugas 5, proof 2: CN is A's username, key is not A's -> unknown."""
    sign(app, trio.a, add_record(app, trio.a, make_pdf()))
    data = openssl_signed_pdf(tmp_path, trio.a.username)
    result = verify_upload(app, trio.b, data)
    assert result["valid"] is True
    assert result["checks"] == {"integrity": True, "coverage": True,
                                "signer_known": False}
    assert result["signer"] == {"username": None,
                                "common_name": trio.a.username}


def test_list_documents_shows_own_pdfs_and_their_signature(app, trio):
    source = add_record(app, trio.a, make_pdf(), name="scan.pdf")
    add_record(app, trio.a, b"\x89PNG\r\n\x1a\nxIEND\xaeB`\x82", "id_card",
               "card.png", "image/png")
    add_record(app, trio.b, make_pdf(), name="other.pdf")
    signed = sign(app, trio.a, source)

    with as_user(app, trio.a) as user:
        listed = services.list_documents(user)["documents"]
    by_id = {d["id"]: d for d in listed}
    assert set(by_id) == {source, signed["signed_file_id"]}
    assert by_id[source]["signed"] is False and by_id[source]["signature"] is None
    entry = by_id[signed["signed_file_id"]]
    assert entry["signed"] is True and entry["name"] == "scan-signed.pdf"
    assert entry["signature"] == {"signed_at": signed["signed_at"],
                                  "signer": trio.a.username}
    for document in listed:
        assert set(document) == {"id", "name", "size", "created_at",
                                 "signed", "signature"}


def test_the_stored_digest_is_the_hash_of_the_covered_bytes(app, trio):
    signed = sign(app, trio.a, add_record(app, trio.a, make_pdf()))
    row = db.session.query(PdfSignature).one()
    with as_user(app, trio.a):
        data = decrypt_record(
            db.session.get(StoredFile, signed["signed_file_id"]), "AES")
    _, a, b, c = extract_signature(data).byte_range
    assert row.digest_sha256 == sha256_hex(data[:a] + data[b:b + c])
    assert isinstance(row.signed_at, datetime) and row.signed_at.tzinfo is None
