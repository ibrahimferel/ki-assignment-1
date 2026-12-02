"""End-to-end scenarios of section 12 (Member 3, Tugas 9).

Scenario 4 (Adobe Reader) is manual (Member 4); scenario 5 (the tamper
matrix) is in test_signing_tamper.py; scenario 9 (large PDFs) has a timed
5 MiB case here, the near-limit case is measured separately. Scenario 10 is
the whole suite plus the init_db check below.
"""

import subprocess
import time
from pathlib import Path

import pytest
from sqlalchemy import inspect

from app.database import EXPECTED_TABLES
from app.extensions import db
from app.models import PdfSignature, SigningKey, StoredFile
from signing_support import (  # noqa: F401  (pytest finds fixtures by name)
    OPENSSL,
    PDFSIG,
    covered_bytes,
    cms_from,
    make_pdf,
    needs_openssl,
    needs_pdfsig,
    openssl_signed_pdf,
    signing_api,
)


def rows(app, model):
    with app.app_context():
        return db.session.query(model).count()


def test_scenario_1_first_signature_makes_a_key_and_a_valid_record(signing_api):
    api = signing_api
    source = api.upload("a", make_pdf(), "lab-result.pdf")
    body = api.sign_ok("a", source)
    assert body["key_created"] is True and body["name"] == "lab-result-signed.pdf"
    assert rows(api.app, SigningKey) == 1

    listed = {d["id"]: d for d in api.documents("a")}
    assert listed[body["signed_file_id"]]["signed"] is True
    result = api.verify("a", body["signed_file_id"]).get_json()
    assert result["valid"] is True
    assert result["signer"]["username"] == api.party("a").username


def test_scenario_2_signed_record_409_and_the_key_is_reused(signing_api):
    api = signing_api
    source = api.upload("a", make_pdf())
    first = api.sign_ok("a", source)
    assert api.sign("a", first["signed_file_id"]).status_code == 409
    second = api.sign_ok("a", source)  # the original, a second time
    assert second["key_created"] is False
    assert second["signed_file_id"] != first["signed_file_id"]
    assert rows(api.app, SigningKey) == 1


def test_scenario_3_wrong_passwords_then_429(signing_api):
    api = signing_api
    source = api.upload("a", make_pdf())
    records = rows(api.app, StoredFile)
    for _ in range(5):
        assert api.sign("a", source, "wrong password!").status_code == 422
    assert rows(api.app, StoredFile) == records
    for password in ("wrong password!", None):
        response = api.sign("a", source, password)
        assert response.status_code == 429 and response.headers["Retry-After"]


@needs_openssl
def test_scenario_6_verifying_uploaded_pdfs(signing_api, tmp_path):
    api = signing_api
    _, _, bob_pdf = api.signed_pdf("b")
    by_alice = api.verify_upload("a", bob_pdf).get_json()
    assert by_alice["valid"] is True
    assert by_alice["signer"]["username"] == api.party("b").username

    assert api.verify_upload("a", make_pdf()).status_code == 422  # no signature

    outside = api.verify_upload("a", openssl_signed_pdf(tmp_path, "outsider"))
    body = outside.get_json()
    assert outside.status_code == 200 and body["valid"] is True
    assert body["checks"]["signer_known"] is False
    assert body["signer"] == {"username": None, "common_name": "outsider"}


def test_scenario_7_another_user_and_anonymous_get_nothing(signing_api):
    api = signing_api
    source, signed_id, _ = api.signed_pdf("a")
    for response in (api.sign("b", source), api.verify("b", signed_id),
                     api.download("b", signed_id)):
        assert response.status_code == 404
    anonymous = api.app.test_client()
    for path in ("/signing/documents", "/signing/documents/%d/verify" % signed_id):
        assert anonymous.get(path).status_code == 302


def test_scenario_8_deleting_the_signed_record_cleans_up(signing_api):
    api = signing_api
    source, signed_id, _ = api.signed_pdf("a")
    files = api.storage_files()
    with api.app.app_context():
        names = {c.storage_name
                 for c in db.session.get(StoredFile, signed_id).copies}
    response = api.clients["a"].post("/storage/%d/delete" % signed_id,
                                     headers=api.headers("a"))
    assert response.status_code in (200, 204, 302)
    assert rows(api.app, PdfSignature) == 0
    assert {p.name for p in files - api.storage_files()} == names
    # The original stays, and can be signed again.
    assert api.sign("a", source).status_code == 201


def test_scenario_8b_deleting_the_original_keeps_the_signed_copy(signing_api):
    api = signing_api
    source, signed_id, _ = api.signed_pdf("a")
    api.clients["a"].post("/storage/%d/delete" % source, headers=api.headers("a"))
    with api.app.app_context():
        row = db.session.query(PdfSignature).one()
        assert row.source_file_id is None and row.signed_file_id == signed_id
    assert api.verify("a", signed_id).get_json()["valid"] is True


# Werkzeug's test client spools a multipart body over 500 KB to a temporary
# file it never closes (werkzeug/test.py, encode_multipart); the warning
# comes from the test client, not from the application.
@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_scenario_9_a_5_mib_pdf_is_signed_and_verified(signing_api):
    api = signing_api
    data = make_pdf(filler=5 * 1024 * 1024)
    source = api.upload("a", data, "large.pdf")
    started = time.perf_counter()
    signed_id = api.sign_ok("a", source)["signed_file_id"]
    signed_seconds = time.perf_counter() - started
    started = time.perf_counter()
    assert api.verify("a", signed_id).get_json()["valid"] is True
    verify_seconds = time.perf_counter() - started
    print("\n5 MiB PDF: sign %.2fs, verify %.2fs" % (signed_seconds,
                                                     verify_seconds))
    assert signed_seconds < 60 and verify_seconds < 60


def test_scenario_10_init_db_registers_the_two_signing_tables(app):
    assert {"signing_key", "pdf_signature"} <= EXPECTED_TABLES
    assert EXPECTED_TABLES <= set(inspect(db.engine).get_table_names())


# --------------------------------------------- independent checkers (G1)


@needs_pdfsig
def test_pdfsig_says_the_signature_is_valid(signing_api, tmp_path):
    _, _, data = signing_api.signed_pdf("a")
    path = tmp_path / "signed.pdf"
    path.write_bytes(data)
    result = subprocess.run([PDFSIG, str(path)], capture_output=True,
                            timeout=60, text=True)
    assert result.returncode == 0, result.stderr
    assert "Signature Validation: Signature is Valid." in result.stdout
    assert "Total document signed" in result.stdout
    assert "adbe.pkcs7.detached" in result.stdout
    assert "CN=%s,O=MedVault" % signing_api.party("a").username in result.stdout


@needs_openssl
def test_openssl_verifies_the_embedded_cms(signing_api, tmp_path):
    _, _, data = signing_api.signed_pdf("a")
    content, sig = tmp_path / "covered.bin", tmp_path / "sig.der"
    content.write_bytes(covered_bytes(data))
    sig.write_bytes(cms_from(data))
    result = subprocess.run([
        OPENSSL, "cms", "-verify", "-binary", "-inform", "DER",
        "-in", str(sig), "-content", str(content), "-noverify",
        "-out", str(tmp_path / "out.bin"),
    ], capture_output=True, timeout=60, text=True)
    assert result.returncode == 0, result.stderr
    assert "Verification successful" in result.stderr
