"""Contract 4: the ``/signing`` JSON routes, Member 3 Tugas 6.

Real login, real CSRF, real storage and crypto, through the test client.
"""

import io
import re
from urllib.parse import urlsplit

import pytest
from pypdf import PdfReader

from signing_support import (  # noqa: F401  (pytest finds fixtures by name)
    VERIFY_KEYS,
    make_pdf,
    signing_api,
)

ROUTES = [
    ("GET", "/signing/documents"),
    ("POST", "/signing/documents/1/sign"),
    ("GET", "/signing/documents/1/verify"),
    ("POST", "/signing/verify"),
]
ISO_Z = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$")


def json_error(response, status):
    assert response.status_code == status, response.get_data(as_text=True)
    assert response.is_json
    return response.get_json()["error"]


# -------------------------------------------------------------- happy path


def test_list_documents(signing_api):
    api = signing_api
    pdf_id = api.upload("a", make_pdf(), "scan.pdf")
    api.upload("b", make_pdf(), "other.pdf")
    documents = api.documents("a")
    assert [d["id"] for d in documents] == [pdf_id]
    entry = documents[0]
    assert entry["name"] == "scan.pdf" and entry["size"] == len(make_pdf())
    assert entry["signed"] is False and entry["signature"] is None
    assert ISO_Z.match(entry["created_at"])


def test_sign_returns_201_and_the_signed_pdf_downloads(signing_api):
    api = signing_api
    source = api.upload("a", make_pdf())
    response = api.sign("a", source)
    assert response.status_code == 201
    body = response.get_json()
    assert set(body) == {"signed_file_id", "name", "signed_at", "key_created"}
    assert body["key_created"] is True and body["name"] == "report-signed.pdf"
    assert ISO_Z.match(body["signed_at"])

    download = api.download("a", body["signed_file_id"])
    assert download.status_code == 200
    assert len(PdfReader(io.BytesIO(download.data)).pages) == 1

    listed = {d["id"]: d for d in api.documents("a")}
    assert listed[body["signed_file_id"]]["signature"] == {
        "signed_at": body["signed_at"], "signer": api.party("a").username}


def test_verify_stored_and_uploaded_give_the_same_shape(signing_api):
    api = signing_api
    _, signed_id, data = api.signed_pdf("a")
    stored = api.verify("a", signed_id)
    uploaded = api.verify_upload("b", data)
    assert stored.status_code == uploaded.status_code == 200
    for body in (stored.get_json(), uploaded.get_json()):
        assert set(body) == VERIFY_KEYS
        assert set(body["checks"]) == {"integrity", "coverage", "signer_known"}
        assert set(body["signer"]) == {"username", "common_name"}
        assert body["valid"] is True and body["reason"] == "ok"
        assert body["signer"]["username"] == api.party("a").username
    assert stored.get_json() == uploaded.get_json()


def test_verify_upload_stores_nothing(signing_api):
    api = signing_api
    _, _, data = api.signed_pdf("a")
    before = (api.storage_files(), len(api.documents("b")))
    assert api.verify_upload("b", data).status_code == 200
    assert (api.storage_files(), len(api.documents("b"))) == before


def test_a_second_body_field_does_not_break_signing(signing_api):
    api = signing_api
    source = api.upload("a", make_pdf())
    response = api.sign("a", source, body={
        "password": api.party("a").password, "client": "web"})
    assert response.status_code == 201


# ------------------------------------------------------------ login + CSRF


@pytest.mark.parametrize("method, path", ROUTES)
def test_anonymous_requests_go_to_the_login_page(web, method, path):
    client = web.test_client()
    # A valid anonymous CSRF token, so the login rule is what is tested.
    page = client.get("/auth/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page).group(1)
    response = client.open(path, method=method,
                           headers={"X-CSRFToken": token})
    assert response.status_code == 302
    assert urlsplit(response.headers["Location"]).path == "/auth/login"


@pytest.mark.parametrize("label", ["none", "wrong", "other user"])
@pytest.mark.parametrize("path", ["/signing/documents/{id}/sign",
                                  "/signing/verify"])
def test_posts_need_the_csrf_token_of_the_session(signing_api, path, label):
    api = signing_api
    source = api.upload("a", make_pdf())
    headers = {"none": {}, "wrong": {"X-CSRFToken": "wrong"},
               "other user": api.headers("b")}[label]
    response = api.clients["a"].post(
        path.format(id=source), json={"password": api.party("a").password},
        headers=headers,
    )
    assert response.status_code == 400
    assert api.documents("a")[0]["signed"] is False
    assert len(api.documents("a")) == 1


# ------------------------------------------------------------------ errors


@pytest.mark.parametrize("body", [
    None, [], "password", {}, {"pass": "x"}, {"password": 5},
    {"password": ""}, {"password": None}, {"password": "x" * 1025},
])
def test_sign_with_a_bad_body_is_400(signing_api, body):
    api = signing_api
    source = api.upload("a", make_pdf())
    response = api.clients["a"].post(
        "/signing/documents/%d/sign" % source,
        data=None if body is None else __import__("json").dumps(body),
        content_type="application/json", headers=api.headers("a"),
    )
    json_error(response, 400)


def test_bad_bodies_are_not_counted_as_password_attempts(signing_api):
    api = signing_api
    source = api.upload("a", make_pdf())
    for _ in range(8):
        json_error(api.sign("a", source, body={"password": 7}), 400)
    assert api.sign("a", source).status_code == 201


@pytest.mark.parametrize("files, label", [
    ({}, "no file"),
    ({"upload": (io.BytesIO(b"%PDF-1.7"), "x.pdf")}, "wrong field"),
    ({"file": [(io.BytesIO(b"%PDF-1"), "a.pdf"),
               (io.BytesIO(b"%PDF-1"), "b.pdf")]}, "two files"),
    ({"file": (io.BytesIO(b""), "empty.pdf")}, "empty file"),
])
def test_verify_upload_with_bad_multipart_is_400(signing_api, files, label):
    api = signing_api
    response = api.clients["a"].post(
        "/signing/verify", data=files, headers=api.headers("a"),
        content_type="multipart/form-data",
    )
    json_error(response, 400)


def test_other_users_documents_are_404_like_missing_ones(signing_api):
    api = signing_api
    _, signed_id, _ = api.signed_pdf("a")
    source_b = api.upload("b", make_pdf())
    for response in (
        api.sign("b", signed_id),
        api.verify("b", signed_id),
        api.download("b", signed_id),
        api.sign("a", source_b),
        api.sign("a", 999999),
        api.verify("a", 999999),
        api.verify("a", 2 ** 63),
    ):
        assert response.status_code == 404
    assert api.verify("a", signed_id).status_code == 200


def test_signing_a_signed_pdf_is_409(signing_api):
    api = signing_api
    _, signed_id, data = api.signed_pdf("a")
    assert json_error(api.sign("a", signed_id), 409)
    reuploaded = api.upload("a", data, "again.pdf")
    json_error(api.sign("a", reuploaded), 409)


def test_too_large_is_413(signing_api, monkeypatch):
    api = signing_api
    api.app.config["MAX_CONTENT_LENGTH"] = 4096
    json_error(api.verify_upload("a", make_pdf(filler=8192)), 413)
    from app.signing import services
    api.app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024
    source = api.upload("a", make_pdf())
    monkeypatch.setattr(services, "max_file_bytes", lambda: 8192)
    json_error(api.sign("a", source), 413)


def test_unprocessable_answers_are_422(signing_api):
    api = signing_api
    unsigned = api.upload("a", make_pdf())
    broken = api.upload("a", make_pdf()[:-30] + b"%%EOF\n", "broken.pdf")
    assert json_error(api.sign("a", unsigned, "wrong password!"), 422) \
        == "Password salah"
    assert json_error(api.sign("a", broken), 422) == "Dokumen tidak dapat diproses"
    json_error(api.verify("a", unsigned), 422)
    json_error(api.verify_upload("a", make_pdf()), 422)
    json_error(api.verify_upload("a", b"GIF89a synthetic"), 422)
    image = api.clients["a"].post(
        "/storage/upload",
        data={"kind": "id_card",
              "file": (io.BytesIO(b"\x89PNG\r\n\x1a\nxIEND\xaeB`\x82"), "c.png")},
        headers=api.headers("a"), content_type="multipart/form-data",
    ).get_json()["id"]
    json_error(api.sign("a", image), 422)
    json_error(api.verify("a", image), 422)


def test_five_wrong_passwords_then_429_with_retry_after(signing_api):
    api = signing_api
    source = api.upload("a", make_pdf())
    statuses = [api.sign("a", source, "wrong password!").status_code
                for _ in range(5)]
    assert statuses == [422] * 5
    blocked = api.sign("a", source)  # the right password
    json_error(blocked, 429)
    assert 1 <= int(blocked.headers["Retry-After"]) <= 900
    # Another user is not affected.
    assert api.sign("b", api.upload("b", make_pdf())).status_code == 201


def test_error_bodies_carry_no_file_name_or_password(signing_api):
    api = signing_api
    secret = "zq9-wrong-sentinel"
    source = api.upload("a", make_pdf(), "very-private-name.pdf")
    texts = [
        api.sign("a", source, secret).get_data(as_text=True),
        api.verify("a", source).get_data(as_text=True),
        api.verify_upload("a", b"%PDF-1.7 junk", "very-private-name.pdf")
           .get_data(as_text=True),
    ]
    for text in texts:
        assert secret not in text and "very-private-name" not in text
        assert "Traceback" not in text
