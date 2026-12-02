"""Test helpers for the signing tests of Member 3 (Assignment 3).

Member 1's ``tests/tamper.py`` and ``tests/pdf_fixtures.py`` do not exist
yet, so the small builders the signing tests need live here:

* PDF builders: hand-written PDF bytes (classic xref table), plus variants
  made with pypdf (encrypted, signature field, text field, incremental).
* Byte-level tamper helpers for a signed PDF. Each returns NEW bytes.
* ``SigningAPI``: three logged-in test clients (A, B, C) with CSRF tokens.
* OpenSSL helpers to sign a PDF OUTSIDE the application (unknown signer).

Everything here is synthetic test data; no real key is stored.
"""

import hashlib
import io
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    ArrayObject,
    ByteStringObject,
    DictionaryObject,
    NameObject,
    NumberObject,
    TextStringObject,
)

from app.crypto import der
from app.signing.pdf import embed_signature, prepare_for_signing

TOKEN_PATTERN = re.compile(r'name="csrf_token"[^>]*value="([^"]+)"')
BYTE_RANGE = re.compile(
    rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]"
)
PAGE_TEXT = "MedVault synthetic page"
FIXED_TIME = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)

# Every reason code the verify API may answer with.
CRYPTO_FAILURES = {
    "bad_format", "digest_mismatch", "bad_signature",
    "unsupported_algorithm", "no_certificate",
}
VERIFY_KEYS = {"valid", "checks", "signer", "signed_at", "reason"}


# ------------------------------------------------------------ PDF builders


def make_pdf(pages=1, text=PAGE_TEXT, filler=0):
    """A small valid PDF written by hand (classic xref table).

    ``filler`` adds that many bytes of PDF comments to the first content
    stream, to build large files without a library.
    """
    objects = []

    def add(body):
        objects.append(body)
        return len(objects)

    catalog = add(None)
    pages_id = add(None)
    font = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    kids = []
    for number in range(pages):
        line = ("BT /F1 18 Tf 72 720 Td (%s %d) Tj ET\n" % (text, number + 1))
        stream = line.encode("latin-1")
        if number == 0 and filler:
            chunk = b"% " + b"x" * 76 + b"\n"
            stream += chunk * (filler // len(chunk) + 1)
        content = add(
            b"<< /Length %d >>\nstream\n" % len(stream) + stream
            + b"\nendstream"
        )
        page = add(
            b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>"
            % (pages_id, font, content)
        )
        kids.append(page)
    objects[catalog - 1] = b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id
    objects[pages_id - 1] = (
        b"<< /Type /Pages /Kids [%s] /Count %d >>"
        % (b" ".join(b"%d 0 R" % k for k in kids), len(kids))
    )

    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += (
        b"trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
        % (len(objects) + 1, catalog, xref)
    )
    return bytes(out)


def _write(writer):
    buffer = io.BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def pypdf_pdf(pages=2):
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(make_pdf(pages))))
    writer.add_metadata({"/Title": "pypdf variant"})
    return _write(writer)


def encrypted_pdf():
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(make_pdf())))
    writer.encrypt("synthetic-owner-pw", algorithm="AES-128")
    data = _write(writer)
    assert b"/Encrypt" in data
    return data


def _with_field(field):
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(make_pdf())))
    ref = writer._add_object(field)
    writer._root_object[NameObject("/AcroForm")] = writer._add_object(
        DictionaryObject({NameObject("/Fields"): ArrayObject([ref])})
    )
    return _write(writer)


def empty_signature_field_pdf():
    return _with_field(DictionaryObject({
        NameObject("/FT"): NameObject("/Sig"),
        NameObject("/T"): TextStringObject("empty"),
    }))


def text_field_pdf():
    return _with_field(DictionaryObject({
        NameObject("/FT"): NameObject("/Tx"),
        NameObject("/T"): TextStringObject("note"),
    }))


def incremental_unsigned_pdf():
    writer = PdfWriter(io.BytesIO(make_pdf()), incremental=True)
    writer.add_metadata({"/Title": "second revision"})
    return _write(writer)


def placeholder_signed(pdf=None, cms=b"\x30\x03\x02\x01\x01", **kwargs):
    """A PDF prepared and embedded with a dummy DER element (PDF layer only)."""
    prepared = prepare_for_signing(
        make_pdf() if pdf is None else pdf,
        name=kwargs.pop("name", "alice"),
        reason=kwargs.pop("reason", "test"),
        signing_time=kwargs.pop("signing_time", FIXED_TIME),
        **kwargs,
    )
    return prepared, embed_signature(prepared, cms)


# ------------------------------------------------------- tamper helpers


def byte_range_of(pdf):
    match = BYTE_RANGE.search(pdf)
    assert match, "no ByteRange"
    return tuple(int(g) for g in match.groups())


def flip_page_text(pdf):
    """Change one character of the visible page text (a covered byte)."""
    at = pdf.index(PAGE_TEXT.encode("ascii"))
    return pdf[:at] + b"N" + pdf[at + 1:]


def set_contents_hex(pdf, offset, char=b"f"):
    """Replace one hex digit inside /Contents (``offset`` after the '<')."""
    a = byte_range_of(pdf)[1]
    at = a + 1 + offset
    new = char if pdf[at:at + 1] != char else b"e"
    return pdf[:at] + new + pdf[at + 1:]


def set_byte_range(pdf, values):
    """Write other numbers into the ByteRange array, keeping its width."""
    match = BYTE_RANGE.search(pdf)
    start = pdf.index(b"[", match.start())
    end = match.end()
    text = ("[ %d %d %d %d" % tuple(values)).encode("ascii")
    text = text.ljust(end - start - 1, b" ") + b"]"
    assert len(text) == end - start
    return pdf[:start] + text + pdf[end:]


def append_incremental_update(pdf):
    writer = PdfWriter(io.BytesIO(pdf), incremental=True)
    writer.add_metadata({"/Title": "changed after signing"})
    return _write(writer)


def append_second_signature(pdf):
    """An incremental update that adds a second signature field."""
    writer = PdfWriter(io.BytesIO(pdf), incremental=True)
    sig = writer._add_object(DictionaryObject({
        NameObject("/Type"): NameObject("/Sig"),
        NameObject("/ByteRange"): ArrayObject([NumberObject(0)] * 4),
        NameObject("/Contents"): ByteStringObject(b"\x30\x00"),
    }))
    field = writer._add_object(DictionaryObject({
        NameObject("/FT"): NameObject("/Sig"),
        NameObject("/T"): TextStringObject("second"),
        NameObject("/V"): sig,
    }))
    acroform = writer._root_object["/AcroForm"].get_object()
    acroform["/Fields"].get_object().append(field)
    return _write(writer)


def remove_signature_dictionary(pdf):
    """Blank the whole ``<< /Type /Sig ... >>`` dictionary (same length)."""
    start = pdf.rindex(b"<<", 0, pdf.index(b"/ByteRange"))
    end = pdf.index(b">>", byte_range_of(pdf)[2]) + 2
    return pdf[:start] + b"<<" + b" " * (end - start - 4) + b">>" + pdf[end:]


def cms_from(pdf):
    a, b = byte_range_of(pdf)[1:3]
    raw = bytes.fromhex(pdf[a + 1:b - 1].decode("ascii"))
    return raw[:2 + _length_bytes(raw)]


def _length_bytes(raw):
    first = raw[1]
    if first < 0x80:
        return first
    count = first & 0x7F
    return count + int.from_bytes(raw[2:2 + count], "big")


def swap_certificate(pdf, other_certificate_der):
    """Put another user's certificate into the CMS, signature untouched."""
    content_info = der.decode(cms_from(pdf))
    oid, explicit = content_info.children
    signed_data = explicit.children[0]
    parts = []
    for child in signed_data.children:
        if child.tag == 0xA0:  # [0] IMPLICIT certificates
            parts.append(der.encode_tlv(0xA0, bytes(other_certificate_der)))
        else:
            parts.append(child.raw)
    new_signed = der.encode_tlv(0x30, b"".join(parts))
    new_cms = der.encode_tlv(
        0x30, oid.raw + der.encode_tlv(0xA0, new_signed)
    )
    a, b = byte_range_of(pdf)[1:3]
    hex_cms = new_cms.hex().encode("ascii")
    gap = b - a - 2
    assert len(hex_cms) <= gap
    return pdf[:a + 1] + hex_cms.ljust(gap, b"0") + pdf[b - 1:]


def truncate(pdf, cut=200):
    return pdf[:-cut]


def covered_bytes(pdf):
    start1, a, b, c = byte_range_of(pdf)
    return pdf[start1:start1 + a] + pdf[b:b + c]


# ---------------------------------------------------------- the API client


class SigningAPI:
    """Logged-in clients for users A, B and C (``web`` app, real routes)."""

    def __init__(self, app, trio, login_as):
        self.app, self.trio = app, trio
        self.clients, self.tokens = {}, {}
        for role in ("a", "b", "c"):
            client = app.test_client()
            login_as(client, getattr(trio, role))
            found = TOKEN_PATTERN.search(client.get("/").get_data(as_text=True))
            assert found, "no CSRF token on the home page"
            self.clients[role], self.tokens[role] = client, found.group(1)

    def party(self, role):
        return getattr(self.trio, role)

    def headers(self, role):
        return {"X-CSRFToken": self.tokens[role]}

    def upload(self, role, data, name="report.pdf"):
        response = self.clients[role].post(
            "/storage/upload",
            data={"kind": "document", "file": (io.BytesIO(data), name)},
            headers=self.headers(role),
            content_type="multipart/form-data",
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        return response.get_json()["id"]

    def sign(self, role, file_id, password=None, body=None, headers=None):
        if body is None:
            body = {"password": self.party(role).password
                    if password is None else password}
        return self.clients[role].post(
            "/signing/documents/%d/sign" % file_id,
            json=body,
            headers=self.headers(role) if headers is None else headers,
        )

    def sign_ok(self, role, file_id):
        response = self.sign(role, file_id)
        assert response.status_code == 201, response.get_data(as_text=True)
        return response.get_json()

    def verify(self, role, file_id):
        return self.clients[role].get("/signing/documents/%d/verify" % file_id)

    def verify_upload(self, role, data, name="check.pdf", field="file"):
        payload = {} if data is None else {field: (io.BytesIO(data), name)}
        return self.clients[role].post(
            "/signing/verify",
            data=payload,
            headers=self.headers(role),
            content_type="multipart/form-data",
        )

    def documents(self, role):
        response = self.clients[role].get("/signing/documents")
        assert response.status_code == 200
        return response.get_json()["documents"]

    def download(self, role, file_id):
        return self.clients[role].get("/storage/%d/download/AES" % file_id)

    def signed_pdf(self, role="a", data=None):
        """Upload, sign and download one PDF; returns (source, signed, bytes)."""
        source = self.upload(role, make_pdf() if data is None else data)
        signed_id = self.sign_ok(role, source)["signed_file_id"]
        response = self.download(role, signed_id)
        assert response.status_code == 200
        return source, signed_id, response.data

    def storage_files(self):
        folder = Path(self.app.config["STORAGE_DIR"])
        return set(folder.iterdir()) if folder.exists() else set()


@pytest.fixture()
def signing_api(web, web_trio, login_as):
    return SigningAPI(web, web_trio, login_as)


# ------------------------------------------------------- external checkers


def find_tool(name, env=None, probe=None):
    """Path of an external checker, or None (tests then skip clearly)."""
    candidates = [os.environ.get(env) if env else None, shutil.which(name)]
    for path in candidates:
        if not path or not os.path.isfile(path):
            continue
        if probe is None:
            return path
        try:
            result = subprocess.run([path] + probe, capture_output=True,
                                    timeout=30)
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0:
            return path
    return None


OPENSSL = find_tool("openssl", "OPENSSL_BIN", ["cms", "-help"])
PDFSIG = find_tool("pdfsig")
PDFINFO = find_tool("pdfinfo")

needs_openssl = pytest.mark.skipif(
    OPENSSL is None, reason="OpenSSL with the cms command not found (OPENSSL_BIN)"
)
needs_pdfsig = pytest.mark.skipif(PDFSIG is None, reason="pdfsig (poppler) not found")
needs_pdfinfo = pytest.mark.skipif(PDFINFO is None, reason="pdfinfo (poppler) not found")


def run(args, **kwargs):
    return subprocess.run(args, capture_output=True, timeout=120, **kwargs)


def openssl_identity(folder, common_name):
    """A self-signed RSA-3072 sha256WithRSA certificate made by OpenSSL."""
    key, cert = Path(folder) / "key.pem", Path(folder) / "cert.pem"
    result = run([
        OPENSSL, "req", "-x509", "-newkey", "rsa:3072", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-sha256", "-days", "30",
        "-subj", "/CN=%s/O=Outside" % common_name,
    ])
    assert result.returncode == 0, result.stderr
    return key, cert


def openssl_signed_pdf(folder, common_name, pdf=None):
    """A PDF signed OUTSIDE the application: our placeholder, OpenSSL's CMS."""
    folder = Path(folder)
    key, cert = openssl_identity(folder, common_name)
    prepared = prepare_for_signing(
        make_pdf() if pdf is None else pdf,
        name=common_name, reason="outside", signing_time=FIXED_TIME,
    )
    start1, a, b, c = prepared.byte_range
    data = folder / "covered.bin"
    data.write_bytes(prepared.data[start1:a] + prepared.data[b:b + c])
    out = folder / "sig.der"
    result = run([
        OPENSSL, "cms", "-sign", "-binary", "-md", "sha256", "-outform", "DER",
        "-in", str(data), "-signer", str(cert), "-inkey", str(key),
        "-out", str(out),
    ])
    assert result.returncode == 0, result.stderr
    return embed_signature(prepared, out.read_bytes())


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()
