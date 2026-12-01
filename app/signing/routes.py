"""JSON routes for signing (Contract 4, Member 3, Tugas 6).

Blueprint ``signing`` at ``/signing``. Every route needs a login; POST needs
the CSRF token (global CSRFProtect, JSON clients send ``X-CSRFToken``).
Errors follow /storage and /sharing: 400, 404, 409, 413, 422, 429.

The blueprint lives here, not in ``app/signing/__init__.py``: that file
stays empty (``tests/test_signing_package.py``, Member 1). It is registered
in ``app/__init__.py``.
"""

from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required
from werkzeug.exceptions import RequestEntityTooLarge

from app.crypto import CryptoError, SigningKeyOpenError
from app.signing import services
from app.signing.pdf import PdfError
from app.storage.validation import UploadTooLarge, ValidationError, max_file_bytes

signing_bp = Blueprint("signing", __name__, url_prefix="/signing")

UPLOAD_FIELD = "file"


# --- errors -----------------------------------------------------------------


@signing_bp.errorhandler(ValidationError)
def validation_error(error):
    return jsonify(error=str(error)), 400


@signing_bp.errorhandler(services.AlreadySigned)
def already_signed(error):
    return jsonify(error="PDF sudah bertanda tangan"), 409


@signing_bp.errorhandler(UploadTooLarge)
@signing_bp.errorhandler(RequestEntityTooLarge)
def too_large(error):
    return jsonify(error="Ukuran file melebihi batas"), 413


@signing_bp.errorhandler(SigningKeyOpenError)
def wrong_password(error):
    # Subclass of CryptoError, so Flask picks this handler first. Same 422
    # as before, but the UI can tell the user to retype the password.
    return jsonify(error="Password salah"), 422


@signing_bp.errorhandler(services.NotSignable)
@signing_bp.errorhandler(PdfError)
@signing_bp.errorhandler(CryptoError)
def unprocessable(error):
    # Generic on purpose: no password, file name or internal detail.
    return jsonify(error="Dokumen tidak dapat diproses"), 422


@signing_bp.errorhandler(services.SignThrottled)
def throttled(error):
    response = jsonify(error="Terlalu banyak percobaan")
    response.status_code = 429
    response.headers["Retry-After"] = str(error.retry_after)
    return response


# --- routes -----------------------------------------------------------------


@signing_bp.get("/documents")
@login_required
def list_documents():
    return jsonify(services.list_documents(current_user))


@signing_bp.post("/documents/<int:file_id>/sign")
@login_required
def sign_document(file_id: int):
    password = _password_from_body(request.get_json(silent=True))
    return jsonify(services.sign_document(current_user, file_id, password)), 201


@signing_bp.get("/documents/<int:file_id>/verify")
@login_required
def verify_document(file_id: int):
    return jsonify(services.verify_stored(current_user, file_id))


@signing_bp.post("/verify")
@login_required
def verify_upload():
    """Exactly one multipart field ``file``; at most ``max_file_bytes()``
    bytes are read (413 when over); a non-PDF is 422. Nothing is stored."""
    files = request.files
    if(list(files.keys()) != [UPLOAD_FIELD]):
        raise ValidationError("Kirim tepat satu file pada field 'file'")
    uploads = files.getlist(UPLOAD_FIELD)
    if(len(uploads) != 1):
        raise ValidationError("Kirim tepat satu file pada field 'file'")

    limit = max_file_bytes()
    data = uploads[0].stream.read(limit + 1)
    if(not data):
        raise ValidationError("File kosong")
    if(len(data) > limit):
        raise UploadTooLarge("Ukuran file melebihi batas")
    return jsonify(services.verify_upload(current_user, data))


def _password_from_body(body) -> str:
    """Body must be ``{"password": "<non-empty str>"}`` (else 400), checked
    BEFORE crypto so a malformed body never counts against the limiter."""
    if(not isinstance(body, dict) or "password" not in body):
        raise ValidationError("Body harus berisi password")
    password = body["password"]
    if(not isinstance(password, str) or not password):
        raise ValidationError("Password wajib diisi")
    if(len(password) > services.MAX_PASSWORD_LENGTH):
        raise ValidationError("Password terlalu panjang")
    return password
