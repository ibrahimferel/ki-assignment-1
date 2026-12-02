from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from flask import current_app
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from werkzeug.utils import secure_filename

from app.auth.services import verify_password
from app.authz import get_owned_or_404, owned_select
from app.crypto import (
    CryptoError,
    SigningKeyOpenError,
    certificate_info,
    create_signing_identity,
    sign_digest_cms,
    verify_digest_cms,
)
from app.extensions import db
from app.models import PdfSignature, SigningKey, StoredFile
from app.signing.pdf import (
    PdfError,
    embed_signature,
    extract_signature,
    has_signature,
    prepare_for_signing,
)
from app.signing.throttle import sign_limiter
from app.storage.services import (
    cleanup_ciphertexts,
    create_record,
    decrypt_record,
)
from app.storage.validation import UploadTooLarge, ValidationError, max_file_bytes

__all__ = [
    "AlreadySigned",
    "NotSignable",
    "SignThrottled",
    "list_documents",
    "sign_document",
    "verify_stored",
    "verify_upload",
]

PDF_CONTENT_TYPE = "application/pdf"
DOCUMENT_KIND = "document"
DECRYPT_ALGORITHM = "AES"
SIGN_REASON = "Ditandatangani di MedVault"
SIGNED_SUFFIX = "-signed.pdf"
FALLBACK_STEM = "document"

MAX_STEM_LENGTH = 255 - len(SIGNED_SUFFIX)
MAX_PASSWORD_LENGTH = 1024

WRONG_PASSWORD = "could not open the signing key"

REASON_NOT_COVERED = "not_covered"
REASON_MULTIPLE_SIGNATURES = "multiple_signatures"

class NotSignable(ValueError):
    def __init__(self, message="Dokumen tidak dapat diproses"):
        super().__init__(message)

class AlreadySigned(ValueError):
    def __init__(self, message="PDF sudah bertanda tangan"):
        super().__init__(message)

class SignThrottled(Exception):
    def __init__(self, retry_after: int):
        super().__init__("Terlalu banyak percobaan")
        self.retry_after = max(1, int(retry_after))

def _sign_limiter():
    return sign_limiter(current_app)

def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)

def _naive_utc(moment: datetime) -> datetime:
    if(moment.tzinfo is not None):
        moment = moment.astimezone(timezone.utc).replace(tzinfo=None)
    return moment

def _iso(moment: Optional[datetime]) -> Optional[str]:
    if(moment is None):
        return None
    return _naive_utc(moment).isoformat() + "Z"

def _is_signable_kind(stored: StoredFile) -> bool:
    return (
        stored.kind == DOCUMENT_KIND
        and stored.content_type == PDF_CONTENT_TYPE
    )

def _read_plaintext(stored: StoredFile) -> bytes:
    try:
        return decrypt_record(stored, DECRYPT_ALGORITHM)
    except(CryptoError, ValueError, OSError):
        raise NotSignable() from None

def _signed_name(original: str) -> str:
    stem = original.rsplit(".", 1)[0] if "." in original else original
    stem = secure_filename(stem)[:MAX_STEM_LENGTH]
    if(not stem):
        stem = FALLBACK_STEM
    return stem + SIGNED_SUFFIX

def _check_password(password) -> str:
    if(not isinstance(password, str) or not password):
        raise ValidationError("Password wajib diisi")
    if(len(password) > MAX_PASSWORD_LENGTH):
        raise ValidationError("Password terlalu panjang")
    return password

def list_documents(user) -> Dict[str, Any]:
    query = (
        owned_select(StoredFile)
        .add_columns(PdfSignature)
        .outerjoin(PdfSignature, PdfSignature.signed_file_id == StoredFile.id)
        .where(
            StoredFile.kind == DOCUMENT_KIND,
            StoredFile.content_type == PDF_CONTENT_TYPE,
        )
        .order_by(StoredFile.created_at.desc(), StoredFile.id.desc())
    )
    documents = []
    for stored, signature in db.session.execute(query).all():
        entry = None
        if(signature is not None):
            entry = {
                "signed_at": _iso(signature.signed_at),
                "signer": signature.signer.username,
            }
        documents.append({
            "id": stored.id,
            "name": stored.original_filename,
            "size": stored.plaintext_size,
            "created_at": _iso(stored.created_at),
            "signed": signature is not None,
            "signature": entry,
        })
    return {"documents": documents}

class _WrongPassword(Exception):
    pass

def _get_or_create_key(user, password: str) -> Tuple[SigningKey, bool]:
    row = db.session.get(SigningKey, user.id)
    if(row is not None):
        return row, False

    if(not verify_password(user.password_hash, password)):
        raise _WrongPassword()

    public_pem, encrypted_pem, certificate_der = create_signing_identity(
        password, user.username
    )
    row = SigningKey(
        user_id=user.id,
        public_key_pem=public_pem,
        encrypted_private_key=encrypted_pem,
        certificate_der=certificate_der,
        key_sha256=certificate_info(certificate_der).key_sha256,
        created_at=_naive_utc(_now()),
    )
    try:
        db.session.add(row)
        db.session.commit()
    except(IntegrityError):
        db.session.rollback()
        existing = db.session.get(SigningKey, user.id)
        if(existing is None):
            raise CryptoError("could not create the signing key") from None
        return existing, False
    except Exception:
        db.session.rollback()
        raise
    return row, True

def _store_signed(
    *, user, source_id: int, name: str, signed_pdf: bytes,
    signed_at: datetime, digest: bytes,
) -> StoredFile:
    record = create_record(
        plaintext=signed_pdf,
        kind=DOCUMENT_KIND,
        filename=name,
        content_type=PDF_CONTENT_TYPE,
        commit=False,
    )
    names = [copy.storage_name for copy in record.copies]
    try:
        db.session.add(PdfSignature(
            signed_file_id=record.id,
            source_file_id=source_id,
            signer_id=user.id,
            signed_at=_naive_utc(signed_at),
            digest_sha256=digest.hex(),
        ))
        db.session.commit()
    except Exception:
        db.session.rollback()
        cleanup_ciphertexts(names)
        raise
    return record

def sign_document(user, record_id: int, password: str) -> Dict[str, Any]:
    password = _check_password(password)

    stored = get_owned_or_404(StoredFile, record_id)
    if(not _is_signable_kind(stored)):
        raise NotSignable()

    already = db.session.scalar(
        select(PdfSignature.id).where(PdfSignature.signed_file_id == stored.id)
    )
    if(already is not None):
        raise AlreadySigned()

    plaintext = _read_plaintext(stored)
    if(has_signature(plaintext)):
        raise AlreadySigned()

    source_id = stored.id
    name = _signed_name(stored.original_filename)

    limiter = _sign_limiter()
    decision = limiter.acquire(user.id)
    if(not decision.allowed):
        raise SignThrottled(decision.retry_after)

    password_wrong = False
    succeeded = False
    try:
        now = _now()
        prepared = prepare_for_signing(
            plaintext,
            name=user.username,
            reason=SIGN_REASON,
            signing_time=now,
        )
        if(len(prepared.data) > max_file_bytes()):
            raise UploadTooLarge("Ukuran PDF bertanda tangan melebihi batas")

        try:
            key_row, key_created = _get_or_create_key(user, password)
        except(_WrongPassword):
            password_wrong = True
            raise SigningKeyOpenError(WRONG_PASSWORD) from None

        digest = prepared.covered_digest()
        try:
            cms_der = sign_digest_cms(
                digest,
                bytes(key_row.encrypted_private_key),
                bytes(key_row.certificate_der),
                password,
                now,
            )
        except(SigningKeyOpenError):
            password_wrong = True
            raise
        signed_pdf = embed_signature(prepared, cms_der)

        record = _store_signed(
            user=user,
            source_id=source_id,
            name=name,
            signed_pdf=signed_pdf,
            signed_at=now,
            digest=digest,
        )
        succeeded = True
    finally:
        if(succeeded):
            limiter.succeeded(decision.ticket)
        elif(not password_wrong):
            limiter.release(decision.ticket)

    return {
        "signed_file_id": record.id,
        "name": record.original_filename,
        "signed_at": _iso(now),
        "key_created": key_created,
    }

def verify_stored(user, record_id: int) -> Dict[str, Any]:
    stored = get_owned_or_404(StoredFile, record_id)
    if(not _is_signable_kind(stored)):
        raise NotSignable()
    return _verify_bytes(_read_plaintext(stored))

def verify_upload(user, file_bytes: bytes) -> Dict[str, Any]:
    if(not isinstance(file_bytes, (bytes, bytearray)) or not file_bytes):
        raise ValidationError("File kosong")
    if(len(file_bytes) > max_file_bytes()):
        raise UploadTooLarge("Ukuran file melebihi batas")
    if(bytes(file_bytes[:5]) != b"%PDF-"):
        raise NotSignable()
    return _verify_bytes(bytes(file_bytes))

def _verify_bytes(pdf_bytes: bytes) -> Dict[str, Any]:
    extracted = extract_signature(pdf_bytes)
    coverage = (
        extracted.covers_whole_file and extracted.signature_count == 1
    )
    check = verify_digest_cms(extracted.cms_der, extracted.covered_digest)

    signer = None
    common_name = None
    signed_at = None
    if(check.valid):
        signed_at = check.signing_time
        try:
            info = certificate_info(check.certificate_der)
        except(CryptoError):
            info = None
        if(info is not None):
            common_name = info.common_name
            signer = _find_signer(info.key_sha256)

    reason = check.reason
    if(check.valid and not coverage):
        if(extracted.signature_count != 1):
            reason = REASON_MULTIPLE_SIGNATURES
        else:
            reason = REASON_NOT_COVERED

    return _result(
        integrity=check.valid,
        coverage=coverage,
        signer=signer,
        common_name=common_name,
        signed_at=signed_at,
        reason=reason,
    )

def _find_signer(key_sha256: str) -> Optional[SigningKey]:
    if(not isinstance(key_sha256, str) or not key_sha256):
        return None
    return db.session.execute(
        select(SigningKey).where(SigningKey.key_sha256 == key_sha256)
    ).scalar_one_or_none()

def _result(
    *,
    integrity: bool,
    coverage: bool,
    signer: Optional[SigningKey],
    common_name: Optional[str],
    signed_at: Optional[datetime],
    reason: str,
) -> Dict[str, Any]:
    return {
        "valid": integrity and coverage,
        "checks": {
            "integrity": integrity,
            "coverage": coverage,
            "signer_known": signer is not None,
        },
        "signer": {
            "username": signer.user.username if signer is not None else None,
            "common_name": common_name,
        },
        "signed_at": _iso(signed_at),
        "reason": reason,
    }