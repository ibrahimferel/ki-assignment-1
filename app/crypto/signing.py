from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional, Tuple

from Crypto.PublicKey import RSA

from app.crypto import asymmetric
from app.crypto.cms import build_signed_data, verify_detached
from app.crypto.errors import CryptoError
from app.crypto.rsa_sign import RSA_BITS, RsaPrivateNumbers, RsaPublicNumbers
from app.crypto.x509 import (
    build_self_signed,
    encode_spki,
    key_sha256 as spki_fingerprint,
    parse_certificate,
    self_signature_ok,
    spki_to_pem,
    validate_common_name,
)

__all__ = [
    "CertificateInfo",
    "SignatureCheck",
    "SigningKeyOpenError",
    "certificate_info",
    "create_signing_identity",
    "sign_digest_cms",
    "verify_digest_cms",
]

REASONS = (
    "ok",
    "bad_format",
    "digest_mismatch",
    "bad_signature",
    "unsupported_algorithm",
    "no_certificate",
)

_BAD_PASSWORD = asymmetric._BAD_PASSWORD
_BAD_COMMON_NAME = "Common name can not be used in a certificate"
_IDENTITY_FAILED = "Could not create the signing identity"
_BAD_CERTIFICATE = "Invalid or unsupported certificate"
_SIGN_FAILED = "Could not sign the digest"
_KEY_DID_NOT_OPEN = asymmetric._OAEP_DECRYPT_FAILED  # same text as the Assignment 2 unlock

class SigningKeyOpenError(CryptoError):
    """Raised when a signing key cannot be opened."""
    pass

@dataclass(frozen=True)
class SignatureCheck:
    valid: bool
    reason: str
    certificate_der: Optional[bytes]
    signing_time: Optional[datetime]

@dataclass(frozen=True)
class CertificateInfo:
    common_name: str
    not_before: datetime
    not_after: datetime
    public_key_pem: bytes
    key_sha256: str

def create_signing_identity(password: str, common_name: str) -> Tuple[bytes, bytes, bytes]:
    passphrase = asymmetric._password_to_bytes(password)  
    if not passphrase:
        raise CryptoError(_BAD_PASSWORD)

    name_ok = True
    try:
        validate_common_name(common_name)
    except (TypeError, ValueError):
        name_ok = False
    if not name_ok:
        raise CryptoError(_BAD_COMMON_NAME)

    identity = None
    try:
        key = asymmetric._generate_rsa_key()
        private = RsaPrivateNumbers(n=key.n, e=key.e, d=key.d)
        certificate_der = build_self_signed(private, common_name, datetime.now(timezone.utc))
        public_pem = spki_to_pem(encode_spki(RsaPublicNumbers(n=key.n, e=key.e)))
        encrypted_private_pem = bytes(
            key.export_key(
                format="PEM",
                passphrase=passphrase,
                pkcs=8,
                protection=asymmetric._PROTECTION,
                prot_params=asymmetric._SCRYPT_PARAMS,
            )
        )
        if encrypted_private_pem.startswith(asymmetric._ENCRYPTED_HEADER):
            identity = (public_pem, encrypted_private_pem, certificate_der)
    except Exception:  
        identity = None
    if identity is None:  
        raise CryptoError(_IDENTITY_FAILED)
    return identity

def _open_private_key(encrypted_private_pem: bytes, password: str) -> RsaPrivateNumbers:
    passphrase = asymmetric._password_to_bytes(password)
    key = None
    if (
        passphrase
        and isinstance(encrypted_private_pem, (bytes, bytearray))
        and bytes(encrypted_private_pem).startswith(asymmetric._ENCRYPTED_HEADER)
    ):
        try:
            key = RSA.import_key(bytes(encrypted_private_pem), passphrase=passphrase)
        except Exception:
            key = None
    if key is None or not key.has_private() or key.size_in_bits() != RSA_BITS:
        raise SigningKeyOpenError(_KEY_DID_NOT_OPEN)
    return RsaPrivateNumbers(n=key.n, e=key.e, d=key.d)

def sign_digest_cms(digest: bytes, encrypted_private_pem: bytes, certificate_der: bytes,
                    password: str, signing_time: datetime) -> bytes:
    if (
        not isinstance(digest, (bytes, bytearray))
        or len(digest) != 32
        or not isinstance(signing_time, datetime)
    ):
        raise CryptoError(_SIGN_FAILED)
    digest = bytes(digest)

    certificate = None
    try:
        certificate = parse_certificate(certificate_der)
    except CryptoError:
        certificate = None
    if certificate is None or not self_signature_ok(certificate):
        raise CryptoError(_BAD_CERTIFICATE)

    private = _open_private_key(encrypted_private_pem, password)
    public = certificate.public_key
    if (public.n, public.e) != (private.n, private.e):
        raise CryptoError(_SIGN_FAILED)  
    cms_der = build_signed_data(digest, signing_time, certificate, private)

    if not verify_digest_cms(cms_der, digest).valid:
        raise CryptoError(_SIGN_FAILED)
    return cms_der

def verify_digest_cms(cms_der: bytes, digest: bytes) -> SignatureCheck:
    try:
        reason, found_certificate, signing_time = verify_detached(cms_der, digest)
    except Exception:
        reason, found_certificate, signing_time = "bad_format", None, None
    if reason not in REASONS:
        reason = "bad_format"
    if reason != "ok":
        return SignatureCheck(valid=False, reason=reason, certificate_der=None, signing_time=None)
    return SignatureCheck(
        valid=True, reason="ok", certificate_der=found_certificate, signing_time=signing_time
    )

def certificate_info(certificate_der: bytes) -> CertificateInfo:
    certificate = None
    try:
        certificate = parse_certificate(certificate_der)
    except CryptoError:
        certificate = None
    if certificate is None or not self_signature_ok(certificate):
        raise CryptoError(_BAD_CERTIFICATE)
    return CertificateInfo(
        common_name=certificate.common_name,
        not_before=certificate.not_before,
        not_after=certificate.not_after,
        public_key_pem=spki_to_pem(certificate.spki_raw),
        key_sha256=spki_fingerprint(certificate.spki_raw),
    )