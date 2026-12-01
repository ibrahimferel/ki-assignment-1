import hmac
from dataclasses import dataclass, field
from app.crypto.errors import CryptoError

RSA_BITS = 3072
K = RSA_BITS // 8
DIGESTINFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
_SIGN_FAILED = "Signature verification failed"

@dataclass (frozen=True)
class RsaPublicNumbers:
    n: int  # Modulus
    e: int  # Public exponent

@dataclass (frozen=True)
class RsaPrivateNumbers:
    n: int  # First prime factor
    e: int  # Second prime factor
    d: int = field(repr=False)  # Private exponent

def i2osp(x: int, length: int) -> bytes:
    """Convert an integer to an octet string of a specified length."""
    if x < 0:
        raise ValueError("Integer must be non-negative")
    if x.bit_length() > 8 * length:
        raise ValueError("Integer too large to encode in the specified length")
    return x.to_bytes(length, 'big')

def os2ip(b: bytes) -> int:
    """Convert an octet string to an integer."""
    return int.from_bytes(b, 'big')

def emsa_pkcs1_v15_sha256(digest:bytes, em_len:int = K) -> bytes:
    """Encode a message digest using EMSA-PKCS1-v1_5 with SHA-256."""
    if not isinstance(digest, bytes):
        raise TypeError("Digest must be bytes")
    if len(digest) != 32:
        raise ValueError("Digest must be 32 bytes for SHA-256")
    
    t = DIGESTINFO_SHA256 + digest
    ps_len = em_len - len(t) - 3
    if ps_len < 8:
        raise ValueError("Intended encoded message length too short")
    
    em = b'\x00\x01' + b'\xff' * ps_len + b'\x00' + t
    return em

def _is_rsa_3072(n) -> bool:
    return isinstance(n, int) and n.bit_length() == RSA_BITS

def rsa_sign(key: RsaPrivateNumbers, digest: bytes) -> bytes:
    
    if not isinstance(key, RsaPrivateNumbers) or not _is_rsa_3072(key.n):
        raise CryptoError(_SIGN_FAILED)
    
    em = emsa_pkcs1_v15_sha256(digest)
    signature = i2osp(pow(os2ip(em), key.d, key.n), K)
    

    if not rsa_verify(RsaPublicNumbers(n=key.n, e=key.e), digest, signature):
        raise CryptoError(_SIGN_FAILED)
    return signature

def rsa_verify(key: RsaPublicNumbers, digest: bytes, signature: bytes) -> bool:
    try:
        if (
            not isinstance(key, RsaPublicNumbers)
            or not _is_rsa_3072(key.n)
            or not isinstance(key.e, int)
            or key.e < 3
            or key.e % 2 == 0
            or not isinstance(signature, (bytes, bytearray))
            or len(signature) != K
        ):
            return False
        s = os2ip(signature)
        if s >= key.n:
            return False
        expected = emsa_pkcs1_v15_sha256(digest)
        em = i2osp(pow(s, key.e, key.n), K)

        return hmac.compare_digest(em, expected)
    except(ValueError, TypeError):
        return False