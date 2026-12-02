import hashlib
import base64
import unicodedata
import secrets
from datetime import datetime,timezone
from dataclasses import dataclass
from typing import Tuple, Optional

from app.crypto.der import(
    DerError,
    Node,
    decode,
    encode_bit_string,
    encode_boolean,
    encode_explicit,
    encode_integer,
    encode_null,
    encode_octet_string,
    encode_oid,
    encode_printable_string,
    encode_sequence,
    encode_set_of,
    encode_time,
    encode_utf8_string,
    expect,
    read_bit_string,
    read_integer,
    read_oid,
    read_string,
    read_time,
)
from app.crypto.errors import CryptoError
from app.crypto.rsa_sign import(
    RSA_BITS,
    RsaPrivateNumbers,
    RsaPublicNumbers,
    rsa_sign,
    rsa_verify,
)


OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_CN, OID_O = "2.5.4.3", "2.5.4.10"
OID_BASIC_CONSTRAINTS, OID_KEY_USAGE, OID_SKI = "2.5.29.19", "2.5.29.15", "2.5.29.14"
MAX_CN_LENGTH = 64
ORGANIZATION = "MedVault"
OID_C, OID_ST, OID_L, OID_OU = "2.5.4.6", "2.5.4.8", "2.5.4.7", "2.5.4.11"
COUNTRY = "ID"
STATE = "Jawa Timur"
LOCALITY = "Surabaya"
ORGANIZATIONAL_UNIT = "MedVault Signature Maker"
VALIDITY_YEARS = 2

_BAD_CERTIFICATE = "Invalid ot unsupported certificate"

def validate_common_name(cn: str) -> str:
    if not isinstance(cn, str):
        raise TypeError("Common Name must be a string")
    if len(cn) == 0 or len(cn) > MAX_CN_LENGTH:
        raise ValueError(f"length invalid")
    for ch in cn:
        category = unicodedata.category(ch)
        if category.startswith("C") or category in ("Zl","Zp"):
            raise ValueError("Common name cant be control char")
    return cn

def _rdn(oid: str, value: str) -> bytes:
    return encode_set_of(encode_sequence(encode_oid(oid), encode_utf8_string(value)))

def _rdn_printable(oid: str, value: str) -> bytes:
    return encode_set_of(encode_sequence(encode_oid(oid), encode_printable_string(value)))

def encode_name(cn: str) -> bytes:
    cn = validate_common_name(cn)

    return encode_sequence(
        _rdn_printable(OID_C, COUNTRY),
        _rdn(OID_ST, STATE),
        _rdn(OID_L, LOCALITY),
        _rdn(OID_O, ORGANIZATION),
        _rdn(OID_OU, ORGANIZATIONAL_UNIT),
        _rdn(OID_CN, cn),
    )

def _rsa_public_key(pub: RsaPublicNumbers) -> bytes:
    return encode_sequence(encode_integer(pub.n), encode_integer(pub.e))

def encode_spki(pub: RsaPublicNumbers) -> bytes:
    algorithm = encode_sequence(encode_oid(OID_RSA_ENCRYPTION), encode_null())
    return encode_sequence(algorithm, encode_bit_string(_rsa_public_key(pub)))

def spki_to_pem(spki_der: bytes) -> bytes:
    b64 = base64.b64encode(spki_der)
    lines = [b64[i:i +64] for i in range(0, len(b64),64)]
    return b"-----BEGIN PUBLIC KEY-----\n" + b"\n".join(lines) + b"\n-----END PUBLIC KEY-----\n"

def key_sha256(spki_der: bytes) -> str:
    """Compute the SHA-256 hash of a DER-encoded SPKI."""
    sha256_hash = hashlib.sha256(spki_der).hexdigest()
    return sha256_hash

def _algorithm_sha256_with_rsa() -> bytes:
    return encode_sequence(encode_oid(OID_SHA256_WITH_RSA), encode_null())


def _random_serial() -> int:
    raw = bytearray(secrets.token_bytes(16))
    raw[0] = (raw[0] & 0x7F) or 0x01      # bit tertinggi 0, byte pertama bukan nol: tepat 16 byte
    return int.from_bytes(bytes(raw), "big")


def _add_years(dt: datetime, years: int) -> datetime:
    try:
        return dt.replace(year=dt.year + years)
    except ValueError:                     # 29 Februari
        return dt.replace(year=dt.year + years, day=28)


def _extension(oid: str, value_der: bytes, critical: bool = False) -> bytes:
    parts = [encode_oid(oid)]
    if critical:                           # FALSE adalah default, jadi tidak ditulis
        parts.append(encode_boolean(True))
    parts.append(encode_octet_string(value_der))
    return encode_sequence(*parts)


def build_self_signed(key: RsaPrivateNumbers, cn: str, now: datetime) -> bytes:
    """Build a self-signed X.509 v3 certificate (DER)."""
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    not_before = now.astimezone(timezone.utc).replace(microsecond=0)
    not_after = _add_years(not_before, VALIDITY_YEARS)
    public = RsaPublicNumbers(n=key.n, e=key.e)
    name_der = encode_name(cn)             # dipakai sebagai issuer dan subject
    spki_der = encode_spki(public)
    ski = hashlib.sha256(_rsa_public_key(public)).digest()[:20]

    extensions = encode_sequence(
        _extension(OID_BASIC_CONSTRAINTS, encode_sequence()),                            # CA:FALSE
        _extension(OID_KEY_USAGE, encode_bit_string(b"\xc0", unused_bits=6), critical=True),
        _extension(OID_SKI, encode_octet_string(ski)),
    )

    tbs = encode_sequence(
        encode_explicit(0, encode_integer(2)),                             # version v3
        encode_integer(_random_serial()),
        _algorithm_sha256_with_rsa(),
        name_der,                                                          # issuer
        encode_sequence(encode_time(not_before), encode_time(not_after)),  # validity
        name_der,                                                          # subject
        spki_der,
        encode_explicit(3, extensions),
    )

    signature = rsa_sign(key, hashlib.sha256(tbs).digest())
    return encode_sequence(tbs, _algorithm_sha256_with_rsa(), encode_bit_string(signature))

def _read_algorithm(node: Node) -> Tuple[str,Optional[Node]]:
    parts = expect(node, 0x30)
    if len(parts) not in (1,2):
        raise DerError()
    return read_oid(parts[0]), (parts[1] if len(parts) == 2 else None)

def _null_or_absent(parameters: Optional[Node]) -> bool:
    return parameters is None or parameters.raw == b"\x05\x00"

def _read_common_name(name: Node) -> str:
    found = []
    for rdn in expect(name, 0x30):
        attributes = expect(rdn, 0x31)
        if not attributes:
            raise DerError()
        for attribute in attributes:
            oid_node, value_node = expect(attribute, 0x30, 2)
            if read_oid(oid_node) == OID_CN:
                found.append(read_string(value_node))
    if len(found) != 1:
        raise DerError()
    return found[0]

def _read_rsa_public_key(spki: Node) -> RsaPublicNumbers:
    algorithm, bits = expect(spki, 0x30, 2)
    oid, parameters = _read_algorithm(algorithm)
    if oid != OID_RSA_ENCRYPTION or not _null_or_absent(parameters):
        raise DerError()
    n_node, e_node = expect(decode(read_bit_string(bits)), 0x30, 2)
    n, e = read_integer(n_node), read_integer(e_node)
    if n.bit_length() != RSA_BITS or e < 3 or e % 2 == 0 or e >= n:
        raise DerError()
    return RsaPublicNumbers(n=n, e=e)

@dataclass(frozen=True)
class ParsedCertificate:
    raw: bytes
    tbs_raw: bytes
    serial: int
    issuer_raw: bytes
    common_name: str
    not_before: datetime
    not_after: datetime
    spki_raw: bytes
    public_key: RsaPublicNumbers
    signature: bytes

def _parse(cert_der: bytes) -> ParsedCertificate:
    if not isinstance(cert_der, (bytes, bytearray)):
        raise DerError()
    cert_der = bytes(cert_der)
    tbs, signature_algorithm, signature_value = expect(decode(cert_der), 0x30, 3)

    fields = expect(tbs, 0x30)
    if len(fields) < 7:
        raise DerError()
    version, serial, inner_algorithm, issuer, validity, subject, spki = fields[:7]
    extras = fields[7:]

    if read_integer(expect(version, 0xA0, 1)[0]) != 2:
        raise DerError()
    if [node.tag for node in extras] not in ([],[0xA3]):
        raise DerError()
    if extras:
        expect(expect(extras[0], 0xA3, 1)[0], 0x30)

    for node in (inner_algorithm, signature_algorithm):
        oid, parameters = _read_algorithm(node)
        if oid != OID_SHA256_WITH_RSA or not _null_or_absent(parameters):
            raise DerError()
    if inner_algorithm.raw != signature_algorithm.raw: raise DerError()

    expect(issuer, 0x30)
    not_before_node, not_after_node = expect(validity, 0x30, 2)
    not_before, not_after = read_time(not_before_node), read_time(not_after_node)
    if not_after < not_before:
        raise DerError()

    return ParsedCertificate(
        raw=cert_der,
        tbs_raw=tbs.raw,
        serial=read_integer(serial),
        issuer_raw=issuer.raw,
        common_name=_read_common_name(subject),
        not_before=not_before,
        not_after=not_after,
        spki_raw=spki.raw,
        public_key=_read_rsa_public_key(spki),
        signature=read_bit_string(signature_value),
    )

def parse_certificate(cert_der: bytes) -> ParsedCertificate:
    parsed = None
    try:
        parsed = _parse(cert_der)
    except CryptoError:
        parsed = None
    if parsed is None:
        raise CryptoError(_BAD_CERTIFICATE)
    return parsed
    

def self_signature_ok(cert: ParsedCertificate) -> bool:
    if not isinstance(cert, ParsedCertificate):
        return False
    digest = hashlib.sha256(cert.tbs_raw).digest()
    return rsa_verify(cert.public_key, digest, cert.signature)