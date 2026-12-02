import hashlib
import hmac
from datetime import datetime
from typing import Optional, Tuple

from app.crypto.der import (
    DerError,
    Node,
    decode,
    encode_explicit,
    encode_implicit,
    encode_integer,
    encode_null,
    encode_octet_string,
    encode_oid,
    encode_sequence,
    encode_set_of,
    encode_time,
    expect,
    read_integer,
    read_octet_string,
    read_oid,
    read_time,
)
from app.crypto.errors import CryptoError
from app.crypto.rsa_sign import RsaPrivateNumbers, rsa_sign, rsa_verify
from app.crypto.x509 import ParsedCertificate, parse_certificate, self_signature_ok

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_DATA = "1.2.840.113549.1.7.1"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
_SIGNATURE_ALGORITHMS = (OID_RSA_ENCRYPTION, OID_SHA256_WITH_RSA)
_REQUIRED_ATTRIBUTES = (OID_CONTENT_TYPE, OID_MESSAGE_DIGEST, OID_SIGNING_TIME)
_BUILD_FAILED = "Could not build the CMS signature"

def _attribute(oid: str, value: bytes) -> bytes:
    return encode_sequence(encode_oid(oid), encode_set_of(value))


def _check_digest(digest: bytes) -> None:
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise CryptoError(_BUILD_FAILED)


def build_signed_attrs(digest: bytes, signing_time: datetime) -> bytes:
    """The signed attributes as a DER SET (tag 0x31), sorted as DER requires."""
    _check_digest(digest)
    return encode_set_of(
        _attribute(OID_CONTENT_TYPE, encode_oid(OID_DATA)),
        _attribute(OID_MESSAGE_DIGEST, encode_octet_string(bytes(digest))),
        _attribute(OID_SIGNING_TIME, encode_time(signing_time)),  # UTC, UTCTime until 2049
    )

def build_signed_data(digest: bytes, signing_time: datetime, cert: ParsedCertificate,
                      key: RsaPrivateNumbers) -> bytes:
    if not isinstance(cert, ParsedCertificate) or not isinstance(key, RsaPrivateNumbers):
        raise CryptoError(_BUILD_FAILED)
    if (cert.public_key.n, cert.public_key.e) != (key.n, key.e):
        raise CryptoError(_BUILD_FAILED)  

    signed_attrs = build_signed_attrs(digest, signing_time)  
    signature = rsa_sign(key, hashlib.sha256(signed_attrs).digest())

    sha256 = encode_sequence(encode_oid(OID_SHA256))
    signer_info = encode_sequence(
        encode_integer(1),                                              
        encode_sequence(cert.issuer_raw, encode_integer(cert.serial)),  
        sha256,                                                         
        encode_implicit(0, signed_attrs),                              
        encode_sequence(encode_oid(OID_RSA_ENCRYPTION), encode_null()), 
        encode_octet_string(signature),                              
    )
    signed_data = encode_sequence(
        encode_integer(1),                                
        encode_set_of(sha256),                            
        encode_sequence(encode_oid(OID_DATA)),            
        encode_implicit(0, encode_set_of(cert.raw)),      
        encode_set_of(signer_info),                       
    )
    return encode_sequence(encode_oid(OID_SIGNED_DATA), encode_explicit(0, signed_data))

class _Reject(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _read_algorithm(node: Node) -> Tuple[str, Optional[Node]]:
    parts = expect(node, 0x30)
    if len(parts) not in (1, 2):
        raise DerError()
    return read_oid(parts[0]), (parts[1] if len(parts) == 2 else None)


def _null_or_absent(parameters: Optional[Node]) -> bool:
    return parameters is None or parameters.raw == b"\x05\x00"


def _read_signed_attrs(signed_attrs: Node) -> Tuple[bytes, datetime]:
    values = {}
    for attribute in signed_attrs.children:
        oid_node, value_set = expect(attribute, 0x30, 2)
        oid = read_oid(oid_node)
        if oid in values or not expect(value_set, 0x31):
            raise DerError()
        values[oid] = value_set.children
    for oid in _REQUIRED_ATTRIBUTES:
        if oid not in values or len(values[oid]) != 1:
            raise DerError()
    if read_oid(values[OID_CONTENT_TYPE][0]) != OID_DATA:
        raise DerError()
    message_digest = read_octet_string(values[OID_MESSAGE_DIGEST][0])
    signing_time = read_time(values[OID_SIGNING_TIME][0])
    return message_digest, signing_time


def _find_certificate(certificates: Node, issuer_raw: bytes, serial: int) -> Optional[ParsedCertificate]:
    for candidate in certificates.children:
        if candidate.tag != 0x30:  
            continue
        try:
            parsed = parse_certificate(candidate.raw)
        except CryptoError:
            continue
        if parsed.issuer_raw == issuer_raw and parsed.serial == serial:
            return parsed
    return None

def _verify(cms_der: bytes, digest: bytes) -> Tuple[str, Optional[bytes], Optional[datetime]]:
    if not isinstance(cms_der, (bytes, bytearray)):
        raise _Reject("bad_format")
    content_type, wrapper = expect(decode(bytes(cms_der)), 0x30, 2)
    if read_oid(content_type) != OID_SIGNED_DATA:
        raise _Reject("bad_format")
    (signed_data,) = expect(wrapper, 0xA0, 1)

    fields = expect(signed_data, 0x30)
    if len(fields) < 4:
        raise _Reject("bad_format")
    version, digest_algorithms, encap = fields[:3]
    optional, signer_infos = fields[3:-1], fields[-1]
    if read_integer(version) != 1:
        raise _Reject("bad_format")
    optional_tags = [node.tag for node in optional]
    if optional_tags not in ([], [0xA0], [0xA1], [0xA0, 0xA1]):
        raise _Reject("bad_format")
    certificates = optional[0] if optional_tags[:1] == [0xA0] else None
    listed_algorithms = [_read_algorithm(a)[0] for a in expect(digest_algorithms, 0x31)]

    encap_fields = expect(encap, 0x30)
    if len(encap_fields) != 1 or read_oid(encap_fields[0]) != OID_DATA:
        raise _Reject("bad_format")  

    (signer,) = expect(signer_infos, 0x31, 1)  
    signer_fields = expect(signer, 0x30)
    if len(signer_fields) == 7 and signer_fields[6].tag == 0xA1:
        signer_fields = signer_fields[:6]  
    if len(signer_fields) != 6:
        raise _Reject("bad_format")  
    si_version, sid, digest_algorithm, signed_attrs, signature_algorithm, signature_node = signer_fields
    if read_integer(si_version) != 1:
        raise _Reject("bad_format")
    issuer, serial_node = expect(sid, 0x30, 2)  
    expect(issuer, 0x30)
    serial = read_integer(serial_node)
    if signed_attrs.tag != 0xA0:
        raise _Reject("bad_format")  
    message_digest, signing_time = _read_signed_attrs(signed_attrs)
    signature = read_octet_string(signature_node)
    digest_oid, digest_parameters = _read_algorithm(digest_algorithm)
    signature_oid, signature_parameters = _read_algorithm(signature_algorithm)

    if digest_oid != OID_SHA256 or signature_oid not in _SIGNATURE_ALGORITHMS:
        raise _Reject("unsupported_algorithm")
    if not _null_or_absent(digest_parameters) or not _null_or_absent(signature_parameters):
        raise _Reject("bad_format")
    if OID_SHA256 not in listed_algorithms:
        raise _Reject("bad_format")

    if not isinstance(digest, (bytes, bytearray)) or not hmac.compare_digest(message_digest, bytes(digest)):
        raise _Reject("digest_mismatch")

    cert = None
    if certificates is not None:
        cert = _find_certificate(certificates, issuer.raw, serial)
    if cert is None:
        raise _Reject("no_certificate")

    if not self_signature_ok(cert):
        raise _Reject("bad_signature")
    attrs_as_set = b"\x31" + signed_attrs.raw[1:]  # back to the SET tag that was signed
    if not rsa_verify(cert.public_key, hashlib.sha256(attrs_as_set).digest(), signature):
        raise _Reject("bad_signature")

    return "ok", cert.raw, signing_time

def verify_detached(cms_der: bytes, digest: bytes) -> Tuple[str, Optional[bytes], Optional[datetime]]:
    try:
        return _verify(cms_der, digest)
    except _Reject as rejected:
        return rejected.reason, None, None
    except CryptoError:  
        return "bad_format", None, None