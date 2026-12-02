from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Tuple, Optional
from app.crypto.errors import CryptoError
import re

MAX_DEPTH = 16
MAX_SIZE = 1024 * 1024
_INVALID_DER = "Invalid DER encoding"
_PRINTABLE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?")
_MAX_OID_ARC_BYTES = 20

class DerError(CryptoError):
    def __init__(self, message=None):
        super().__init__(_INVALID_DER)

def _as_bytes(data)-> bytes:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Expected bytes or bytearray")
    return bytes(data)

def encode_length(n: int) -> bytes:
    """Encode the length of a DER element."""
    if not isinstance(n, int) or n < 0:
        raise ValueError("Length must be a non-negative integer")
    if n < 0x80:
        return bytes([n])
    else:
        length_bytes = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        return bytes([0x80 | len(length_bytes)]) + length_bytes

def encode_tlv(tag: int, content: bytes) -> bytes:
    """Encode a DER element with the given tag and content."""
    if not isinstance(tag, int) or not 0 <= tag <= 0xFF or tag & 0x1F == 0x1F:
        raise ValueError("Tag must be a single byte and not in the reserved range")
    content = _as_bytes(content)
    return bytes([tag]) + encode_length(len(content)) + content
    
def encode_integer(value: int) -> bytes:
    """Encode an integer in DER format."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("Value must be an integer")
    magnitude = value if value >=0 else ~value
    content = value.to_bytes(magnitude.bit_length()//8+1, "big", signed=True)
    return encode_tlv(0x02, content)  # Tag for INTEGER is 0x02

def encode_boolean(value: bool) -> bytes:
    """Encode a boolean in DER format."""
    if not isinstance(value, bool):
        raise TypeError("Value must be a boolean")
    return encode_tlv(0x01, b'\xFF' if value else b'\x00')  # Tag for BOOLEAN is 0x01

def encode_null() -> bytes:
    return b"\x05\x00"  # Tag for NULL is 0x05, length is 0

def _base128(value: int) -> bytes:
    out = [value & 0x7F]
    value >>=7
    while value:
        out.append(0x80 | (value & 0x7F))
        value >>=7
    return bytes(reversed(out))

def encode_oid(oid: str) -> bytes:
    """Encode an object identifier (OID) in DER format."""
    if not isinstance(oid, str):
        raise TypeError("OID must be a string")
    parts = oid.split('.')
    if len(parts) < 2 or not all(part.isascii() and part.isdigit() and (part == "0" or not part.startswith("0")) for part in parts) :
        raise ValueError("Invalid OID format")
    arcs = [int(part) for part in parts]
    if arcs[0] > 2 or (arcs[0] < 2 and arcs[1] > 39):
        raise ValueError("Invalid OID arcs")
    content= _base128(40*arcs[0] + arcs[1]) + b"".join(_base128(a) for a in arcs[2:])
    return encode_tlv(0x06,content)
    
def encode_octet_string(data: bytes) -> bytes:
    """Encode an octet string in DER format."""
    return encode_tlv(0x04, _as_bytes(data))  # Tag for OCTET STRING is 0x04

def encode_bit_string(data: bytes, unused_bits: int = 0) -> bytes:
    data = _as_bytes(data)
    if not isinstance(unused_bits, int) or not 0 <= unused_bits <= 7:
        raise ValueError("Unused bits must be an integer between 0 and 7")
    if unused_bits and (not data or data[-1] & ((1 << unused_bits) - 1)):
        raise ValueError("Unused bits must be zero in the last byte of data")
    return encode_tlv(0x03, bytes([unused_bits]) + data)

def encode_utf8_string(s : str) -> bytes:
    """Encode a UTF-8 string in DER format."""
    if not isinstance(s, str):
        raise TypeError("Input must be a string")
    return encode_tlv(0x0C, s.encode('utf-8'))  # Tag for UTF8String is 0x0C

def encode_printable_string(s: str) -> bytes:
    """Encode a PrintableString in DER format."""
    if not isinstance(s, str) or not all(ch in _PRINTABLE for ch in s):
        raise ValueError("String contains non-printable characters")
    return encode_tlv(0x13, s.encode('ascii'))  # Tag for PrintableString is 0x13

def _as_utc(dt: datetime) -> datetime:
    """Convert a datetime to UTC."""
    if not isinstance(dt, datetime):
        raise TypeError("Input must be a datetime object")
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return dt.replace(tzinfo=None, microsecond=0)

def _time_text(dt: datetime, four_digit_year: bool) -> bytes:
    year = "%04d" % dt.year if four_digit_year else "%02d" % (dt.year % 100)
    text = "%s%02d%02d%02d%02d%02dZ" % (year, dt.month, dt.day, dt.hour, dt.minute, dt.second)
    return text.encode('ascii')

def encode_utc_time(dt: datetime) -> bytes:
    dt = _as_utc(dt)
    if not 1950 <= dt.year < 2050:
        raise ValueError("Year must be between 1950 and 2049 for UTCTime")
    return encode_tlv(0x17, _time_text(dt, False))

def encode_generalized_time(dt: datetime) -> bytes:
    dt = _as_utc(dt)
    return encode_tlv(0x18, _time_text(dt, True))

def encode_time(dt: datetime) -> bytes:
    utc = _as_utc(dt)
    if 1950 <= utc.year < 2050:
        return encode_utc_time(utc)
    return encode_generalized_time(utc)

def encode_sequence(*items: bytes) -> bytes:
    """Encode a sequence of DER elements."""
    return encode_tlv(0x30, b"".join(_as_bytes(item) for item in items))  # Tag for SEQUENCE is 0x30

def encode_set_of(*items: bytes) -> bytes:
    """Encode a set of DER elements."""
    return encode_tlv(0x31, b"".join(sorted(_as_bytes(item) for item in items)))  # Tag for SET OF is 0x31
    
def encode_explicit(n: int, inner: bytes) -> bytes:
    """Encode an explicitly tagged DER element."""
    if not isinstance(n, int) or not 0 <= n <= 30:
        raise ValueError("Tag number must be between 0 and 30")
    return encode_tlv(0xA0 | n, inner)

def encode_implicit(n: int, tlv: bytes) -> bytes:
    if not isinstance(n, int) or not 0 <= n <= 30:
        raise ValueError("Tag number must be between 0 and 30")
    tlv = _as_bytes(tlv)
    if not tlv:
        raise ValueError("TLV must not be empty")
    return bytes([0x80 | (tlv[0] & 0x20) | n]) + tlv[1:]  # Preserve the constructed bit and replace the tag number

@dataclass (frozen=True)
class Node:
    tag: int
    raw: bytes
    content: bytes
    children: Tuple["Node", ...] = field(default_factory=tuple)

def decode(data: bytes) -> Node:
    """Decode exactly one DER element (the whole input) into a tree of Nodes."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_SIZE:
        raise DerError()
    node, end = _decode_at(bytes(data), 0, 0)
    if end != len(data):                       # trailing bytes
        raise DerError()
    return node


def _decode_at(data: bytes, offset: int, depth: int) -> Tuple[Node, int]:
    """Decode the element that starts at offset; return it and where it ends."""
    if depth > MAX_DEPTH or offset + 2 > len(data):
        raise DerError()
    tag = data[offset]
    if tag == 0x00 or (tag & 0x1F) == 0x1F:    # end-of-contents, high tag number
        raise DerError()
    if (tag & 0xC0) == 0 and ((tag & 0x1F) in (0x10, 0x11)) != bool(tag & 0x20):
        raise DerError()                       # SEQUENCE/SET constructed, the rest primitive
    first, pos = data[offset + 1], offset + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F                   # 0 means indefinite length
        if count == 0 or count > 4 or pos + count > len(data) or data[pos] == 0:
            raise DerError()
        length = int.from_bytes(data[pos:pos + count], "big")
        if length < 0x80:                      # long form for a short length
            raise DerError()
        pos += count
    end = pos + length
    if end > len(data):
        raise DerError()
    children = []
    if tag & 0x20:
        child = pos
        while child < end:                     # children may not run past their parent
            node, child = _decode_at(data[:end], child, depth + 1)
            children.append(node)
    return Node(tag, data[offset:end], data[pos:end], tuple(children)), end


def expect(node: Node, tag: int, count: Optional[int] = None) -> Tuple[Node, ...]:
    """Check the tag (and the number of children); return the children."""
    if node.tag != tag or (count is not None and len(node.children) != count):
        raise DerError()
    return node.children


def read_integer(node: Node) -> int:
    c = node.content
    if node.tag != 0x02 or not c:
        raise DerError()
    if len(c) > 1 and ((c[0] == 0x00 and c[1] < 0x80) or (c[0] == 0xFF and c[1] >= 0x80)):
        raise DerError()                       # not the shortest encoding
    return int.from_bytes(c, "big", signed=True)


def read_oid(node: Node) -> str:
    c = node.content
    if node.tag != 0x06 or not c or c[-1] & 0x80:   # empty, or last arc not finished
        raise DerError()
    values = []
    value = 0
    at_start = True
    for byte in c:
        if at_start and byte == 0x80:          # an arc may not start with 0x80
            raise DerError()
        value = (value << 7) | (byte & 0x7F)
        at_start = not (byte & 0x80)
        if at_start:
            values.append(value)
            value = 0
    first = min(values[0] // 40, 2)
    return ".".join(str(v) for v in [first, values[0] - 40 * first] + values[1:])


def read_octet_string(node: Node) -> bytes:
    if node.tag != 0x04:
        raise DerError()
    return node.content


def read_bit_string(node: Node) -> bytes:
    """Only whole bytes (unused bits = 0): keys and signatures."""
    if node.tag != 0x03 or not node.content or node.content[0] != 0:
        raise DerError()
    return node.content[1:]


_UTC_TIME = re.compile(rb"\d{12}Z")
_GENERALIZED_TIME = re.compile(rb"\d{14}Z")


def read_time(node: Node) -> datetime:
    """UTCTime or GeneralizedTime, strict format, as a naive UTC datetime."""
    c = node.content
    if node.tag == 0x17 and _UTC_TIME.fullmatch(c):
        yy = int(c[:2])
        year, rest = (1900 + yy if yy >= 50 else 2000 + yy), c[2:12]   # RFC 5280
    elif node.tag == 0x18 and _GENERALIZED_TIME.fullmatch(c):
        year, rest = int(c[:4]), c[4:14]
    else:
        raise DerError()
    parts = [int(rest[i:i + 2]) for i in range(0, 10, 2)]
    result = None
    try:
        result = datetime(year, *parts)
    except ValueError:                         # month 13, day 32, ...
        result = None
    if result is None:
        raise DerError()                       # outside the except block
    return result


def read_string(node: Node) -> str:
    text = None
    if node.tag in (0x0C, 0x13):
        try:
            text = node.content.decode("utf-8" if node.tag == 0x0C else "ascii")
        except UnicodeDecodeError:
            text = None
    if text is None or (node.tag == 0x13 and not all(ch in _PRINTABLE for ch in text)):
        raise DerError()
    return text


def read_boolean(node: Node) -> bool:
    if node.tag != 0x01 or node.content not in (b"\x00", b"\xff"):
        raise DerError()
    return node.content == b"\xff"