"""Tests for ``app/crypto/der.py`` (Member 2, Task 2: DER encoder and decoder).

What is checked
---------------
* every encoder against hand-written byte vectors (INTEGER 0, 127, 128, 255,
  256 and negatives, OIDs, times, SET OF order, explicit and implicit tags);
* the decoder round-trips what the encoder writes;
* the decoder is strict: indefinite length, non-minimal length, odd tags,
  trailing bytes, too deep, too big and truncated input are all refused;
* the ``read_*`` helpers refuse non-DER content (non-minimal INTEGER, BOOLEAN
  other than 00/FF, bad OID, bad time formats, bad strings);
* every failure is a ``DerError`` (a ``CryptoError``) with one fixed message,
  raised outside any ``except`` block, and no input makes the decoder raise
  any other exception (fuzzing);
* the encoding is accepted by ``openssl asn1parse`` (skipped without OpenSSL).

The names follow the agreed layout of ``der.py`` (``encode_*``, ``decode``,
``Node``, ``expect``, ``read_*``). Times are compared as UTC, so ``read_time``
may return a naive UTC or an aware UTC ``datetime``.

Run: ``python -m pytest tests/test_der.py -q``
"""

import dataclasses
import os
import random
import shutil
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from app.crypto.der import (
    MAX_DEPTH,
    MAX_SIZE,
    DerError,
    Node,
    decode,
    encode_bit_string,
    encode_boolean,
    encode_explicit,
    encode_generalized_time,
    encode_implicit,
    encode_integer,
    encode_length,
    encode_null,
    encode_octet_string,
    encode_oid,
    encode_printable_string,
    encode_sequence,
    encode_set_of,
    encode_time,
    encode_utc_time,
    encode_utf8_string,
    expect,
    read_bit_string,
    read_boolean,
    read_integer,
    read_octet_string,
    read_oid,
    read_string,
    read_time,
)
from app.crypto.errors import CryptoError

# Bad arguments given to an encoder are a programming error: either a
# CryptoError (DerError) or a ValueError is fine.
ENCODER_ERRORS = (CryptoError, ValueError)

UTC = timezone.utc
WIB = timezone(timedelta(hours=7))


def _utc_naive(dt):
    """The same instant as a naive UTC datetime (naive input is taken as UTC)."""
    if dt.tzinfo is None:
        return dt
    return dt.astimezone(UTC).replace(tzinfo=None)


def _find_openssl():
    """Path of an OpenSSL binary that has the ``cms`` command, or None.

    Set ``OPENSSL_BIN`` to choose one (for example Homebrew's openssl@3 on
    macOS, whose default ``openssl`` is LibreSSL).
    """
    candidates = [
        os.environ.get("OPENSSL_BIN"),
        shutil.which("openssl"),
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
    ]
    for path in candidates:
        if not path or not os.path.isfile(path):
            continue
        try:
            result = subprocess.run(
                [path, "cms", "-help"], capture_output=True, timeout=30
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0:
            return path
    return None


OPENSSL = _find_openssl()
needs_openssl = pytest.mark.skipif(
    OPENSSL is None, reason="OpenSSL with the cms command not found (set OPENSSL_BIN)"
)


# ===================================================================== encoder


@pytest.mark.parametrize(
    "length, expected",
    [
        (0, "00"),
        (1, "01"),
        (127, "7f"),
        (128, "8180"),
        (255, "81ff"),
        (256, "820100"),
        (65535, "82ffff"),
        (65536, "83010000"),
    ],
)
def test_encode_length_uses_the_shortest_form(length, expected):
    assert encode_length(length).hex() == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        (0, "020100"),
        (1, "020101"),
        (127, "02017f"),
        (128, "02020080"),
        (255, "020200ff"),
        (256, "02020100"),
        (65537, "0203010001"),
        (-1, "0201ff"),
        (-128, "020180"),
        (-129, "0202ff7f"),
        (-256, "0202ff00"),
    ],
)
def test_encode_integer_is_minimal_twos_complement(value, expected):
    assert encode_integer(value).hex() == expected


def test_encode_integer_of_a_3072_bit_number_keeps_the_sign_byte():
    value = (1 << 3071) | 12345
    encoded = encode_integer(value)
    assert encoded[:4] == b"\x02\x82\x01\x81"  # 385 content bytes
    assert encoded[4] == 0x00 and encoded[5] & 0x80


def test_encode_boolean_and_null():
    assert encode_boolean(True).hex() == "0101ff"
    assert encode_boolean(False).hex() == "010100"
    assert encode_null().hex() == "0500"


@pytest.mark.parametrize(
    "oid, expected",
    [
        ("1.2.840.113549.1.1.1", "06092a864886f70d010101"),  # rsaEncryption
        ("1.2.840.113549.1.1.11", "06092a864886f70d01010b"),  # sha256WithRSAEncryption
        ("1.2.840.113549.1.7.1", "06092a864886f70d010701"),  # id-data
        ("1.2.840.113549.1.7.2", "06092a864886f70d010702"),  # id-signedData
        ("1.2.840.113549.1.9.3", "06092a864886f70d010903"),  # contentType
        ("1.2.840.113549.1.9.4", "06092a864886f70d010904"),  # messageDigest
        ("1.2.840.113549.1.9.5", "06092a864886f70d010905"),  # signingTime
        ("2.16.840.1.101.3.4.2.1", "0609608648016503040201"),  # sha256
        ("2.5.4.3", "0603550403"),  # commonName
        ("2.5.4.10", "060355040a"),  # organizationName
        ("2.5.29.14", "0603551d0e"),  # subjectKeyIdentifier
        ("2.5.29.15", "0603551d0f"),  # keyUsage
        ("2.5.29.19", "0603551d13"),  # basicConstraints
    ],
)
def test_encode_oid_known_vectors(oid, expected):
    assert encode_oid(oid).hex() == expected


@pytest.mark.parametrize("bad", ["", "1", "abc", "1..2"])
def test_encode_oid_refuses_invalid_text(bad):
    with pytest.raises(ENCODER_ERRORS):
        encode_oid(bad)


def test_encode_octet_string_short_and_long_lengths():
    assert encode_octet_string(b"\x01\x02").hex() == "04020102"
    assert encode_octet_string(b"").hex() == "0400"
    assert encode_octet_string(b"\x00" * 200)[:3].hex() == "0481c8"
    assert encode_octet_string(b"\x00" * 300)[:4].hex() == "0482012c"


def test_encode_bit_string_with_and_without_unused_bits():
    assert encode_bit_string(b"\xab").hex() == "030200ab"
    # KeyUsage digitalSignature + contentCommitment: two bits, six unused.
    assert encode_bit_string(b"\xc0", unused_bits=6).hex() == "030206c0"


def test_encode_strings():
    assert encode_utf8_string("alice").hex() == "0c05616c696365"
    assert encode_utf8_string("é").hex() == "0c02c3a9"
    assert encode_printable_string("MedVault").hex() == "13084d65645661756c74"


@pytest.mark.parametrize("bad", ["a@b", "é", "a*b", "line\nbreak"])
def test_encode_printable_string_refuses_characters_outside_the_set(bad):
    with pytest.raises(ENCODER_ERRORS):
        encode_printable_string(bad)


MOMENT = datetime(2026, 12, 1, 1, 30, 15, tzinfo=UTC)


def test_encode_utc_time_format():
    assert encode_utc_time(MOMENT) == b"\x17\x0d" + b"261201013015Z"


def test_encode_generalized_time_format():
    assert encode_generalized_time(MOMENT) == b"\x18\x0f" + b"20261201013015Z"


def test_times_are_converted_to_utc_and_lose_microseconds():
    same_moment_in_wib = datetime(2026, 12, 1, 8, 30, 15, 987654, tzinfo=WIB)
    naive_utc = datetime(2026, 12, 1, 1, 30, 15)
    assert encode_utc_time(same_moment_in_wib) == encode_utc_time(MOMENT)
    assert encode_utc_time(naive_utc) == encode_utc_time(MOMENT)
    assert encode_generalized_time(same_moment_in_wib) == encode_generalized_time(MOMENT)


@pytest.mark.parametrize(
    "moment, tag",
    [
        (datetime(1950, 1, 1, tzinfo=UTC), 0x17),
        (datetime(2049, 12, 31, 23, 59, 59, tzinfo=UTC), 0x17),
        (datetime(2050, 1, 1, tzinfo=UTC), 0x18),
        (datetime(2099, 6, 1, tzinfo=UTC), 0x18),
    ],
)
def test_encode_time_uses_utctime_until_2049_and_generalizedtime_after(moment, tag):
    assert encode_time(moment)[0] == tag


def test_encode_sequence():
    assert encode_sequence().hex() == "3000"
    assert encode_sequence(encode_null(), encode_null()).hex() == "300405000500"


def test_encode_set_of_sorts_by_encoding():
    assert encode_set_of(encode_integer(2), encode_integer(1)).hex() == "3106020101020102"
    # A shorter encoding sorts first when the first bytes differ.
    short, long_ = encode_octet_string(b"z"), encode_octet_string(b"ab")
    assert encode_set_of(long_, short) == b"\x31\x07" + short + long_


def test_encode_explicit_wraps_with_a_constructed_context_tag():
    assert encode_explicit(0, encode_integer(2)).hex() == "a003020102"
    assert encode_explicit(3, encode_sequence()).hex() == "a3023000"


def test_encode_implicit_keeps_the_constructed_bit():
    # [0] IMPLICIT SET OF (signedAttrs, certificates) must become 0xA0.
    assert encode_implicit(0, encode_set_of(encode_integer(1))).hex() == "a003020101"
    # A primitive type stays primitive: [1] IMPLICIT OCTET STRING is 0x81.
    assert encode_implicit(1, encode_octet_string(b"x")).hex() == "810178"


# ============================================================ decoder: happy


def test_decode_round_trip_of_a_nested_structure():
    data = encode_sequence(
        encode_integer(5),
        encode_oid("1.2.840.113549.1.1.11"),
        encode_set_of(encode_integer(2), encode_integer(1)),
        encode_explicit(0, encode_octet_string(b"abc")),
        encode_null(),
    )
    node = decode(data)
    assert isinstance(node, Node)
    assert node.tag == 0x30 and node.raw == data
    assert [child.tag for child in node.children] == [0x02, 0x06, 0x31, 0xA0, 0x05]
    integer, oid, set_node, explicit, null = node.children
    assert read_integer(integer) == 5
    assert read_oid(oid) == "1.2.840.113549.1.1.11"
    assert [read_integer(c) for c in set_node.children] == [1, 2]
    assert read_octet_string(explicit.children[0]) == b"abc"
    assert null.content == b"" and null.raw == b"\x05\x00"
    # raw of a child is its full TLV, so a parent can be re-hashed exactly.
    assert node.raw == b"\x30" + bytes([len(node.content)]) + b"".join(
        c.raw for c in node.children
    )


def test_node_is_frozen():
    node = decode(encode_null())
    with pytest.raises(dataclasses.FrozenInstanceError):
        node.tag = 0x04


@pytest.mark.parametrize(
    "value", [0, 1, 127, 128, 255, 256, 65537, -1, -128, -129, (1 << 3071) + 99, -(1 << 200)]
)
def test_read_integer_round_trip(value):
    assert read_integer(decode(encode_integer(value))) == value


@pytest.mark.parametrize(
    "oid",
    [
        "1.2.840.113549.1.1.11",
        "2.16.840.1.101.3.4.2.1",
        "2.5.29.15",
        "1.3.6.1.4.1.11591.4.11",
    ],
)
def test_read_oid_round_trip(oid):
    assert read_oid(decode(encode_oid(oid))) == oid


def test_read_time_round_trip_for_both_types():
    utc = read_time(decode(encode_utc_time(MOMENT)))
    generalized = read_time(decode(encode_generalized_time(MOMENT)))
    assert _utc_naive(utc) == datetime(2026, 12, 1, 1, 30, 15)
    assert _utc_naive(generalized) == datetime(2026, 12, 1, 1, 30, 15)


@pytest.mark.parametrize(
    "text, year",
    [(b"500101000000Z", 1950), (b"991231235959Z", 1999), (b"000101000000Z", 2000), (b"491231235959Z", 2049)],
)
def test_read_utctime_follows_the_rfc5280_century_rule(text, year):
    # YY >= 50 means 19YY, YY < 50 means 20YY (Python's %y would say 2050).
    assert read_time(decode(b"\x17\x0d" + text)).year == year


def test_read_strings_booleans_octets_and_bits():
    assert read_string(decode(encode_utf8_string("Zénsé"))) == "Zénsé"
    assert read_string(decode(encode_printable_string("MedVault"))) == "MedVault"
    assert read_boolean(decode(b"\x01\x01\xff")) is True
    assert read_boolean(decode(b"\x01\x01\x00")) is False
    assert read_octet_string(decode(encode_octet_string(b"\x00\x01"))) == b"\x00\x01"
    assert read_bit_string(decode(encode_bit_string(b"\x01\x02"))) == b"\x01\x02"


def test_expect_returns_children_and_checks_tag_and_count():
    node = decode(encode_sequence(encode_null(), encode_null()))
    assert len(expect(node, 0x30)) == 2
    assert len(expect(node, 0x30, 2)) == 2
    with pytest.raises(DerError):
        expect(node, 0x31)
    with pytest.raises(DerError):
        expect(node, 0x30, 3)


def test_decode_accepts_a_certificate_made_by_another_implementation():
    """A DER certificate written by ``cryptography`` decodes and keeps its bytes."""
    from cryptography import x509 as cx509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import serialization

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "der-check")])
    cert = (
        cx509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(datetime(2026, 1, 1))
        .not_valid_after(datetime(2027, 1, 1))
        .sign(key, hashes.SHA256())
    )
    data = cert.public_bytes(serialization.Encoding.DER)
    node = decode(data)
    assert node.raw == data
    assert len(node.children) == 3
    assert node.children[0].raw == cert.tbs_certificate_bytes


# ============================================================ decoder: strict

MALFORMED = {
    "empty": b"",
    "only_a_tag": b"\x30",
    "indefinite_length": b"\x30\x80\x05\x00\x00\x00",
    "long_form_for_a_short_length": b"\x04\x81\x03abc",
    "length_with_a_leading_zero": b"\x04\x82\x00\x03abc",
    "length_of_five_bytes": b"\x04\x85\x00\x00\x00\x00\x03abc",
    "content_shorter_than_the_length": b"\x04\x05abc",
    "trailing_byte": b"\x05\x00\x00",
    "two_top_level_elements": b"\x05\x00\x05\x00",
    "high_tag_number_form": b"\x1f\x81\x00\x00",
    "end_of_contents_tag": b"\x00\x00",
    "constructed_octet_string": b"\x24\x03\x04\x01a",
    "constructed_integer": b"\x22\x03\x02\x01\x01",
    "primitive_sequence": b"\x10\x00",
    "primitive_set": b"\x11\x00",
    "child_runs_past_its_parent": b"\x30\x03\x04\x05abc",
    "child_truncated": b"\x30\x02\x04\x05",
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_decode_refuses_malformed_input(name):
    with pytest.raises(DerError):
        decode(MALFORMED[name])


def _nested(levels):
    data = encode_null()
    for _ in range(levels):
        data = encode_sequence(data)
    return data


def test_decode_accepts_nesting_below_the_depth_limit():
    assert decode(_nested(MAX_DEPTH - 1)).tag == 0x30


@pytest.mark.parametrize("levels", [MAX_DEPTH + 2, 200, 2000])
def test_decode_refuses_nesting_above_the_depth_limit(levels):
    # 2000 levels would hit Python's recursion limit if depth were unchecked.
    with pytest.raises(DerError):
        decode(_nested(levels))


def test_the_limits_are_the_agreed_values():
    assert MAX_DEPTH == 16
    assert MAX_SIZE == 1024 * 1024


def test_decode_refuses_input_above_the_size_limit():
    with pytest.raises(DerError):
        decode(encode_octet_string(b"\x00" * MAX_SIZE))


def test_decode_accepts_a_large_element_below_the_size_limit():
    assert len(decode(encode_octet_string(b"\x00" * 65536)).content) == 65536


BAD_CONTENT = [
    ("integer_empty", read_integer, b"\x02\x00"),
    ("integer_leading_zero", read_integer, b"\x02\x02\x00\x7f"),
    ("integer_leading_ff", read_integer, b"\x02\x02\xff\x80"),
    ("integer_wrong_tag", read_integer, b"\x04\x01\x01"),
    ("boolean_not_00_or_ff", read_boolean, b"\x01\x01\x01"),
    ("boolean_two_bytes", read_boolean, b"\x01\x02\xff\xff"),
    ("oid_empty", read_oid, b"\x06\x00"),
    ("oid_leading_80", read_oid, b"\x06\x03\x2a\x80\x01"),
    ("oid_unterminated", read_oid, b"\x06\x02\x2a\x86"),
    ("bit_string_empty", read_bit_string, b"\x03\x00"),
    ("bit_string_unused_8", read_bit_string, b"\x03\x02\x08\x00"),
    ("bit_string_unused_not_0", read_bit_string, b"\x03\x02\x01\xfe"),
    ("utctime_without_seconds", read_time, b"\x17\x0b2612010130Z"),
    ("utctime_with_offset", read_time, b"\x17\x11261201013015+0700"),
    ("utctime_not_digits", read_time, b"\x17\x0d26120101301AZ"),
    ("utctime_month_13", read_time, b"\x17\x0d261301013015Z"),
    ("utctime_not_ascii", read_time, b"\x17\x0d\xff61201013015Z"),
    ("generalized_with_fraction", read_time, b"\x18\x1120261201013015.5Z"),
    ("generalized_two_digit_year", read_time, b"\x18\x0d261201013015Z"),
    ("time_wrong_tag", read_time, b"\x04\x00"),
    ("utf8_invalid", read_string, b"\x0c\x02\xc3\x28"),
    ("printable_with_at", read_string, b"\x13\x01@"),
    ("string_wrong_tag", read_string, b"\x04\x01a"),
    ("octet_string_wrong_tag", read_octet_string, b"\x05\x00"),
]


@pytest.mark.parametrize(
    "reader, data", [(r, d) for _, r, d in BAD_CONTENT], ids=[n for n, _, _ in BAD_CONTENT]
)
def test_readers_refuse_content_that_is_not_der(reader, data):
    # The check may sit in decode() or in the reader: both are fine.
    with pytest.raises(DerError):
        reader(decode(data))


# ============================================================ error contract


def _all_errors():
    errors = []
    for data in MALFORMED.values():
        try:
            decode(data)
        except DerError as exc:
            errors.append(exc)
    for _, reader, data in BAD_CONTENT:
        try:
            reader(decode(data))
        except DerError as exc:
            errors.append(exc)
    return errors


def test_der_error_is_a_crypto_error():
    assert issubclass(DerError, CryptoError)


def test_every_der_error_has_the_same_generic_message():
    errors = _all_errors()
    assert len(errors) == len(MALFORMED) + len(BAD_CONTENT)
    assert len({str(e) for e in errors}) == 1


def test_der_errors_are_raised_outside_except_blocks():
    # No library error (ValueError from strptime, UnicodeDecodeError, ...)
    # stays reachable through __context__ or __cause__.
    for exc in _all_errors():
        assert exc.__context__ is None, repr(exc)
        assert exc.__cause__ is None, repr(exc)


def _sample_structure():
    return encode_sequence(
        encode_oid("1.2.840.113549.1.7.2"),
        encode_explicit(
            0,
            encode_sequence(
                encode_integer(1),
                encode_set_of(encode_sequence(encode_oid("2.16.840.1.101.3.4.2.1"), encode_null())),
                encode_sequence(encode_oid("1.2.840.113549.1.7.1")),
                encode_implicit(0, encode_set_of(encode_octet_string(b"cert" * 40))),
                encode_set_of(
                    encode_sequence(
                        encode_integer(1),
                        encode_utc_time(MOMENT),
                        encode_utf8_string("alice"),
                        encode_bit_string(b"\x00" * 64),
                        encode_boolean(True),
                    )
                ),
            ),
        ),
    )


def _decode_or_der_error(data):
    try:
        decode(data)
    except DerError:
        pass


def test_decoder_only_raises_der_error_for_truncated_input():
    data = _sample_structure()
    for end in range(len(data)):
        _decode_or_der_error(data[:end])


def test_decoder_only_raises_der_error_for_mutated_input():
    data = _sample_structure()
    rng = random.Random(20261201)
    for _ in range(3000):
        mutated = bytearray(data)
        for _ in range(rng.randint(1, 4)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        _decode_or_der_error(bytes(mutated))


def test_decoder_only_raises_der_error_for_random_bytes():
    rng = random.Random(7)
    for _ in range(3000):
        _decode_or_der_error(bytes(rng.randrange(256) for _ in range(rng.randint(0, 64))))


# ================================================================== openssl


@needs_openssl
def test_openssl_asn1parse_reads_the_encoding(tmp_path):
    path = tmp_path / "sample.der"
    path.write_bytes(_sample_structure())
    result = subprocess.run(
        [OPENSSL, "asn1parse", "-inform", "DER", "-in", str(path)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "pkcs7-signedData" in result.stdout
    assert "sha256" in result.stdout
    assert "UTCTIME" in result.stdout
