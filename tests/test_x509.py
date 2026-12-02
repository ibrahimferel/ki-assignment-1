"""Tests for ``app/crypto/x509.py`` (Member 2, Task 4: self-signed X.509).

What is checked
---------------
* ``cryptography`` reads the certificate and its signature verifies;
* the fields agreed in K5: v3, random positive 16-byte serial, issuer equal to
  subject (``CN=<username>, O=MedVault``, UTF8String), 5 years of validity,
  sha256WithRSAEncryption, BasicConstraints CA:FALSE, KeyUsage critical with
  digitalSignature and contentCommitment, SubjectKeyIdentifier;
* UTCTime up to 2049 and GeneralizedTime after it; times are UTC;
* the common name is limited in length and refuses control characters;
* ``encode_spki`` and ``spki_to_pem`` give what ``cryptography`` gives;
* ``parse_certificate`` reads our certificates and certificates made by
  ``cryptography`` (independent producer), and refuses truncated, extended,
  2048-bit and non-SHA-256 certificates; a changed certificate fails
  ``self_signature_ok``; fuzzed input only ever raises ``CryptoError``;
* ``openssl x509 -text`` reads the certificate (skipped without OpenSSL).

Run: ``python -m pytest tests/test_x509.py -q``
"""

import hashlib
import os
import random
import shutil
import subprocess
from datetime import datetime, timedelta, timezone

import pytest
from Crypto.PublicKey import RSA
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtensionOID, NameOID, SignatureAlgorithmOID

from app.crypto import asymmetric
from app.crypto.der import decode
from app.crypto.errors import CryptoError
from app.crypto.rsa_sign import RsaPrivateNumbers, RsaPublicNumbers
from app.crypto.x509 import (
    MAX_CN_LENGTH,
    ParsedCertificate,
    build_self_signed,
    encode_name,
    encode_spki,
    key_sha256,
    parse_certificate,
    self_signature_ok,
    spki_to_pem,
    validate_common_name,
)

UTC = timezone.utc
WIB = timezone(timedelta(hours=7))
NOW = datetime(2026, 12, 1, 1, 30, 15, 500000, tzinfo=UTC)
NOW_NAIVE_UTC = datetime(2026, 12, 1, 1, 30, 15)
BAD_NAME_ERRORS = (ValueError, CryptoError, TypeError)


def _utc_naive(dt):
    if dt.tzinfo is None:
        return dt
    return dt.astimezone(UTC).replace(tzinfo=None)


def _find_openssl():
    """Path of an OpenSSL binary that has the ``cms`` command, or None."""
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
            result = subprocess.run([path, "cms", "-help"], capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0:
            return path
    return None


OPENSSL = _find_openssl()
needs_openssl = pytest.mark.skipif(
    OPENSSL is None, reason="OpenSSL with the cms command not found (set OPENSSL_BIN)"
)


@pytest.fixture()
def pool_key():
    return asymmetric._generate_rsa_key()


@pytest.fixture()
def private(pool_key):
    return RsaPrivateNumbers(n=pool_key.n, e=pool_key.e, d=pool_key.d)


@pytest.fixture()
def reference_key(pool_key):
    return serialization.load_pem_private_key(pool_key.export_key(format="PEM"), password=None)


@pytest.fixture()
def cert_der(private):
    return build_self_signed(private, "alice", NOW)


@pytest.fixture()
def cert(cert_der):
    return cx509.load_der_x509_certificate(cert_der)


def _reference_certificate(key, common_name="bob", algorithm=None):
    """A self-signed certificate written by ``cryptography`` (test only)."""
    name = cx509.Name(
        [
            cx509.NameAttribute(NameOID.ORGANIZATION_NAME, "MedVault"),
            cx509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    return (
        cx509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(datetime(2026, 1, 1))
        .not_valid_after(datetime(2031, 1, 1))
        .add_extension(cx509.BasicConstraints(ca=False, path_length=None), critical=False)
        .sign(key, algorithm or hashes.SHA256())
    )


def _der(certificate):
    return certificate.public_bytes(serialization.Encoding.DER)


# ============================================================ build: fields


def test_cryptography_reads_the_certificate_and_the_signature_verifies(cert):
    cert.public_key().verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        cert.signature_hash_algorithm,
    )


def test_version_and_signature_algorithm(cert):
    assert cert.version == cx509.Version.v3
    assert cert.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA256


def test_issuer_equals_subject_with_cn_and_o(cert):
    assert cert.issuer == cert.subject
    assert [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)] == ["alice"]
    assert [a.value for a in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)] == [
        "MedVault"
    ]


def test_common_name_is_a_utf8string(cert_der):
    assert b"\x0c\x05alice" in cert_der
    assert b"\x13\x05alice" not in cert_der


def test_public_key_is_the_signing_key(cert, private):
    numbers = cert.public_key().public_numbers()
    assert (numbers.n, numbers.e) == (private.n, private.e)


def test_serial_is_positive_random_and_16_bytes(cert, cert_der, private):
    assert cert.serial_number > 0
    tbs = decode(cert_der).children[0]
    serial_node = tbs.children[1]
    assert serial_node.tag == 0x02
    assert len(serial_node.content) == 16
    assert serial_node.content[0] & 0x80 == 0
    other = cx509.load_der_x509_certificate(build_self_signed(private, "alice", NOW))
    assert other.serial_number != cert.serial_number


def test_validity_is_five_years_from_now_in_utc(cert):
    assert cert.not_valid_before == NOW_NAIVE_UTC
    assert cert.not_valid_after == datetime(2031, 12, 1, 1, 30, 15)


def test_an_aware_time_in_another_zone_is_converted_to_utc(private):
    same_moment = datetime(2026, 12, 1, 8, 30, 15, tzinfo=WIB)
    cert = cx509.load_der_x509_certificate(build_self_signed(private, "alice", same_moment))
    assert cert.not_valid_before == NOW_NAIVE_UTC


def test_dates_after_2049_use_generalizedtime(private):
    der = build_self_signed(private, "alice", datetime(2046, 1, 1, tzinfo=UTC))
    assert b"\x17\x0d460101000000Z" in der  # notBefore: UTCTime
    assert b"\x18\x0f20510101000000Z" in der  # notAfter: GeneralizedTime
    assert cx509.load_der_x509_certificate(der).not_valid_after.year == 2051


def test_a_leap_day_does_not_crash(private):
    der = build_self_signed(private, "alice", datetime(2028, 2, 29, 12, 0, tzinfo=UTC))
    after = cx509.load_der_x509_certificate(der).not_valid_after
    assert after.year == 2033 and (after.month, after.day) in {(2, 28), (3, 1)}


# ======================================================== build: extensions


def test_basic_constraints_is_ca_false_encoded_as_empty_sequence(cert, cert_der):
    value = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    assert value.ca is False
    # DER leaves out a DEFAULT value, so CA:FALSE is "30 00", never "01 01 00".
    non_critical = bytes.fromhex("0603551d13" "04023000")
    critical = bytes.fromhex("0603551d13" "0101ff" "04023000")
    assert non_critical in cert_der or critical in cert_der


def test_key_usage_is_critical_with_signature_and_content_commitment(cert, cert_der):
    extension = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
    assert extension.critical is True
    usage = extension.value
    assert usage.digital_signature is True
    assert usage.content_commitment is True
    assert usage.key_encipherment is False
    assert usage.key_cert_sign is False
    assert bytes.fromhex("0603551d0f" "0101ff" "0404" "030206c0") in cert_der


def test_subject_key_identifier_is_present(cert):
    value = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
    assert len(value.digest) >= 8


@needs_openssl
def test_openssl_reads_the_certificate(cert_der, tmp_path):
    path = tmp_path / "cert.der"
    path.write_bytes(cert_der)
    result = subprocess.run(
        [OPENSSL, "x509", "-inform", "DER", "-in", str(path), "-noout", "-text"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "CA:FALSE" in result.stdout
    assert "Digital Signature" in result.stdout


# ============================================================ common name


@pytest.mark.parametrize("name", ["alice", "dr.siti_aminah", "Zénsé", "a", "x" * MAX_CN_LENGTH])
def test_valid_common_names(name):
    assert validate_common_name(name) == name


@pytest.mark.parametrize(
    "name",
    ["", "x" * (MAX_CN_LENGTH + 1), "alice\n", "al\x00ice", "\x1b[31mred", "tab\there", "del\x7f"],
)
def test_invalid_common_names_are_refused(name, private):
    with pytest.raises(BAD_NAME_ERRORS):
        validate_common_name(name)
    with pytest.raises(BAD_NAME_ERRORS):
        build_self_signed(private, name, NOW)


@pytest.mark.parametrize("name", [None, b"alice", 42])
def test_a_common_name_that_is_not_a_string_is_refused(name):
    with pytest.raises(BAD_NAME_ERRORS):
        validate_common_name(name)


def test_max_common_name_length_is_64():
    assert MAX_CN_LENGTH == 64  # ub-common-name in RFC 5280


# ======================================================= name, SPKI and PEM


def test_encode_name_matches_cryptography():
    expected = cx509.Name([
        cx509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
        cx509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Jawa Timur"),
        cx509.NameAttribute(NameOID.LOCALITY_NAME, "Surabaya"),
        cx509.NameAttribute(NameOID.ORGANIZATION_NAME, "MedVault"),
        cx509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Digital Signature"),
        cx509.NameAttribute(NameOID.COMMON_NAME, "alice"),
    ]).public_bytes()
    assert encode_name("alice") == expected


def test_encode_spki_matches_cryptography(pool_key, reference_key):
    expected = reference_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert encode_spki(RsaPublicNumbers(n=pool_key.n, e=pool_key.e)) == expected


def test_spki_to_pem_is_standard_pem(pool_key, reference_key):
    spki = encode_spki(RsaPublicNumbers(n=pool_key.n, e=pool_key.e))
    pem = spki_to_pem(spki)
    lines = pem.strip().split(b"\n")
    assert lines[0] == b"-----BEGIN PUBLIC KEY-----"
    assert lines[-1] == b"-----END PUBLIC KEY-----"
    assert all(len(line) <= 64 for line in lines[1:-1])
    loaded = serialization.load_pem_public_key(pem)
    assert loaded.public_numbers() == reference_key.public_key().public_numbers()
    assert RSA.import_key(pem).n == pool_key.n


def test_key_sha256_is_the_lowercase_hex_sha256_of_the_spki(pool_key):
    spki = encode_spki(RsaPublicNumbers(n=pool_key.n, e=pool_key.e))
    fingerprint = key_sha256(spki)
    assert fingerprint == hashlib.sha256(spki).hexdigest()
    assert len(fingerprint) == 64 and fingerprint == fingerprint.lower()


# ============================================================ parse


def test_parse_our_certificate(cert_der, cert, reference_key):
    parsed = parse_certificate(cert_der)
    assert isinstance(parsed, ParsedCertificate)
    assert parsed.raw == cert_der
    assert parsed.tbs_raw == cert.tbs_certificate_bytes
    assert parsed.serial == cert.serial_number
    assert parsed.issuer_raw == cert.issuer.public_bytes()
    assert parsed.common_name == "alice"
    assert _utc_naive(parsed.not_before) == cert.not_valid_before
    assert _utc_naive(parsed.not_after) == cert.not_valid_after
    assert parsed.spki_raw == reference_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    numbers = reference_key.public_key().public_numbers()
    assert (parsed.public_key.n, parsed.public_key.e) == (numbers.n, numbers.e)
    assert parsed.signature == cert.signature
    assert self_signature_ok(parsed) is True


def test_parse_a_certificate_made_by_cryptography(reference_key):
    reference = _reference_certificate(reference_key, "bob")
    parsed = parse_certificate(_der(reference))
    assert parsed.common_name == "bob"
    assert parsed.serial == reference.serial_number
    assert _utc_naive(parsed.not_before) == datetime(2026, 1, 1)
    assert self_signature_ok(parsed) is True


def test_a_changed_name_breaks_the_self_signature(cert_der):
    changed = cert_der.replace(b"\x0c\x05alice", b"\x0c\x05alicf", 1)
    assert changed != cert_der
    assert self_signature_ok(parse_certificate(changed)) is False


def test_a_changed_signature_breaks_the_self_signature(cert_der):
    changed = cert_der[:-1] + bytes([cert_der[-1] ^ 0x01])
    assert self_signature_ok(parse_certificate(changed)) is False


def test_a_certificate_signed_by_another_key_fails_the_self_signature(cert_der):
    other = asymmetric._generate_rsa_key()  # second pool key
    other_der = build_self_signed(RsaPrivateNumbers(n=other.n, e=other.e, d=other.d), "alice", NOW)
    # Take the TBS of the first certificate with the signature of the second.
    first, second = decode(cert_der), decode(other_der)
    body = first.children[0].raw + first.children[1].raw + second.children[2].raw
    mixed = b"\x30\x82" + len(body).to_bytes(2, "big") + body
    assert self_signature_ok(parse_certificate(mixed)) is False


@pytest.mark.parametrize("cut", [1, 10, 100, 500])
def test_parse_refuses_a_truncated_certificate(cert_der, cut):
    with pytest.raises(CryptoError):
        parse_certificate(cert_der[:-cut])


def test_parse_refuses_trailing_bytes(cert_der):
    with pytest.raises(CryptoError):
        parse_certificate(cert_der + b"\x00")


def test_parse_refuses_a_2048_bit_key():
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(CryptoError):
        parse_certificate(_der(_reference_certificate(small)))


def test_parse_refuses_a_signature_algorithm_other_than_sha256_with_rsa(reference_key):
    with pytest.raises(CryptoError):
        parse_certificate(_der(_reference_certificate(reference_key, algorithm=hashes.SHA512())))


@pytest.mark.parametrize("data", [b"", b"not a certificate", b"\x30\x00", b"\x05\x00"])
def test_parse_refuses_input_that_is_not_a_certificate(data):
    with pytest.raises(CryptoError):
        parse_certificate(data)


def test_parse_only_raises_crypto_error_on_fuzzed_input(cert_der):
    rng = random.Random(42)
    inputs = [cert_der[:end] for end in range(0, len(cert_der), 7)]
    for _ in range(400):
        mutated = bytearray(cert_der)
        for _ in range(rng.randint(1, 3)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        inputs.append(bytes(mutated))
    for data in inputs:
        try:
            parsed = parse_certificate(data)
        except CryptoError:
            continue
        self_signature_ok(parsed)  # may be True or False, must not raise
