"""Tests for Contract 1 (``app/crypto/signing.py``) and the crypto layer as a
whole (Member 2, Tasks 6 to 9).

What is checked
---------------
* Contract 1 is exactly what ``docs/signing-design.md`` says: the seven names
  are exported from ``app.crypto`` (next to the Assignment 2 names), the
  parameter names, the fields of the two frozen dataclasses, the six reason
  codes, and ``SigningKeyOpenError`` as a subclass of ``CryptoError``;
* K4: the five application files import no forbidden library, and they parse
  as Python 3.9 (no ``X | Y`` in annotations, no ``match``);
* ``create_signing_identity``: the key comes from
  ``asymmetric._generate_rsa_key()`` (so the test key pool works), the private
  key is PKCS#8 with scrypt N=2^14, r=8, p=1 and AES-256-CBC under the NFKC +
  UTF-8 password, the certificate holds the same public key;
* ``sign_digest_cms``: round trip, UTC signing time, ``SigningKeyOpenError``
  only for a key that does not open (same message as the Assignment 2 unlock,
  no ``__context__``, no password in the text), other failures are a plain
  ``CryptoError``, the result is checked before it is returned, nothing
  secret is logged;
* ``verify_digest_cms`` never raises on bad input and only ``ok`` is valid;
* Task 9: the CMS tamper matrix, one case per row, each with the exact reason
  code (run with ``-s`` to print the table for the report);
* cross tests with OpenSSL in both directions (skipped without OpenSSL);
* a small benchmark (``-s`` prints it; ``python tests/test_signing_crypto.py``
  runs the full one with real key generation).

Decisions that these tests assume and that the team should confirm (see the
comments marked DECISION): ``sha256WithRSAEncryption`` is accepted as the
signature algorithm next to ``rsaEncryption`` (team plan, Task 6); a broken
certificate self-signature gives ``bad_signature``; ``certificate_der`` and
``signing_time`` are only filled in when the reason is ``ok``.

Run: ``python -m pytest tests/test_signing_crypto.py -q``
"""

import ast
import base64
import dataclasses
import hashlib
import inspect
import logging
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

if __name__ == "__main__":  # allow "python tests/test_signing_crypto.py"
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from Crypto.PublicKey import RSA
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import app.crypto as crypto_package
from app.crypto import asymmetric
from app.crypto import signing as signing_module
from app.crypto.der import decode, read_integer, read_oid
from app.crypto.errors import CryptoError
from app.crypto.rsa_sign import RsaPrivateNumbers, rsa_sign
from app.crypto.signing import (
    CertificateInfo,
    SignatureCheck,
    SigningKeyOpenError,
    certificate_info,
    create_signing_identity,
    sign_digest_cms,
    verify_digest_cms,
)

ROOT = Path(__file__).resolve().parent.parent
CRYPTO_DIR = ROOT / "app" / "crypto"

UTC = timezone.utc
WIB = timezone(timedelta(hours=7))
PASSWORD = "Correct-Horse-Battery-9"
WRONG_PASSWORD = "Wrong-Horse-Battery-9"
DATA = b"%PDF-1.7 the bytes covered by /ByteRange"
DIGEST = hashlib.sha256(DATA).digest()
SIGNING_TIME = datetime(2026, 12, 1, 1, 30, 15, tzinfo=UTC)
SIGNING_TIME_UTC = datetime(2026, 12, 1, 1, 30, 15)
REASONS = {"ok", "bad_format", "digest_mismatch", "bad_signature", "unsupported_algorithm", "no_certificate"}


def _utc_naive(dt):
    if dt is None or dt.tzinfo is None:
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


def _private_numbers(encrypted_private_pem, password=PASSWORD):
    key = RSA.import_key(encrypted_private_pem, passphrase=password.encode("utf-8"))
    return RsaPrivateNumbers(n=key.n, e=key.e, d=key.d)


def _spki_der(certificate_der):
    certificate = cx509.load_der_x509_certificate(certificate_der)
    return certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


# ================================================================ contract 1


CONTRACT_NAMES = [
    "CertificateInfo",
    "SignatureCheck",
    "SigningKeyOpenError",
    "certificate_info",
    "create_signing_identity",
    "sign_digest_cms",
    "verify_digest_cms",
]


@pytest.mark.parametrize("name", CONTRACT_NAMES)
def test_contract_names_are_exported_from_app_crypto(name):
    assert getattr(crypto_package, name) is getattr(signing_module, name)
    assert name in crypto_package.__all__


@pytest.mark.parametrize(
    "name", ["CryptoError", "generate_user_keypair", "decrypt_with_password", "encrypt_all"]
)
def test_assignment_2_exports_are_still_there(name):
    assert name in crypto_package.__all__
    assert hasattr(crypto_package, name)


@pytest.mark.parametrize(
    "function, parameters",
    [
        (create_signing_identity, ["password", "common_name"]),
        (
            sign_digest_cms,
            ["digest", "encrypted_private_pem", "certificate_der", "password", "signing_time"],
        ),
        (verify_digest_cms, ["cms_der", "digest"]),
        (certificate_info, ["certificate_der"]),
    ],
)
def test_contract_parameter_names(function, parameters):
    assert list(inspect.signature(function).parameters) == parameters


def test_signature_check_fields_and_frozen():
    assert [f.name for f in dataclasses.fields(SignatureCheck)] == [
        "valid", "reason", "certificate_der", "signing_time",
    ]
    check = SignatureCheck(valid=False, reason="bad_format", certificate_der=None, signing_time=None)
    with pytest.raises(dataclasses.FrozenInstanceError):
        check.valid = True


def test_certificate_info_fields_and_frozen():
    assert [f.name for f in dataclasses.fields(CertificateInfo)] == [
        "common_name", "not_before", "not_after", "public_key_pem", "key_sha256",
    ]
    info = CertificateInfo("a", datetime(2026, 1, 1), datetime(2031, 1, 1), b"pem", "0" * 64)
    with pytest.raises(dataclasses.FrozenInstanceError):
        info.common_name = "b"


def test_signing_key_open_error_is_a_crypto_error():
    assert issubclass(SigningKeyOpenError, CryptoError)


# ======================================================================= K4

APPLICATION_FILES = ["der.py", "rsa_sign.py", "x509.py", "cms.py", "signing.py"]
FORBIDDEN_MODULES = (
    "cryptography", "Crypto.Signature", "pyhanko", "endesive", "asn1crypto", "pyasn1",
    "OpenSSL", "subprocess",
)
FORBIDDEN_NAMES = {"pkcs1_15", "PKCS1_v1_5", "CertificateBuilder", "pkcs7"}


def _tree(name):
    return ast.parse((CRYPTO_DIR / name).read_text(encoding="utf-8"), filename=name)


@pytest.mark.parametrize("name", APPLICATION_FILES)
def test_k4_no_forbidden_library_in_application_code(name):
    imported, used = set(), set()
    for node in ast.walk(_tree(name)):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
            imported.update(node.module + "." + alias.name for alias in node.names)
            used.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute):
            used.add(node.attr)
    bad = sorted(
        m for m in imported if any(m == f or m.startswith(f + ".") for f in FORBIDDEN_MODULES)
    )
    assert bad == [], "forbidden by K4: %s" % bad
    assert sorted(used & FORBIDDEN_NAMES) == []


@pytest.mark.parametrize("name", APPLICATION_FILES)
def test_application_files_are_python_3_9(name):
    source = (CRYPTO_DIR / name).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=name, feature_version=(3, 9))
    future_annotations = any(
        isinstance(n, ast.ImportFrom) and n.module == "__future__"
        and any(a.name == "annotations" for a in n.names)
        for n in tree.body
    )
    annotations = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_args = node.args.args + node.args.kwonlyargs + node.args.posonlyargs
            annotations += [a.annotation for a in all_args if a.annotation is not None]
            if node.returns is not None:
                annotations.append(node.returns)
        elif isinstance(node, ast.AnnAssign):
            annotations.append(node.annotation)
    union = [
        a for a in annotations
        if any(isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitOr) for n in ast.walk(a))
    ]
    assert future_annotations or not union, "use Optional[...] instead of X | None on Python 3.9"


# ================================================================ fixtures


@pytest.fixture()
def identity():
    """(public_pem, encrypted_private_pem, certificate_der) of alice (pool key 1)."""
    return create_signing_identity(PASSWORD, "alice")


@pytest.fixture()
def other_identity(identity):
    """bob, made after alice in the same test, so it gets pool key 2."""
    return create_signing_identity("Bob-Battery-Horse-7", "bob")


@pytest.fixture()
def signed(identity):
    public_pem, encrypted, certificate = identity
    return sign_digest_cms(DIGEST, encrypted, certificate, PASSWORD, SIGNING_TIME)


# =================================================== create_signing_identity


def test_identity_is_three_byte_strings(identity):
    public_pem, encrypted, certificate = identity
    assert all(isinstance(v, bytes) for v in identity)
    assert public_pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    assert encrypted.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert certificate[0] == 0x30


def test_identity_key_comes_from_the_module_attribute(monkeypatch):
    calls = []
    current = asymmetric._generate_rsa_key  # the pool, patched by conftest

    def counting():
        calls.append(1)
        return current()

    monkeypatch.setattr(asymmetric, "_generate_rsa_key", counting)
    create_signing_identity(PASSWORD, "alice")
    assert calls == [1], "call asymmetric._generate_rsa_key(), not an imported name"


def test_certificate_holds_the_identity_key(identity):
    public_pem, encrypted, certificate = identity
    reference = cx509.load_der_x509_certificate(certificate)
    assert serialization.load_pem_public_key(public_pem).public_numbers() == (
        reference.public_key().public_numbers()
    )
    assert _private_numbers(encrypted).n == reference.public_key().public_numbers().n
    assert [a.value for a in reference.subject.get_attributes_for_oid(NameOID.COMMON_NAME)] == ["alice"]


def test_private_key_opens_with_cryptography_and_the_utf8_password(identity):
    _, encrypted, certificate = identity
    key = serialization.load_pem_private_key(encrypted, password=PASSWORD.encode("utf-8"))
    assert key.public_key().public_numbers() == (
        cx509.load_der_x509_certificate(certificate).public_key().public_numbers()
    )
    with pytest.raises(ValueError):
        serialization.load_pem_private_key(encrypted, password=WRONG_PASSWORD.encode("utf-8"))


def test_private_key_uses_the_assignment_2_scrypt_parameters(identity):
    _, encrypted, _ = identity
    body = b"".join(encrypted.strip().split(b"\n")[1:-1])
    algorithm = decode(base64.b64decode(body)).children[0]
    assert read_oid(algorithm.children[0]) == "1.2.840.113549.1.5.13"  # PBES2
    kdf, cipher = algorithm.children[1].children
    assert read_oid(kdf.children[0]) == "1.3.6.1.4.1.11591.4.11"  # scrypt
    salt, cost, block_size, parallelization = kdf.children[1].children[:4]
    assert len(salt.content) == 16
    assert (read_integer(cost), read_integer(block_size), read_integer(parallelization)) == (
        2 ** 14, 8, 1,
    )
    assert read_oid(cipher.children[0]) == "2.16.840.1.101.3.4.1.42"  # AES-256-CBC


def test_password_is_normalized_with_nfkc():
    # U+FB01 (the "fi" ligature) and "fi" are the same password after NFKC.
    _, encrypted, certificate = create_signing_identity("\ufb01le-Battery-Horse-9", "alice")
    cms = sign_digest_cms(DIGEST, encrypted, certificate, "file-Battery-Horse-9", SIGNING_TIME)
    assert verify_digest_cms(cms, DIGEST).valid is True


def test_two_identities_have_different_keys_and_certificates(identity, other_identity):
    assert identity[0] != other_identity[0]
    assert identity[2] != other_identity[2]


def test_identity_with_a_real_new_key(real_keygen):
    """One identity made with real RSA-3072 generation (slow, about 1-4 s)."""
    public_pem, encrypted, certificate = create_signing_identity(PASSWORD, "alice")
    cms = sign_digest_cms(DIGEST, encrypted, certificate, PASSWORD, SIGNING_TIME)
    assert verify_digest_cms(cms, DIGEST).valid is True


@pytest.mark.parametrize("password", ["", None, b"bytes-password", "x" * 1025])
def test_identity_refuses_an_unusable_password(password):
    with pytest.raises(CryptoError):
        create_signing_identity(password, "alice")


@pytest.mark.parametrize("name", ["", "x" * 65, "alice\n", "al\x00ice"])
def test_identity_refuses_a_bad_common_name(name):
    with pytest.raises((ValueError, CryptoError)):
        create_signing_identity(PASSWORD, name)


# ========================================================= certificate_info


def test_certificate_info_fields(identity):
    public_pem, _, certificate = identity
    info = certificate_info(certificate)
    assert isinstance(info, CertificateInfo)
    assert info.common_name == "alice"
    assert info.public_key_pem == public_pem
    before, after = _utc_naive(info.not_before), _utc_naive(info.not_after)
    assert after.year - before.year == 5
    assert abs((datetime.now(UTC).replace(tzinfo=None) - before).total_seconds()) < 300


def test_key_sha256_is_the_sha256_of_the_spki(identity):
    public_pem, _, certificate = identity
    info = certificate_info(certificate)
    assert info.key_sha256 == hashlib.sha256(_spki_der(certificate)).hexdigest()
    from_pem = serialization.load_pem_public_key(public_pem).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert info.key_sha256 == hashlib.sha256(from_pem).hexdigest()
    assert len(info.key_sha256) == 64 and info.key_sha256 == info.key_sha256.lower()


def test_certificate_info_reads_a_self_signed_certificate_from_elsewhere():
    """Member 3 calls certificate_info on the certificate of a PDF signed outside."""
    key = asymmetric._generate_rsa_key()
    reference = serialization.load_pem_private_key(key.export_key(format="PEM"), password=None)
    name = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "outside")])
    certificate = (
        cx509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(reference.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(datetime(2026, 1, 1)).not_valid_after(datetime(2031, 1, 1))
        .sign(reference, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    info = certificate_info(certificate)
    assert info.common_name == "outside"
    assert info.key_sha256 == hashlib.sha256(_spki_der(certificate)).hexdigest()


def test_certificate_info_refuses_bad_certificates_with_one_message(identity):
    certificate = identity[2]
    broken_signature = certificate[:-1] + bytes([certificate[-1] ^ 1])
    messages = set()
    for data in (b"", b"garbage", certificate[:-5], certificate + b"\x00", broken_signature):
        with pytest.raises(CryptoError) as info:
            certificate_info(data)
        messages.add(str(info.value))
    assert len(messages) == 1


# ========================================================== sign_digest_cms


def test_sign_and_verify_round_trip(identity, signed):
    check = verify_digest_cms(signed, DIGEST)
    assert check == SignatureCheck(
        valid=True, reason="ok", certificate_der=identity[2], signing_time=check.signing_time
    )
    assert _utc_naive(check.signing_time) == SIGNING_TIME_UTC


def test_signing_time_in_another_zone_is_stored_as_utc(identity):
    _, encrypted, certificate = identity
    local = datetime(2026, 12, 1, 8, 30, 15, tzinfo=WIB)
    check = verify_digest_cms(
        sign_digest_cms(DIGEST, encrypted, certificate, PASSWORD, local), DIGEST
    )
    assert _utc_naive(check.signing_time) == SIGNING_TIME_UTC


def test_cms_size(signed):
    print(f"\nsign_digest_cms output: {len(signed)} bytes (placeholder of Member 3: 8192)")
    assert len(signed) < 8192


def test_wrong_password_raises_signing_key_open_error(identity):
    _, encrypted, certificate = identity
    messages = set()
    for password in (WRONG_PASSWORD, "another-wrong-one", "", PASSWORD + " "):
        with pytest.raises(SigningKeyOpenError) as info:
            sign_digest_cms(DIGEST, encrypted, certificate, password, SIGNING_TIME)
        error = info.value
        messages.add(str(error))
        assert error.__context__ is None and error.__cause__ is None
        if password:
            assert password not in str(error) and password not in repr(error)
    # One fixed message, the same one as the Assignment 2 unlock.
    assert messages == {asymmetric._OAEP_DECRYPT_FAILED}


def test_a_certificate_of_another_key_is_not_a_password_error(identity, other_identity):
    _, encrypted, _ = identity
    with pytest.raises(CryptoError) as info:
        sign_digest_cms(DIGEST, encrypted, other_identity[2], PASSWORD, SIGNING_TIME)
    assert not isinstance(info.value, SigningKeyOpenError)


@pytest.mark.parametrize("certificate", [b"", b"not a certificate", b"\x30\x00"])
def test_a_broken_certificate_is_not_a_password_error(identity, certificate):
    _, encrypted, _ = identity
    with pytest.raises(CryptoError) as info:
        sign_digest_cms(DIGEST, encrypted, certificate, PASSWORD, SIGNING_TIME)
    assert not isinstance(info.value, SigningKeyOpenError)


@pytest.mark.parametrize("digest", [b"", b"\x00" * 31, b"\x00" * 33])
def test_a_bad_digest_is_not_a_password_error(identity, digest):
    _, encrypted, certificate = identity
    with pytest.raises(Exception) as info:
        sign_digest_cms(digest, encrypted, certificate, PASSWORD, SIGNING_TIME)
    assert not isinstance(info.value, SigningKeyOpenError)


def test_sign_checks_its_own_result(identity, monkeypatch):
    _, encrypted, certificate = identity
    failing = SignatureCheck(valid=False, reason="bad_signature", certificate_der=None, signing_time=None)
    monkeypatch.setattr(signing_module, "verify_digest_cms", lambda *args: failing)
    with pytest.raises(CryptoError) as info:
        sign_digest_cms(DIGEST, encrypted, certificate, PASSWORD, SIGNING_TIME)
    assert not isinstance(info.value, SigningKeyOpenError)


def test_nothing_secret_is_logged(identity, caplog):
    _, encrypted, certificate = identity
    with caplog.at_level(logging.DEBUG):
        sign_digest_cms(DIGEST, encrypted, certificate, PASSWORD, SIGNING_TIME)
        with pytest.raises(SigningKeyOpenError):
            sign_digest_cms(DIGEST, encrypted, certificate, WRONG_PASSWORD, SIGNING_TIME)
        create_signing_identity(PASSWORD, "carol")
    assert PASSWORD not in caplog.text
    assert WRONG_PASSWORD not in caplog.text
    assert "PRIVATE KEY" not in caplog.text


# ======================================================== verify_digest_cms


def test_only_ok_is_valid(signed):
    good = verify_digest_cms(signed, DIGEST)
    bad = verify_digest_cms(signed, hashlib.sha256(b"x").digest())
    assert (good.valid, good.reason) == (True, "ok")
    assert (bad.valid, bad.reason) == (False, "digest_mismatch")


def test_a_failed_check_carries_no_certificate_or_time(signed):
    # DECISION (proposal to Member 1 and 3): only an "ok" result names a
    # certificate and a time, so the UI never shows an unproven signer.
    bad = verify_digest_cms(signed, hashlib.sha256(b"x").digest())
    assert bad.certificate_der is None and bad.signing_time is None


def test_verify_never_raises_on_damaged_input(signed):
    rng = random.Random(1201)
    inputs = [signed[:end] for end in range(0, len(signed), 13)]
    inputs += [bytes(rng.randrange(256) for _ in range(rng.randint(0, 300))) for _ in range(200)]
    for _ in range(400):
        mutated = bytearray(signed)
        for _ in range(rng.randint(1, 3)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        inputs.append(bytes(mutated))
    for data in inputs:
        check = verify_digest_cms(data, DIGEST)
        assert isinstance(check, SignatureCheck)
        assert check.reason in REASONS
        assert check.valid is (check.reason == "ok")


# ===================================================== Task 9: tamper matrix
#
# Each case changes one thing in a valid CMS (or the digest given to
# verify_digest_cms) and names the exact reason code it must give. The CMS is
# rebuilt with the small DER helpers below, so a case changes only what it
# says. Run with -s to print the table for docs/signing-crypto.md.

OID_SIGNED_DATA_TLV = bytes.fromhex("06092a864886f70d010702")
OID_DATA_TLV = bytes.fromhex("06092a864886f70d010701")
OID_SHA256_TLV = bytes.fromhex("0609608648016503040201")
OID_SHA512_TLV = bytes.fromhex("0609608648016503040203")
OID_SHA1_TLV = bytes.fromhex("06052b0e03021a")
OID_RSASSA_PSS_TLV = bytes.fromhex("06092a864886f70d01010a")
OID_MD5_WITH_RSA_TLV = bytes.fromhex("06092a864886f70d010104")
OID_SHA256_WITH_RSA_TLV = bytes.fromhex("06092a864886f70d01010b")
ATTR_CONTENT_TYPE = bytes.fromhex("2a864886f70d010903")
ATTR_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")
ATTR_SIGNING_TIME = bytes.fromhex("2a864886f70d010905")
NULL = b"\x05\x00"


def _tlv(tag, content):
    size = len(content)
    if size < 0x80:
        length = bytes([size])
    else:
        raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def _seq(*parts):
    return _tlv(0x30, b"".join(parts))


def _int(value):
    return _tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def _signed_data_fields(cms):
    return [n.raw for n in decode(cms).children[1].children[0].children]


def _signer_fields(cms):
    return [n.raw for n in decode(cms).children[1].children[0].children[-1].children[0].children]


def _attributes(cms):
    return [n.raw for n in decode(cms).children[1].children[0].children[-1].children[0].children[3].children]


def _assemble(signed_data_fields):
    return _seq(OID_SIGNED_DATA_TLV, _tlv(0xA0, _seq(*signed_data_fields)))


def _with_signed_data_field(cms, index, value):
    fields = _signed_data_fields(cms)
    fields[index] = value
    return _assemble(fields)


def _with_signer(cms, signer_fields):
    fields = _signed_data_fields(cms)
    fields[-1] = _tlv(0x31, _seq(*signer_fields))
    return _assemble(fields)


def _with_signer_field(cms, index, value):
    fields = _signer_fields(cms)
    fields[index] = value
    return _with_signer(cms, fields)


def _without_signer_field(cms, index):
    fields = _signer_fields(cms)
    del fields[index]
    return _with_signer(cms, fields)


def _with_attributes(cms, attributes):
    return _with_signer_field(cms, 3, _tlv(0xA0, b"".join(attributes)))


def _attribute(attributes, oid):
    return next(a for a in attributes if oid in a[:15])


class Material:
    """One valid CMS by alice, plus bob's identity, made once for the matrix."""

    def __init__(self, alice, bob, cms):
        self.alice, self.bob, self.cms = alice, bob, cms
        self.private = _private_numbers(alice[1])
        bob_cert = cx509.load_der_x509_certificate(bob[2])
        self.bob_issuer = bob_cert.issuer.public_bytes()
        self.bob_serial = bob_cert.serial_number


@pytest.fixture(scope="module")
def material():
    # Real, fresh RSA-3072 keys, generated quickly by OpenSSL (through
    # cryptography) and handed to create_signing_identity as pycryptodome keys.
    keys = []
    for _ in range(2):
        numbers = rsa.generate_private_key(public_exponent=65537, key_size=3072).private_numbers()
        keys.append(RSA.construct((numbers.public_numbers.n, numbers.public_numbers.e,
                                   numbers.d, numbers.p, numbers.q)))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(asymmetric, "_generate_rsa_key", lambda: keys.pop(0))
        alice = create_signing_identity(PASSWORD, "alice")
        bob = create_signing_identity("Bob-Battery-Horse-7", "bob")
    cms = sign_digest_cms(DIGEST, alice[1], alice[2], PASSWORD, SIGNING_TIME)
    return Material(alice, bob, cms)


def _case_signature_over_a0(m):
    attrs_31 = b"\x31" + _signer_fields(m.cms)[3][1:]
    signature = rsa_sign(m.private, hashlib.sha256(b"\xa0" + attrs_31[1:]).digest())
    return m.cms[:-384] + signature


def _case_broken_self_signature(m):
    cert = m.alice[2]
    broken = cert[:-1] + bytes([cert[-1] ^ 1])
    return _with_signed_data_field(m.cms, 3, _tlv(0xA0, broken))


def _case_duplicated_message_digest(m):
    attrs = _attributes(m.cms)
    return _with_attributes(m.cms, attrs + [_attribute(attrs, ATTR_MESSAGE_DIGEST)])


def _case_missing_signing_time(m):
    attrs = _attributes(m.cms)
    return _with_attributes(m.cms, [a for a in attrs if ATTR_SIGNING_TIME not in a[:15]])


def _case_two_signer_infos(m):
    signer_info = _seq(*_signer_fields(m.cms))
    return _with_signed_data_field(m.cms, -1, _tlv(0x31, signer_info + signer_info))


# name: (function that returns (cms, digest), expected reason)
TAMPER_CASES = {
    # --- still valid
    "unchanged": (lambda m: (m.cms, DIGEST), "ok"),
    "certificates_in_another_order": (
        lambda m: (_with_signed_data_field(m.cms, 3, _tlv(0xA0, m.bob[2] + m.alice[2])), DIGEST), "ok"),
    # DECISION: team plan, Task 6 accepts sha256WithRSAEncryption as well.
    "signatureAlgorithm_sha256WithRSAEncryption": (
        lambda m: (_with_signer_field(m.cms, 4, _seq(OID_SHA256_WITH_RSA_TLV, NULL)), DIGEST), "ok"),
    # --- digest
    "another_document_digest": (lambda m: (m.cms, hashlib.sha256(b"other").digest()), "digest_mismatch"),
    "messageDigest_attribute_changed": (
        lambda m: (m.cms.replace(DIGEST, bytes([DIGEST[0] ^ 1]) + DIGEST[1:]), DIGEST), "digest_mismatch"),
    # --- signature
    "signature_one_bit_flipped": (lambda m: (m.cms[:-1] + bytes([m.cms[-1] ^ 1]), DIGEST), "bad_signature"),
    "signingTime_attribute_changed": (
        lambda m: (m.cms.replace(b"261201013015Z", b"261201013016Z"), DIGEST), "bad_signature"),
    "signature_over_0xA0_instead_of_0x31": (lambda m: (_case_signature_over_a0(m), DIGEST), "bad_signature"),
    "certificate_and_sid_of_another_user": (
        lambda m: (_with_signer_field(
            _with_signed_data_field(m.cms, 3, _tlv(0xA0, m.bob[2])),
            1, _seq(m.bob_issuer, _int(m.bob_serial))), DIGEST), "bad_signature"),
    # DECISION: a certificate whose own self-signature is broken.
    "certificate_self_signature_broken": (lambda m: (_case_broken_self_signature(m), DIGEST), "bad_signature"),
    # --- algorithms
    "digestAlgorithm_sha512_everywhere": (
        lambda m: (m.cms.replace(OID_SHA256_TLV, OID_SHA512_TLV), DIGEST), "unsupported_algorithm"),
    "signer_digestAlgorithm_sha1": (
        lambda m: (_with_signer_field(m.cms, 2, _seq(OID_SHA1_TLV, NULL)), DIGEST), "unsupported_algorithm"),
    "signatureAlgorithm_rsassa_pss": (
        lambda m: (_with_signer_field(m.cms, 4, _seq(OID_RSASSA_PSS_TLV, NULL)), DIGEST), "unsupported_algorithm"),
    "signatureAlgorithm_md5WithRSAEncryption": (
        lambda m: (_with_signer_field(m.cms, 4, _seq(OID_MD5_WITH_RSA_TLV, NULL)), DIGEST), "unsupported_algorithm"),
    # --- certificate lookup
    "certificates_removed": (
        lambda m: (_assemble([f for i, f in enumerate(_signed_data_fields(m.cms)) if i != 3]), DIGEST),
        "no_certificate"),
    "certificate_of_another_user_sid_unchanged": (
        lambda m: (_with_signed_data_field(m.cms, 3, _tlv(0xA0, m.bob[2])), DIGEST), "no_certificate"),
    "sid_serial_changed": (
        lambda m: (_with_signer_field(
            m.cms, 1, _seq(decode(_signer_fields(m.cms)[1]).children[0].raw,
                           _int(read_integer(decode(_signer_fields(m.cms)[1]).children[1]) + 1))),
            DIGEST), "no_certificate"),
    # --- format
    "empty": (lambda m: (b"", DIGEST), "bad_format"),
    "not_der": (lambda m: (b"%PDF-1.7 not a CMS", DIGEST), "bad_format"),
    "random_bytes": (lambda m: (bytes(random.Random(3).randrange(256) for _ in range(500)), DIGEST), "bad_format"),
    "truncated_by_10_bytes": (lambda m: (m.cms[:-10], DIGEST), "bad_format"),
    "truncated_to_half": (lambda m: (m.cms[: len(m.cms) // 2], DIGEST), "bad_format"),
    "trailing_byte": (lambda m: (m.cms + b"\x00", DIGEST), "bad_format"),
    "contentType_not_signedData": (
        lambda m: (m.cms.replace(OID_SIGNED_DATA_TLV, OID_DATA_TLV, 1), DIGEST), "bad_format"),
    "signedData_version_3": (lambda m: (_with_signed_data_field(m.cms, 0, _int(3)), DIGEST), "bad_format"),
    "two_signerInfos": (lambda m: (_case_two_signer_infos(m), DIGEST), "bad_format"),
    "eContent_present_not_detached": (
        lambda m: (_with_signed_data_field(
            m.cms, 2, _seq(OID_DATA_TLV, _tlv(0xA0, _tlv(0x04, DATA)))), DIGEST), "bad_format"),
    "signedAttrs_missing": (lambda m: (_without_signer_field(m.cms, 3), DIGEST), "bad_format"),
    "signedAttrs_stored_with_tag_0x31": (
        lambda m: (_with_signer_field(m.cms, 3, b"\x31" + _signer_fields(m.cms)[3][1:]), DIGEST), "bad_format"),
    "signingTime_attribute_missing": (lambda m: (_case_missing_signing_time(m), DIGEST), "bad_format"),
    "messageDigest_attribute_duplicated": (lambda m: (_case_duplicated_message_digest(m), DIGEST), "bad_format"),
    "contentType_attribute_not_id_data": (
        lambda m: (m.cms.replace(b"\x31\x0b" + OID_DATA_TLV, b"\x31\x0b" + OID_SIGNED_DATA_TLV), DIGEST),
        "bad_format"),
}


@pytest.mark.parametrize("case", list(TAMPER_CASES))
def test_tamper_matrix(material, case):
    build, expected = TAMPER_CASES[case]
    cms, digest = build(material)
    if case != "unchanged" and case != "another_document_digest":
        assert cms != material.cms, "the case did not change the CMS"
    check = verify_digest_cms(cms, digest)
    assert check.reason == expected
    assert check.valid is (expected == "ok")


def test_print_tamper_table(material):
    """``-s`` prints the table for docs/signing-crypto.md and Member 1."""
    rows = ["| Case | Expected reason | Result |", "| --- | --- | --- |"]
    for case, (build, expected) in TAMPER_CASES.items():
        cms, digest = build(material)
        got = verify_digest_cms(cms, digest).reason
        rows.append("| %s | %s | %s |" % (case, expected, got))
    print("\n" + "\n".join(rows))
    assert all(row.split(" | ")[1] == row.split(" | ")[2].rstrip(" |") for row in rows[2:])


# ==================================================== cross tests (OpenSSL)


@needs_openssl
def test_openssl_verifies_the_cms_of_sign_digest_cms(signed, tmp_path):
    """G1 evidence through Contract 1. ``-s`` prints the command and answer."""
    (tmp_path / "sig.der").write_bytes(signed)
    (tmp_path / "data.bin").write_bytes(DATA)
    result = subprocess.run(
        [OPENSSL, "cms", "-verify", "-inform", "DER", "-in", str(tmp_path / "sig.der"),
         "-content", str(tmp_path / "data.bin"), "-binary", "-noverify",
         "-out", str(tmp_path / "out.bin")],
        capture_output=True, text=True, timeout=60,
    )
    print("\n$ openssl cms -verify -inform DER -in sig.der -content data.bin -binary -noverify")
    print(result.stderr.strip())
    assert result.returncode == 0, result.stderr
    assert "Verification successful" in result.stderr


@needs_openssl
def test_verify_digest_cms_accepts_a_cms_made_by_openssl(tmp_path):
    """The path of Member 3 for a PDF signed outside MedVault: the CMS is valid,
    and certificate_info gives the fingerprint to look up in signing_key."""
    key = asymmetric._generate_rsa_key()
    reference = serialization.load_pem_private_key(key.export_key(format="PEM"), password=None)
    name = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "outside")])
    certificate = (
        cx509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(reference.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(datetime(2026, 1, 1)).not_valid_after(datetime(2031, 1, 1))
        .sign(reference, hashes.SHA256())
    )
    (tmp_path / "key.pem").write_bytes(reference.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (tmp_path / "cert.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "data.bin").write_bytes(DATA)
    result = subprocess.run(
        [OPENSSL, "cms", "-sign", "-binary", "-md", "sha256", "-outform", "DER",
         "-in", str(tmp_path / "data.bin"), "-signer", str(tmp_path / "cert.pem"),
         "-inkey", str(tmp_path / "key.pem"), "-out", str(tmp_path / "sig.der")],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    check = verify_digest_cms((tmp_path / "sig.der").read_bytes(), DIGEST)
    assert (check.valid, check.reason) == (True, "ok")
    der = certificate.public_bytes(serialization.Encoding.DER)
    assert check.certificate_der == der
    assert certificate_info(check.certificate_der).key_sha256 == hashlib.sha256(_spki_der(der)).hexdigest()


# ================================================================ benchmark


def _median_seconds(function, runs):
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        function()
        times.append(time.perf_counter() - start)
    return statistics.median(times)


def run_benchmark(runs):
    """Median seconds of the four Contract 1 functions (key generation as set up)."""
    public_pem, encrypted, certificate = create_signing_identity(PASSWORD, "bench")
    cms = sign_digest_cms(DIGEST, encrypted, certificate, PASSWORD, SIGNING_TIME)
    return {
        "create_signing_identity": _median_seconds(
            lambda: create_signing_identity(PASSWORD, "bench"), runs),
        "sign_digest_cms": _median_seconds(
            lambda: sign_digest_cms(DIGEST, encrypted, certificate, PASSWORD, SIGNING_TIME), runs),
        "verify_digest_cms": _median_seconds(lambda: verify_digest_cms(cms, DIGEST), runs),
        "certificate_info": _median_seconds(lambda: certificate_info(certificate), runs),
    }


def format_benchmark(results, runs, note):
    lines = [
        "Benchmark of Contract 1 (median of %d runs, %s)" % (runs, note),
        "machine: %s, %s, Python %s" % (platform.platform(), platform.processor() or platform.machine(),
                                        platform.python_version()),
    ]
    lines += ["  %-24s %8.1f ms" % (name, seconds * 1000) for name, seconds in results.items()]
    return "\n".join(lines)


def test_benchmark_with_pooled_keys():
    """Quick run inside pytest: key generation comes from the pool here, so
    create_signing_identity shows the cost without RSA key generation."""
    for _ in range(3):  # make sure the three pool keys exist before timing
        asymmetric._generate_rsa_key()
    results = run_benchmark(runs=3)
    print("\n" + format_benchmark(results, 3, "pooled keys, no RSA key generation"))
    assert all(seconds > 0 for seconds in results.values())


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Benchmark Contract 1 with real RSA-3072 key generation")
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args(argv)
    results = run_benchmark(args.runs)
    print(format_benchmark(results, args.runs, "real RSA-3072 key generation"))
    print("command: python tests/test_signing_crypto.py --runs %d" % args.runs)


if __name__ == "__main__":
    main()
