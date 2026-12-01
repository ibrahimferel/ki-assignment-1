"""Tests for ``app/crypto/rsa_sign.py`` (Member 2, Task 3: RSA PKCS#1 v1.5).

What is checked
---------------
* EMSA-PKCS1-v1_5 with SHA-256 gives exactly ``00 01 FF..FF 00 || DigestInfo``
  of 384 bytes;
* ``rsa_sign`` gives the same 384 bytes as ``cryptography`` (PKCS#1 v1.5 is
  deterministic), and ``cryptography`` verifies it; ``rsa_verify`` accepts a
  signature made by ``cryptography`` (cross test in both directions);
* ``rsa_verify`` returns False, never raises, for: one flipped bit in the
  signature or the digest, another key, a wrong length, ``s >= n``, and
  forged encodings (short FF padding, garbage after the digest, block type
  02, DigestInfo without NULL). The forged ones only pass a verifier that
  parses the padding instead of comparing the whole EM;
* ``rsa_sign`` checks its own result before returning it;
* the private exponent never shows in ``repr``.

Keys come from the test key pool (``tests/conftest.py``), so no RSA-3072 key
is generated here. ``cryptography`` is used only as an independent checker.

Run: ``python -m pytest tests/test_rsa_sign.py -q``
"""

import dataclasses
import hashlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from app.crypto import asymmetric
from app.crypto import rsa_sign as rsa_module
from app.crypto.errors import CryptoError
from app.crypto.rsa_sign import (
    DIGESTINFO_SHA256,
    K,
    RsaPrivateNumbers,
    RsaPublicNumbers,
    emsa_pkcs1_v15_sha256,
    i2osp,
    os2ip,
    rsa_sign,
    rsa_verify,
)

DIGEST = hashlib.sha256(b"MedVault test document").digest()
OTHER_DIGEST = hashlib.sha256(b"another document").digest()
SHA256_PKCS1 = (padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))


@pytest.fixture()
def pool_key():
    """A real RSA-3072 key (pycryptodome ``RsaKey``) from the test pool."""
    return asymmetric._generate_rsa_key()


@pytest.fixture()
def private(pool_key):
    return RsaPrivateNumbers(n=pool_key.n, e=pool_key.e, d=pool_key.d)


@pytest.fixture()
def public(pool_key):
    return RsaPublicNumbers(n=pool_key.n, e=pool_key.e)


@pytest.fixture()
def reference_key(pool_key):
    """The same key, loaded by ``cryptography`` (independent implementation)."""
    return serialization.load_pem_private_key(pool_key.export_key(format="PEM"), password=None)


def _raw_sign(private, em):
    """Textbook RSA on an arbitrary EM, to build forged signatures."""
    return i2osp(pow(os2ip(em), private.d, private.n), K)


def _flip(data, index, bit=0x01):
    changed = bytearray(data)
    changed[index] ^= bit
    return bytes(changed)


# ===================================================================== EMSA


def test_constants():
    assert K == 384
    assert DIGESTINFO_SHA256.hex() == "3031300d060960864801650304020105000420"


def test_emsa_layout_is_exact():
    em = emsa_pkcs1_v15_sha256(DIGEST)
    assert len(em) == 384
    assert em == b"\x00\x01" + b"\xff" * 330 + b"\x00" + DIGESTINFO_SHA256 + DIGEST


@pytest.mark.parametrize("bad", [b"", b"\x00" * 31, b"\x00" * 33, b"\x00" * 64])
def test_emsa_refuses_a_digest_that_is_not_32_bytes(bad):
    with pytest.raises((ValueError, CryptoError)):
        emsa_pkcs1_v15_sha256(bad)


# =========================================================== I2OSP and OS2IP


def test_i2osp_keeps_leading_zeros():
    assert i2osp(1, 4) == b"\x00\x00\x00\x01"
    assert i2osp(0, 3) == b"\x00\x00\x00"
    assert len(i2osp(5, K)) == K


def test_os2ip_and_round_trip():
    assert os2ip(b"\x00\x00\x01\x00") == 256
    value = (1 << 3070) + 12345
    assert os2ip(i2osp(value, K)) == value


def test_i2osp_refuses_a_number_that_does_not_fit():
    with pytest.raises((ValueError, CryptoError, OverflowError)):
        i2osp(256 ** 4, 4)


# ============================================================ sign / verify


def test_signature_is_384_bytes_and_equals_cryptography(private, reference_key):
    ours = rsa_sign(private, DIGEST)
    theirs = reference_key.sign(DIGEST, *SHA256_PKCS1)
    assert len(ours) == 384
    assert ours == theirs  # PKCS#1 v1.5 has no randomness


def test_cryptography_verifies_our_signature(private, reference_key):
    signature = rsa_sign(private, DIGEST)
    reference_key.public_key().verify(signature, DIGEST, *SHA256_PKCS1)


def test_we_verify_a_cryptography_signature(public, reference_key):
    signature = reference_key.sign(DIGEST, *SHA256_PKCS1)
    assert rsa_verify(public, DIGEST, signature) is True


def test_cryptography_refuses_our_signature_for_another_digest(private, reference_key):
    signature = rsa_sign(private, DIGEST)
    with pytest.raises(InvalidSignature):
        reference_key.public_key().verify(signature, OTHER_DIGEST, *SHA256_PKCS1)


@pytest.mark.parametrize("index", [0, 1, 191, 382, 383])
def test_one_flipped_bit_in_the_signature_is_refused(private, public, index):
    signature = rsa_sign(private, DIGEST)
    assert rsa_verify(public, DIGEST, _flip(signature, index)) is False


@pytest.mark.parametrize("index", [0, 15, 31])
def test_one_flipped_bit_in_the_digest_is_refused(private, public, index):
    signature = rsa_sign(private, DIGEST)
    assert rsa_verify(public, _flip(DIGEST, index), signature) is False


def test_another_key_is_refused(private):
    signature = rsa_sign(private, DIGEST)
    other = asymmetric._generate_rsa_key()  # second pool key, a different key
    assert other.n != private.n
    assert rsa_verify(RsaPublicNumbers(n=other.n, e=other.e), DIGEST, signature) is False


def test_a_changed_public_exponent_is_refused(private, public):
    signature = rsa_sign(private, DIGEST)
    assert rsa_verify(RsaPublicNumbers(n=public.n, e=3), DIGEST, signature) is False


@pytest.mark.parametrize("length", [0, 1, 383, 385, 512])
def test_a_signature_of_the_wrong_length_is_refused(private, public, length):
    signature = rsa_sign(private, DIGEST)
    candidate = (signature * 2)[:length]
    assert rsa_verify(public, DIGEST, candidate) is False


def test_a_signature_not_below_the_modulus_is_refused(public):
    for value in (public.n, public.n + 1):
        assert rsa_verify(public, DIGEST, i2osp(value, K)) is False
    assert rsa_verify(public, DIGEST, b"\xff" * K) is False


def test_a_valid_signature_plus_the_modulus_is_refused(public, reference_key):
    """s and s + n give the same s^e mod n: without the check s < n, one valid
    signature would have a second accepted encoding (malleability)."""
    for counter in range(200):
        digest = hashlib.sha256(b"document %d" % counter).digest()
        s = os2ip(reference_key.sign(digest, *SHA256_PKCS1))
        if s + public.n < 256 ** K:
            assert rsa_verify(public, digest, i2osp(s, K)) is True
            assert rsa_verify(public, digest, i2osp(s + public.n, K)) is False
            return
    pytest.skip("this modulus is too close to 2^3072 to build s + n in 384 bytes")


def test_a_correct_em_signed_by_hand_is_accepted(private, public):
    # Checks the helper used by the forged cases below.
    assert rsa_verify(public, DIGEST, _raw_sign(private, emsa_pkcs1_v15_sha256(DIGEST))) is True


def _forged_ems():
    digest_info = DIGESTINFO_SHA256 + DIGEST
    tail = len(digest_info)
    no_null_prefix = bytes.fromhex("302f300b0609608648016503040201" "0420")
    return {
        # Only 7 bytes of FF, then the DigestInfo, then garbage to fill 384.
        "short_ff_padding_and_garbage": b"\x00\x01" + b"\xff" * 7 + b"\x00" + digest_info
        + b"\x5a" * (K - 10 - tail),
        # Bleichenbacher 2006: correct start, garbage after the digest.
        "garbage_after_the_digest": b"\x00\x01" + b"\xff" * 8 + b"\x00" + digest_info
        + b"\x5a" * (K - 11 - tail),
        "block_type_02": b"\x00\x02" + b"\xff" * (K - 3 - tail) + b"\x00" + digest_info,
        "padding_byte_not_ff": b"\x00\x01" + b"\xff" * 100 + b"\xfe" + b"\xff" * (K - 104 - tail)
        + b"\x00" + digest_info,
        "digestinfo_without_null": b"\x00\x01"
        + b"\xff" * (K - 3 - len(no_null_prefix) - 32)
        + b"\x00" + no_null_prefix + DIGEST,
        "no_zero_separator": b"\x00\x01" + b"\xff" * (K - 2 - tail) + digest_info,
    }


@pytest.mark.parametrize("name", sorted(_forged_ems()))
def test_forged_encodings_are_refused(private, public, name):
    em = _forged_ems()[name]
    assert len(em) == K
    assert rsa_verify(public, DIGEST, _raw_sign(private, em)) is False


@pytest.mark.parametrize(
    "signature, digest",
    [
        (b"", DIGEST),
        (b"\x00" * 384, DIGEST),
        (bytes(range(256)) + bytes(128), DIGEST),
        (b"\x01" * 384, b"short"),
        (b"\x01" * 384, b""),
    ],
    ids=["empty_signature", "zero_signature", "counting_bytes", "short_digest", "empty_digest"],
)
def test_rsa_verify_never_raises(public, signature, digest):
    assert rsa_verify(public, digest, signature) is False


def test_rsa_sign_checks_its_own_result(private, monkeypatch):
    # If the self-check fails (a fault or a bug), nothing may be returned.
    monkeypatch.setattr(rsa_module, "rsa_verify", lambda *args, **kwargs: False)
    with pytest.raises(CryptoError):
        rsa_sign(private, DIGEST)


def test_rsa_sign_refuses_a_key_that_is_not_3072_bits():
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = small.private_numbers()
    key = RsaPrivateNumbers(n=numbers.public_numbers.n, e=numbers.public_numbers.e, d=numbers.d)
    with pytest.raises((CryptoError, ValueError)):
        rsa_sign(key, DIGEST)


# ===================================================================== data


def test_private_exponent_is_not_in_repr(private):
    text = repr(private)
    assert str(private.d) not in text
    assert hex(private.d)[2:] not in text
    assert "d=" not in text


def test_number_classes_are_frozen(private, public):
    with pytest.raises(dataclasses.FrozenInstanceError):
        private.d = 1
    with pytest.raises(dataclasses.FrozenInstanceError):
        public.e = 3
