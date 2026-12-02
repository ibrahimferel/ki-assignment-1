"""Tests for ``app/crypto/cms.py`` (Member 2, Task 5: CMS SignedData, detached).

What is checked
---------------
* ``build_signed_attrs`` gives exactly the DER bytes worked out by hand: tag
  0x31, attributes in DER order (contentType, signingTime, messageDigest:
  sorted by their encoding, not by OID), signingTime as UTCTime in UTC;
* ``build_signed_data`` has the agreed structure (version 1, sha256, id-data
  without eContent, the signer certificate, one SignerInfo with
  IssuerAndSerialNumber, signedAttrs stored under [0] = 0xA0, rsaEncryption,
  a 384-byte signature) and stays far below the 8192-byte placeholder;
* the signature is computed over the 0x31 form of the attributes, not 0xA0;
  a CMS signed over 0xA0 is refused by ``verify_detached`` and by OpenSSL;
* ``openssl cms -verify`` accepts our CMS (the G1 evidence), and our
  ``verify_detached`` accepts a CMS made by ``openssl cms -sign``;
* ``cryptography`` finds the certificate inside our SignedData.

The full tamper matrix with reason codes is in ``tests/test_signing_crypto.py``.

Run: ``python -m pytest tests/test_cms.py -q -s`` (``-s`` prints the CMS size).
"""

import hashlib
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from app.crypto import asymmetric
from app.crypto.cms import build_signed_attrs, build_signed_data, verify_detached
from app.crypto.der import decode, read_integer, read_octet_string, read_oid
from app.crypto.rsa_sign import RsaPrivateNumbers, rsa_sign
from app.crypto.x509 import build_self_signed, parse_certificate

UTC = timezone.utc
WIB = timezone(timedelta(hours=7))
DATA = b"%PDF-1.7 bytes covered by /ByteRange in a real signature"
DIGEST = hashlib.sha256(DATA).digest()
SIGNING_TIME = datetime(2026, 12, 1, 1, 30, 15, tzinfo=UTC)

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_DATA = "1.2.840.113549.1.7.1"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"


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


def _openssl_verify(cms_der, data, folder):
    """Run ``openssl cms -verify`` on a detached CMS; return the result."""
    (folder / "sig.der").write_bytes(cms_der)
    (folder / "data.bin").write_bytes(data)
    return subprocess.run(
        [
            OPENSSL, "cms", "-verify", "-inform", "DER",
            "-in", str(folder / "sig.der"),
            "-content", str(folder / "data.bin"),
            "-binary", "-noverify", "-out", str(folder / "out.bin"),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.fixture()
def private():
    key = asymmetric._generate_rsa_key()
    return RsaPrivateNumbers(n=key.n, e=key.e, d=key.d)


@pytest.fixture()
def cert(private):
    return parse_certificate(build_self_signed(private, "alice", SIGNING_TIME))


@pytest.fixture()
def cms(private, cert):
    return build_signed_data(DIGEST, SIGNING_TIME, cert, private)


def _signer_info(cms_der):
    signed_data = decode(cms_der).children[1].children[0]
    return signed_data.children[-1].children[0]


def _replace_signature(cms_der, signature):
    # The signature OCTET STRING is the last field of the only SignerInfo,
    # which is the last field of SignedData: the last 384 bytes of the CMS.
    assert len(signature) == 384
    return cms_der[:-384] + signature


# ======================================================== signed attributes


def test_signed_attributes_are_exactly_the_expected_der():
    expected = bytes.fromhex(
        "3169"
        "3018" "06092a864886f70d010903" "310b" "06092a864886f70d010701"  # contentType = id-data
        "301c" "06092a864886f70d010905" "310f" "170d" + b"261201013015Z".hex()  # signingTime
        + "302f" "06092a864886f70d010904" "3122" "0420" + DIGEST.hex()  # messageDigest
    )
    assert build_signed_attrs(DIGEST, SIGNING_TIME) == expected


def test_signed_attributes_take_the_signing_time_in_utc():
    expected = build_signed_attrs(DIGEST, SIGNING_TIME)
    assert build_signed_attrs(DIGEST, datetime(2026, 12, 1, 8, 30, 15, 999, tzinfo=WIB)) == expected
    assert build_signed_attrs(DIGEST, datetime(2026, 12, 1, 1, 30, 15)) == expected


# ================================================================ structure


def test_signed_data_structure(cms, cert):
    content_info = decode(cms)
    oid, wrapper = content_info.children
    assert read_oid(oid) == OID_SIGNED_DATA
    assert wrapper.tag == 0xA0
    version, digest_algorithms, encap, certificates, signer_infos = wrapper.children[0].children
    assert read_integer(version) == 1
    assert [read_oid(a.children[0]) for a in digest_algorithms.children] == [OID_SHA256]
    assert len(encap.children) == 1, "detached: no eContent"
    assert read_oid(encap.children[0]) == OID_DATA
    assert certificates.tag == 0xA0
    assert [c.raw for c in certificates.children] == [cert.raw]
    assert len(signer_infos.children) == 1

    fields = signer_infos.children[0].children
    assert len(fields) == 6
    si_version, sid, digest_alg, signed_attrs, signature_alg, signature = fields
    assert read_integer(si_version) == 1
    assert sid.children[0].raw == cert.issuer_raw
    assert read_integer(sid.children[1]) == cert.serial
    assert read_oid(digest_alg.children[0]) == OID_SHA256
    assert signed_attrs.tag == 0xA0
    assert b"\x31" + signed_attrs.raw[1:] == build_signed_attrs(DIGEST, SIGNING_TIME)
    assert read_oid(signature_alg.children[0]) == OID_RSA_ENCRYPTION
    assert len(read_octet_string(signature)) == 384


def test_cms_size_fits_the_pdf_placeholder(cms):
    print(f"\nCMS SignedData size: {len(cms)} bytes (placeholder: 8192 bytes)")
    assert 1200 < len(cms) < 4096  # far below the placeholder of Member 3


def test_cryptography_finds_the_certificate_in_the_signed_data(cms, cert):
    certificates = pkcs7.load_der_pkcs7_certificates(cms)
    assert [c.public_bytes(serialization.Encoding.DER) for c in certificates] == [cert.raw]


# ===================================================== 0x31 versus 0xA0


def test_the_signature_is_over_the_set_tag_0x31(cms, private):
    attrs = build_signed_attrs(DIGEST, SIGNING_TIME)
    over_set = rsa_sign(private, hashlib.sha256(attrs).digest())
    over_context = rsa_sign(private, hashlib.sha256(b"\xa0" + attrs[1:]).digest())
    assert read_octet_string(_signer_info(cms).children[-1]) == over_set
    assert over_set != over_context


def test_a_signature_over_the_0xa0_form_is_refused(cms, private):
    attrs = build_signed_attrs(DIGEST, SIGNING_TIME)
    wrong = _replace_signature(cms, rsa_sign(private, hashlib.sha256(b"\xa0" + attrs[1:]).digest()))
    reason, certificate, signing_time = verify_detached(wrong, DIGEST)
    assert reason == "bad_signature"


# ================================================================ verify


def test_verify_detached_accepts_our_cms(cms, cert):
    reason, certificate, signing_time = verify_detached(cms, DIGEST)
    assert reason == "ok"
    assert certificate == cert.raw
    assert _utc_naive(signing_time) == datetime(2026, 12, 1, 1, 30, 15)


def test_verify_detached_refuses_another_digest(cms):
    reason, _, _ = verify_detached(cms, hashlib.sha256(b"other").digest())
    assert reason == "digest_mismatch"


# =============================================================== openssl


@needs_openssl
def test_openssl_cms_verify_accepts_our_cms(cms, tmp_path):
    """G1 evidence: ``openssl cms -verify`` accepts a CMS made by our code."""
    result = _openssl_verify(cms, DATA, tmp_path)
    print("\n" + " ".join(result.args) + "\n" + result.stderr.strip())
    assert result.returncode == 0, result.stderr
    assert "Verification successful" in result.stderr


@needs_openssl
def test_openssl_refuses_our_cms_for_other_content(cms, tmp_path):
    assert _openssl_verify(cms, DATA + b"x", tmp_path).returncode != 0


@needs_openssl
def test_openssl_refuses_a_signature_over_the_0xa0_form(cms, private, tmp_path):
    attrs = build_signed_attrs(DIGEST, SIGNING_TIME)
    wrong = _replace_signature(cms, rsa_sign(private, hashlib.sha256(b"\xa0" + attrs[1:]).digest()))
    assert _openssl_verify(wrong, DATA, tmp_path).returncode != 0


def _openssl_signer(folder):
    """A 3072-bit key (from the pool) and a self-signed certificate, as PEM files."""
    key = asymmetric._generate_rsa_key()
    reference = serialization.load_pem_private_key(key.export_key(format="PEM"), password=None)
    name = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "outside-signer")])
    certificate = (
        cx509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(reference.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(datetime(2026, 1, 1))
        .not_valid_after(datetime(2031, 1, 1))
        .sign(reference, hashes.SHA256())
    )
    key_path, cert_path = folder / "key.pem", folder / "cert.pem"
    key_path.write_bytes(
        reference.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return key_path, cert_path, certificate.public_bytes(serialization.Encoding.DER)


@needs_openssl
@pytest.mark.parametrize("extra", [[], ["-nosmimecap"]], ids=["default", "nosmimecap"])
def test_we_accept_a_cms_made_by_openssl(tmp_path, extra):
    """``openssl cms -sign`` adds SMIMECapabilities by default: an extra signed
    attribute that is not duplicated must not make a valid CMS fail."""
    key_path, cert_path, cert_der = _openssl_signer(tmp_path)
    (tmp_path / "data.bin").write_bytes(DATA)
    result = subprocess.run(
        [
            OPENSSL, "cms", "-sign", "-binary", "-md", "sha256", "-outform", "DER",
            "-in", str(tmp_path / "data.bin"),
            "-signer", str(cert_path), "-inkey", str(key_path),
            "-out", str(tmp_path / "openssl.der"),
        ] + extra,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    cms_der = (tmp_path / "openssl.der").read_bytes()
    reason, certificate, signing_time = verify_detached(cms_der, DIGEST)
    assert reason == "ok"
    assert certificate == cert_der
    assert signing_time is not None
    assert verify_detached(cms_der, hashlib.sha256(b"other").digest())[0] == "digest_mismatch"
