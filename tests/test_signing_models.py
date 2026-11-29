"""M1-CP2: the tables ``signing_key`` and ``pdf_signature`` (Contract 2).

Database rules (UNIQUE, CHECK, foreign keys, NOT NULL) are tested with raw
SQL, like ``tests/test_models.py``, so the Python side can not hide a missing
rule. The column list is checked in ``test_models.py``. Cascades, SET NULL and
the cleanup of ciphertext files come in the constraint and cascade tests of
Task 5.
"""

from datetime import datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import PdfSignature, SigningKey

pytestmark = pytest.mark.usefixtures("app")

INSERT_SIGNATURE = (
    "INSERT INTO pdf_signature (signed_file_id, source_file_id, signer_id, "
    "signed_at, digest_sha256) VALUES (:signed_file_id, :source_file_id, "
    ":signer_id, :signed_at, :digest_sha256)"
)
INSERT_SIGNING_KEY = (
    "INSERT INTO signing_key (user_id, public_key_pem, "
    "encrypted_private_key, certificate_der, key_sha256, created_at) "
    "VALUES (:user_id, :public_key_pem, :encrypted_private_key, "
    ":certificate_der, :key_sha256, '2026-01-01 00:00:00')"
)


def execute(sql, row):
    db.session.execute(text(sql), row)
    db.session.commit()


def count(table):
    return db.session.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar()


def rejected(sql, row):
    """Run an INSERT that must fail; return the message of SQLite."""
    with pytest.raises(IntegrityError) as caught:
        db.session.execute(text(sql), row)
        db.session.commit()
    db.session.rollback()
    return str(caught.value.orig)


@pytest.fixture()
def parts(make_user, make_file):
    """One user with two saved records."""
    owner = make_user("alice")
    return SimpleNamespace(
        owner=owner,
        first=make_file(owner, filename="one.pdf"),
        second=make_file(owner, filename="two.pdf"),
    )


def signature_row(parts, **changes):
    row = {
        "signed_file_id": parts.second.id,
        "source_file_id": parts.first.id,
        "signer_id": parts.owner.id,
        "signed_at": "2026-01-01 00:00:00",
        "digest_sha256": "d" * 64,
    }
    row.update(changes)
    return row


def key_row(user, **changes):
    row = {
        "user_id": user.id,
        "public_key_pem": b"public",
        "encrypted_private_key": b"encrypted",
        "certificate_der": b"certificate",
        "key_sha256": "a" * 64,
    }
    row.update(changes)
    return row


# --------------------------------------------------------------- the schema


def test_unique_rules_foreign_keys_and_indexes_match_contract_2():
    inspector = inspect(db.engine)

    def uniques(table):
        return {
            frozenset(u["column_names"])
            for u in inspector.get_unique_constraints(table)
        }

    def indexes(table):
        return {
            tuple(i["column_names"])
            for i in inspector.get_indexes(table)
            if not i["name"].startswith("sqlite_")
        }

    def foreign_keys(table):
        return {
            (
                tuple(f["constrained_columns"]),
                f["referred_table"],
                tuple(f["referred_columns"]),
                f["options"].get("ondelete"),
            )
            for f in inspector.get_foreign_keys(table)
        }

    assert uniques("signing_key") == {frozenset({"key_sha256"})}
    assert foreign_keys("signing_key") == {
        (("user_id",), "user", ("id",), "CASCADE")
    }
    assert indexes("signing_key") == set()

    assert uniques("pdf_signature") == {frozenset({"signed_file_id"})}
    assert foreign_keys("pdf_signature") == {
        (("signed_file_id",), "stored_file", ("id",), "CASCADE"),
        (("source_file_id",), "stored_file", ("id",), "SET NULL"),
        (("signer_id",), "user", ("id",), "CASCADE"),
    }
    assert indexes("pdf_signature") == {("source_file_id",), ("signer_id",)}


def test_every_constraint_has_a_name():
    inspector = inspect(db.engine)

    def names(entries):
        return {entry["name"] for entry in entries}

    assert names(inspector.get_unique_constraints("signing_key")) == {
        "uq_signing_key_key_sha256"
    }
    assert names(inspector.get_foreign_keys("signing_key")) == {
        "fk_signing_key_user_id"
    }
    assert names(inspector.get_unique_constraints("pdf_signature")) == {
        "uq_pdf_signature_signed_file_id"
    }
    assert names(inspector.get_foreign_keys("pdf_signature")) == {
        "fk_pdf_signature_signed_file_id",
        "fk_pdf_signature_source_file_id",
        "fk_pdf_signature_signer_id",
    }
    assert names(inspector.get_check_constraints("pdf_signature")) == {
        "ck_pdf_signature_distinct_files"
    }
    assert {
        i["name"]
        for i in inspector.get_indexes("pdf_signature")
        if not i["name"].startswith("sqlite_")
    } == {"ix_pdf_signature_source_file_id", "ix_pdf_signature_signer_id"}


# ------------------------------------------- foreign keys and the CHECK rule


def test_sqlite_enforces_foreign_keys_on_this_connection(parts):
    # The CHECK tests below rely on this: with foreign keys off, a missing
    # parent row would be accepted and the tests would prove less.
    assert db.session.execute(text("PRAGMA foreign_keys")).scalar() == 1
    message = rejected(
        INSERT_SIGNATURE, signature_row(parts, signer_id=999_999)
    )
    assert "FOREIGN KEY" in message
    assert count("pdf_signature") == 0


def test_a_missing_signed_or_source_record_is_refused(parts):
    for column in ("signed_file_id", "source_file_id"):
        row = signature_row(parts, **{column: 999_999})
        assert "FOREIGN KEY" in rejected(INSERT_SIGNATURE, row), column
    assert count("pdf_signature") == 0


def test_the_check_refuses_a_record_signed_from_itself(parts):
    assert db.session.execute(text("PRAGMA foreign_keys")).scalar() == 1
    row = signature_row(
        parts, signed_file_id=parts.first.id, source_file_id=parts.first.id
    )
    message = rejected(INSERT_SIGNATURE, row)
    # The record exists, so the foreign key is not what said no.
    assert "ck_pdf_signature_distinct_files" in message
    assert count("pdf_signature") == 0


def test_a_signature_without_a_source_record_is_accepted(parts):
    execute(INSERT_SIGNATURE, signature_row(parts, source_file_id=None))
    assert count("pdf_signature") == 1


def test_a_signature_with_a_different_source_record_is_accepted(parts):
    execute(INSERT_SIGNATURE, signature_row(parts))
    assert count("pdf_signature") == 1


def test_one_record_holds_at_most_one_signature(parts):
    execute(INSERT_SIGNATURE, signature_row(parts))
    message = rejected(
        INSERT_SIGNATURE, signature_row(parts, source_file_id=None)
    )
    assert "UNIQUE" in message and "signed_file_id" in message
    assert count("pdf_signature") == 1


# ------------------------------------------------------ signing_key rules


def test_one_user_has_one_signing_key(parts):
    execute(INSERT_SIGNING_KEY, key_row(parts.owner))
    message = rejected(
        INSERT_SIGNING_KEY, key_row(parts.owner, key_sha256="b" * 64)
    )
    assert "UNIQUE" in message and "user_id" in message
    assert count("signing_key") == 1


def test_two_users_can_not_have_the_same_key_fingerprint(parts, make_user):
    other = make_user("bobby")
    execute(INSERT_SIGNING_KEY, key_row(parts.owner))
    message = rejected(INSERT_SIGNING_KEY, key_row(other))
    assert "UNIQUE" in message and "key_sha256" in message
    execute(INSERT_SIGNING_KEY, key_row(other, key_sha256="b" * 64))
    assert count("signing_key") == 2


def test_a_signing_key_needs_an_existing_user():
    message = rejected(
        INSERT_SIGNING_KEY, key_row(SimpleNamespace(id=999_999))
    )
    assert "FOREIGN KEY" in message
    assert count("signing_key") == 0


@pytest.mark.parametrize(
    "column",
    ["public_key_pem", "encrypted_private_key", "certificate_der",
     "key_sha256"],
)
def test_every_signing_key_column_is_required(parts, column):
    message = rejected(
        INSERT_SIGNING_KEY, key_row(parts.owner, **{column: None})
    )
    assert "NOT NULL" in message and column in message


@pytest.mark.parametrize(
    "column", ["signed_file_id", "signer_id", "signed_at", "digest_sha256"]
)
def test_every_signature_column_except_the_source_is_required(
    parts, column
):
    message = rejected(
        INSERT_SIGNATURE, signature_row(parts, **{column: None})
    )
    assert "NOT NULL" in message and column in message


# ------------------------------------------------------- the relationships


def test_the_relationships_can_be_followed_in_both_directions(parts):
    key = SigningKey(
        user=parts.owner,
        public_key_pem=b"public",
        encrypted_private_key=b"encrypted",
        certificate_der=b"certificate",
        key_sha256="a" * 64,
    )
    signature = PdfSignature(
        signed_file=parts.second,
        source_file=parts.first,
        signer=parts.owner,
        signed_at=datetime(2026, 1, 1, 12, 0, 0),
        digest_sha256="d" * 64,
    )
    db.session.add_all([key, signature])
    db.session.commit()
    db.session.expire_all()

    assert parts.owner.signing_key is key and key.user is parts.owner
    assert isinstance(key.created_at, datetime)
    assert key.created_at.tzinfo is None  # naive UTC, like the other tables
    assert parts.second.signature is signature
    assert signature.signed_file is parts.second
    assert parts.first.derived_signatures == [signature]
    assert signature.source_file is parts.first
    assert parts.owner.signatures == [signature]
    assert signature.signer is parts.owner
    assert parts.first.signature is None  # the original is not signed
    assert parts.second.derived_signatures == []


def test_a_user_without_a_signing_key_has_none(parts):
    assert parts.owner.signing_key is None
    assert parts.owner.signatures == []
