"""M1-CP2 check: the tables ``signing_key`` and ``pdf_signature``.

Run from the project folder:

    python scripts/verify_cp2_signing_tables.py

Everything happens in a temporary folder with a temporary SQLite file and
random test keys (``TestingConfig``). It never reads ``.env``, never touches
``instance/`` and leaves nothing behind. The exit code is 0 when every check
passes and 1 otherwise.
"""

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy import inspect, text  # noqa: E402
from sqlalchemy.exc import IntegrityError  # noqa: E402

from app import create_app  # noqa: E402
from app.config import TestingConfig  # noqa: E402
from app.database import EXPECTED_TABLES, init_db  # noqa: E402
from app.extensions import db  # noqa: E402

OLD_TABLES = ["cipher_copy", "stored_file", "user"]
SHARING_TABLES = ["access_request", "shared_copy", "user_key"]
SIGNING_TABLES = ["pdf_signature", "signing_key"]

EXPECTED_COLUMNS = {
    "signing_key": {
        "user_id": ("INTEGER", False),
        "public_key_pem": ("BLOB", False),
        "encrypted_private_key": ("BLOB", False),
        "certificate_der": ("BLOB", False),
        "key_sha256": ("VARCHAR(64)", False),
        "created_at": ("DATETIME", False),
    },
    "pdf_signature": {
        "id": ("INTEGER", False),
        "signed_file_id": ("INTEGER", False),
        "source_file_id": ("INTEGER", True),
        "signer_id": ("INTEGER", False),
        "signed_at": ("DATETIME", False),
        "digest_sha256": ("VARCHAR(64)", False),
    },
}

INSERT_USER = (
    'INSERT INTO "user" (username, password_hash, created_at) '
    "VALUES (:name, 'h', '2026-01-01 00:00:00')"
)
INSERT_FILE = (
    "INSERT INTO stored_file (owner_id, kind, original_filename, "
    "content_type, plaintext_size, plaintext_sha256, created_at) VALUES "
    "(1, 'document', :name, 'application/pdf', 1, :sha, "
    "'2026-01-01 00:00:00')"
)
INSERT_SIGNATURE = (
    "INSERT INTO pdf_signature (signed_file_id, source_file_id, signer_id, "
    "signed_at, digest_sha256) VALUES (:signed, :source, 1, "
    "'2026-01-01 00:00:00', :sha)"
)
INSERT_KEY = (
    "INSERT INTO signing_key (user_id, public_key_pem, "
    "encrypted_private_key, certificate_der, key_sha256, created_at) VALUES "
    "(:uid, x'01', x'02', x'03', :sha, '2026-01-01 00:00:00')"
)

results = []


def record(name, ok, detail=""):
    results.append((name, bool(ok), detail))


def run(sql, **params):
    db.session.execute(text(sql), params)
    db.session.commit()


def refused(sql, **params):
    """Run an INSERT; return the SQLite message if it was refused."""
    try:
        db.session.execute(text(sql), params)
        db.session.commit()
    except IntegrityError as error:
        db.session.rollback()
        return str(error.orig)
    db.session.rollback()
    return None


def table_sql(names):
    quoted = ", ".join("'%s'" % n for n in names)
    return db.session.execute(
        text(
            "SELECT name, sql FROM sqlite_master WHERE name IN (%s) "
            "ORDER BY name" % quoted
        )
    ).fetchall()


def check_upgrade(flask_app):
    """An Assignment 2 database only gains the two signing tables."""
    old = sorted(OLD_TABLES + SHARING_TABLES)
    with flask_app.app_context():
        db.metadata.create_all(
            db.engine, tables=[db.metadata.tables[n] for n in old]
        )
        run(INSERT_USER, name="alice")
        run(INSERT_USER, name="bobby")
        before = table_sql(old)
        users = db.session.execute(text('SELECT COUNT(*) FROM "user"'))
        users_before = users.scalar()
    report = init_db(flask_app)
    record(
        "init_db adds exactly the two signing tables",
        report.tables_created == tuple(SIGNING_TABLES),
        str(report.tables_created),
    )
    with flask_app.app_context():
        record("the older tables are not altered", table_sql(old) == before)
        users = db.session.execute(text('SELECT COUNT(*) FROM "user"'))
        record("the older rows are kept", users.scalar() == users_before)
        record(
            "EXPECTED_TABLES equals the registered tables",
            set(db.metadata.tables) == EXPECTED_TABLES
            and set(SIGNING_TABLES) <= EXPECTED_TABLES,
        )


def check_columns():
    inspector = inspect(db.engine)
    for table, wanted in EXPECTED_COLUMNS.items():
        found = {
            c["name"]: (str(c["type"]), c["nullable"])
            for c in inspector.get_columns(table)
        }
        record("columns of " + table, found == wanted, str(found))
    foreign_keys = {
        (tuple(f["constrained_columns"]), f["referred_table"],
         f["options"].get("ondelete"))
        for f in inspector.get_foreign_keys("pdf_signature")
    }
    record(
        "foreign keys of pdf_signature",
        foreign_keys == {
            (("signed_file_id",), "stored_file", "CASCADE"),
            (("source_file_id",), "stored_file", "SET NULL"),
            (("signer_id",), "user", "CASCADE"),
        },
        str(sorted(foreign_keys)),
    )


def check_rules():
    pragma = db.session.execute(text("PRAGMA foreign_keys")).scalar()
    record("SQLite foreign keys are on", pragma == 1, "value %s" % pragma)
    run(INSERT_FILE, name="one.pdf", sha="0" * 64)
    run(INSERT_FILE, name="two.pdf", sha="1" * 64)

    message = refused(INSERT_SIGNATURE, signed=1, source=1, sha="d" * 64)
    record(
        "CHECK refuses source = signed (the record exists)",
        message is not None and "ck_pdf_signature_distinct_files" in message,
        str(message),
    )
    message = refused(INSERT_SIGNATURE, signed=999, source=None, sha="d" * 64)
    record(
        "foreign key refuses a missing signed record",
        message is not None and "FOREIGN KEY" in message,
        str(message),
    )
    message = refused(INSERT_SIGNATURE, signed=2, source=1, sha="d" * 64)
    record("a different source record is accepted", message is None,
           str(message))
    message = refused(INSERT_SIGNATURE, signed=2, source=None, sha="d" * 64)
    record(
        "a second signature for the same record is refused (unique)",
        message is not None and "UNIQUE" in message,
        str(message),
    )
    message = refused(INSERT_SIGNATURE, signed=1, source=None, sha="e" * 64)
    record("a missing source record is accepted", message is None,
           str(message))

    message = refused(INSERT_KEY, uid=1, sha="a" * 64)
    record("a signing key is accepted", message is None, str(message))
    message = refused(INSERT_KEY, uid=2, sha="a" * 64)
    record(
        "the same key fingerprint twice is refused (unique)",
        message is not None and "key_sha256" in message,
        str(message),
    )
    message = refused(INSERT_KEY, uid=1, sha="b" * 64)
    record(
        "a second key for one user is refused (primary key)",
        message is not None and "UNIQUE" in message,
        str(message),
    )


def main():
    with tempfile.TemporaryDirectory(prefix="verify-cp2-") as tmp:
        root = Path(tmp).resolve()
        config = TestingConfig()
        config.SQLALCHEMY_DATABASE_URI = "sqlite:///" + str(root / "v.db")
        config.STORAGE_DIR = root / "storage"
        flask_app = create_app(config)
        flask_app.instance_path = str(root / "instance")
        try:
            check_upgrade(flask_app)
            with flask_app.app_context():
                check_columns()
                check_rules()
        finally:
            with flask_app.app_context():
                db.session.remove()
                db.engine.dispose()

    failed = 0
    for name, ok, detail in results:
        line = "[%s] %s" % ("ok" if ok else "FAIL", name)
        if not ok and detail:
            line += ": " + detail
        print(line)
        failed += 0 if ok else 1
    print("\n%d checks, %d failed" % (len(results), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
