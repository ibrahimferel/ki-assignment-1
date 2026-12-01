"""Create synthetic demo data for trying out the signatures page.

Run from the project folder (it never runs on its own):

    python scripts/seed_signing_demo.py

It writes into the database the app is configured for (``DATABASE_URL`` or
``instance/app.db``, the same one ``python run.py`` uses), so it prints the
target first. It only adds the users ``sign-alice`` and ``sign-bob`` and does
nothing to the database if ``sign-alice`` already exists, so running it twice
is safe.

Password: taken from the environment variable ``MEDVAULT_DEMO_PASSWORD``. If
that is not set, a random one is made and printed ONCE. No password and no
private key is stored in this file.

What you get on /signing:

* sign-alice  ``demo-unsigned.pdf`` (to sign live; her key already exists) and
              ``demo-lab-result-signed.pdf`` (already signed).
* sign-bob    ``demo-referral.pdf`` (his first signature creates his key).

PDF files for "Verify a PDF" and for third-party readers are written to
``instance/demo-signing/`` (not tracked by git):

* original.pdf          not signed          -> "No signature found"
* signed.pdf            signed by sign-alice -> Valid
* tampered.pdf          one byte changed     -> Not valid (content changed)
* appended.pdf          added after signing  -> Not valid (not covered)
* unknown-signer.pdf    key not in MedVault  -> Valid, but unknown signer
"""

import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from flask_login import login_user  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app import create_app  # noqa: E402
from app.auth import services as auth_services  # noqa: E402
from app.crypto import create_signing_identity, sign_digest_cms  # noqa: E402
from app.database import init_db  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import StoredFile, User  # noqa: E402
from app.signing import services as signing_services  # noqa: E402
from app.signing.pdf import embed_signature, prepare_for_signing  # noqa: E402
from app.storage import services as storage_services  # noqa: E402
from signing_support import append_incremental_update, make_pdf  # noqa: E402

DEMO_NAMES = ("sign-alice", "sign-bob")
OUTPUT = ROOT / "instance" / "demo-signing"
TEXT = "MedVault synthetic demo document"


def upload(name, data):
    return storage_services.create_record(
        plaintext=data, kind="document", filename=name,
        content_type="application/pdf")


def tamper(signed):
    """Change one visible character, which the signature covers."""
    at = signed.index(TEXT.encode("ascii"))
    return signed[:at] + b"N" + signed[at + 1:]


def sign_outside(pdf):
    """Sign with a throwaway key that no MedVault account owns."""
    password = secrets.token_urlsafe(24)
    _, private_pem, certificate = create_signing_identity(
        password, "Outside Signer")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    prepared = prepare_for_signing(
        pdf, name="Outside Signer", reason="Demo", signing_time=now)
    cms = sign_digest_cms(
        prepared.covered_digest(), private_pem, certificate, password, now)
    return embed_signature(prepared, cms)


def create_demo_data(app, password):
    users = {n: auth_services.register_user(n, password) for n in DEMO_NAMES}
    original = make_pdf(text=TEXT)

    with app.test_request_context("/"):
        login_user(db.session.get(User, users["sign-alice"].id))
        alice = db.session.get(User, users["sign-alice"].id)
        source = upload("demo-lab-result.pdf", original)
        result = signing_services.sign_document(alice, source.id, password)
        signed_record = db.session.get(StoredFile, result["signed_file_id"])
        signed = storage_services.decrypt_record(signed_record, "AES")
        # Leave only the signed copy and one fresh unsigned file in the list.
        storage_services.delete_record(db.session.get(StoredFile, source.id))
        upload("demo-unsigned.pdf", original)

    with app.test_request_context("/"):
        login_user(db.session.get(User, users["sign-bob"].id))
        upload("demo-referral.pdf", original)

    OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, data in (
        ("original.pdf", original),
        ("signed.pdf", signed),
        ("tampered.pdf", tamper(signed)),
        ("appended.pdf", append_incremental_update(signed)),
        ("unknown-signer.pdf", sign_outside(original)),
    ):
        (OUTPUT / name).write_bytes(data)


def remove_demo_users():
    """Undo a half-finished run (database rows and encrypted files)."""
    db.session.rollback()
    for name in DEMO_NAMES:
        user = db.session.execute(
            select(User).filter_by(username=name)).scalar_one_or_none()
        if user is None:
            continue
        records = db.session.execute(
            select(StoredFile).filter_by(owner_id=user.id)).scalars().all()
        for record in records:
            storage_services.delete_record(record)
        db.session.delete(user)
        db.session.commit()


def main():
    app = create_app()
    print("Target database:",
          app.config["SQLALCHEMY_DATABASE_URI"].split("///")[-1])
    init_db(app)
    with app.app_context():
        existing = db.session.execute(
            select(User).filter(User.username.in_(DEMO_NAMES))).first()
        if existing:
            print("The demo users already exist: nothing to do.")
            print("Sample PDFs:", OUTPUT)
            return
        given = os.environ.get("MEDVAULT_DEMO_PASSWORD")
        password = given or secrets.token_urlsafe(12)
        try:
            create_demo_data(app, password)
        except Exception:
            # Do not leave half-made demo users behind, so a new run works.
            remove_demo_users()
            print("Seeding failed; the partly created demo users were removed.")
            raise

    print()
    print("Done. Users:", ", ".join(DEMO_NAMES))
    if given:
        print("Password: the value of MEDVAULT_DEMO_PASSWORD")
    else:
        print("Password (shown only now, note it down):", password)
    print("Sample PDFs:", OUTPUT)
    print("Open /signing after logging in.")


if __name__ == "__main__":
    main()
