# MedVault: Cryptography Assignments 1, 2 and 3 (encrypted storage, key sharing, PDF digital signatures)

A Flask + SQLite + SQLAlchemy web application designed to store personal data,
ID card (KTP) images, documents (PDF/DOC/XLS) and videos in encrypted form
(AES, DES, RC4).

| Assignment | Adds |
| --- | --- |
| 1 | Accounts, encrypted storage (three ciphertext copies per file) |
| 2 | Key sharing between users (RSA key pair per user, approved requests) |
| 3 | Digital signatures embedded in PDFs: signing and verifying ([section below](#pdf-digital-signatures-assignment-3)) |

## Prerequisites

- Python 3.9 (tested versions: 3.9.6 on macOS and 3.9.25 on Linux; other
  versions have not been tested).
- `pip` and the `venv` module.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Configuring `.env` and keys

The application refuses to start without `SECRET_KEY` and `MASTER_KEY`. Copy the
template, then fill in both keys **without printing them to the screen**:

```bash
cp .env.example .env
chmod 600 .env
python - <<'PY'
import re
import secrets
from pathlib import Path

path = Path(".env")
text = path.read_text()
for name in ("SECRET_KEY", "MASTER_KEY"):
    text = re.sub(
        rf"^{name}=[ \t]*$",
        lambda match, name=name: f"{name}={secrets.token_hex(32)}",
        text,
        count=1,
        flags=re.MULTILINE,
    )
path.write_text(text)
print("Keys written to .env (values not shown).")
PY
```
or
```
Get-ChildItem -Force .env*
Copy-Item .env.example .env
@'
import re
import secrets
from pathlib import Path

path = Path(".env")
text = path.read_text()

for name in ("SECRET_KEY", "MASTER_KEY"):
    text = re.sub(
        rf"^{name}=[ \t]*$",
        lambda match, name=name: f"{name}={secrets.token_hex(32)}",
        text,
        count=1,
        flags=re.MULTILINE,
    )

path.write_text(text)
print("Kunci ditulis ke .env (nilai tidak ditampilkan).")
'@ | python -
```

This command only fills lines that are still empty, so it is safe to rerun and
does not overwrite existing keys. The two keys are different from each other.

| Variable | Meaning |
| --- | --- |
| `SECRET_KEY` | required; signs the session cookie and CSRF tokens (at least 32 characters) |
| `MASTER_KEY` | required; 64 hexadecimal characters (32 bytes), must differ from `SECRET_KEY`; protects the per-file keys |
| `FLASK_DEBUG` | `0` (default) or `1` only on your own machine |
| `SESSION_COOKIE_SECURE` | `1` when the site is served over HTTPS; `0` for `http://127.0.0.1` |
| `DATABASE_URL` | optional; default: SQLite in the `instance/` folder |
| `STORAGE_DIR` | optional; default: `instance/storage` |
| `MAX_UPLOAD_MB` | limit for a single upload request, default 50 |

**Do not commit `.env`** (it is already ignored by `.gitignore`). Keep a backup
of `MASTER_KEY` somewhere safe: if it is lost, none of the encrypted files can
be opened again.

## Creating the database

```bash
python init_db.py
```

Creates the tables (`user`, `stored_file`, `cipher_copy`; for key sharing
`user_key`, `access_request`, `shared_copy`; for signatures `signing_key`,
`pdf_signature`) and the storage folder. Safe to rerun: it only creates what
is missing and never changes existing tables or data. After pulling
Assignment 2 or 3, run it again: the new tables are added and your existing
data stays as it is (there is no need to delete `instance/app.db`).

New databases support the `revoked` sharing status. `init_db.py` creates missing
tables without altering existing ones; migration from older schemas is not
supported.

## Key sharing tables (Assignment 2)

The three key sharing tables are described in full in `docs/sharing-design.md`
(the table contract and the access helpers).

| Table | Holds | Key material |
| --- | --- | --- |
| `user_key` | one row per user: the public key and the private key | public key (PEM); the private key is stored encrypted with the user's own password (scrypt, AES-256-CBC); old accounts get it at their next login |
| `access_request` | a request from one user for another user's data, with its status (`pending`, `approved`, `rejected`, `revoked`) | wrapped share key and key package; empty until a request is approved |
| `shared_copy` | one extra encrypted copy of a file for one request | nonce; the ciphertext itself is a file on disk, not in the database |

Rules the database enforces:

- A requester can have only one `pending` request per owner.
- A user cannot request their own data.
- `status` can only be `pending`, `approved`, `rejected` or `revoked`.
- Deleting a user, a file or a request removes the rows that depend on it. The
  ciphertext files on disk are not removed by this cascade; `delete_record` in
  `app/storage/services.py` removes the files of one record. There is no
  user-deletion route or service.

`app/authz.py` also has the requester-side helpers `get_requested_or_404` and
`requested_select`. They check who made the request, not its status.

Current status: the tables, their rules and these helpers exist, and
registering a new account now creates its key pair (RSA-3072; the private key
is encrypted with the account's password, see `docs/sharing-design.md`).
Accounts created before that get their key pair at their next successful
login. The `/sharing` JSON API creates requests, approves selected files,
distributes an RSA-encrypted key package to the owner, unlocks shared copies,
and supports rejection and revocation. The `/sharing` page is the frontend for
it (`docs/sharing-frontend.md`).

## PDF digital signatures (Assignment 3)

A user can sign a PDF from their vault with their own private key, and anyone
logged in can check whether a signed PDF is still intact. The signature is
**embedded in the PDF** in the standard format, so other PDF readers can check
it too. The full design, with the reasons for every decision (K1 to K14), is
in [`docs/signing-design.md`](docs/signing-design.md).

### How signing works

1. The user picks a PDF from their vault and types their password.
2. **First signature only:** MedVault creates a signing key pair for that user
   (RSA-3072, separate from the sharing key) and a self-signed X.509
   certificate (`CN=<username>, O=MedVault`, valid 5 years). The private key
   is stored encrypted with the user's password (PKCS#8, scrypt).
3. The password opens the private key for this one signature. It is not kept.
4. A signature field is added to the PDF with a `/ByteRange` and an empty
   `/Contents` placeholder.
5. The SHA-256 digest of every byte outside `/Contents` is signed with RSA
   PKCS#1 v1.5 inside a detached CMS SignedData (signed attributes:
   contentType, messageDigest, signingTime; the certificate is included).
6. The CMS bytes are written into `/Contents`
   (`/SubFilter /adbe.pkcs7.detached`).
7. The result is saved as a **new** record, `<name>-signed.pdf`. The original
   stays unchanged.

### How verification works

Three checks; a document is **valid** only when the first two pass.

| Check | Question | Fails when |
| --- | --- | --- |
| Integrity | Does the CMS signature match the digest of the signed bytes? | Any signed byte was changed |
| Coverage | Does the one signature cover the whole file except `/Contents`? | Bytes were added after signing, or there is more than one signature |
| Signer | Does the certificate key belong to a MedVault account? | The PDF was signed with a key MedVault does not know ("valid, but unknown signer") |

A user can verify one of their own stored documents, or upload any PDF.
Uploaded files are only checked, never saved.

### What is our own code and what is a library

The assignment allows libraries for key generation, hashing and PDF reading
and writing; the signing and verification logic must be our own.

| Written by us | Library used |
| --- | --- |
| DER encoding and parsing (`app/crypto/der.py`) | `pycryptodome`: `RSA.generate` for the key pair, PKCS#8 encryption of the private key |
| RSA PKCS#1 v1.5 sign and verify with Python `pow` (`app/crypto/rsa_sign.py`) | `hashlib`: SHA-256 |
| Self-signed X.509 certificates (`app/crypto/x509.py`) | `pypdf`: reading and writing the PDF structure |
| CMS SignedData, detached (`app/crypto/cms.py`) | |
| ByteRange, placeholder, embedding and the coverage check (`app/signing/pdf.py`) | |
| Sign and verify services, the three checks (`app/signing/services.py`) | |

`cryptography`, `openssl` and pyHanko are only used in tests or as outside
checkers, never in application code.

### API

| Route | Purpose |
| --- | --- |
| `GET /signing` | The signatures page |
| `GET /signing/documents` | The user's PDFs and their signature status |
| `POST /signing/documents/<id>/sign` | Sign; JSON body `{"password": ...}` |
| `GET /signing/documents/<id>/verify` | Verify a stored document |
| `POST /signing/verify` | Verify an uploaded PDF (multipart `file`); nothing is stored |

All routes need a login, and POSTs need the CSRF token. Errors: 409 (already
signed), 413 (too large), 422 (wrong password or a file that cannot be read),
429 with `Retry-After` after 5 wrong passwords in 15 minutes.

### The signatures page

The page has two tabs, **Sign a document** and **Verify a signature**.

**Sign:** PDFs are split into "Ready to sign" and "Signed copies".

![Sign tab: documents ready to sign, signed copies and the three steps](docs/figures/signing/signing-sign-tab.png)

Signing asks for the password in a dialog:

![Sign dialog asking for the MedVault password](docs/figures/signing/signing-sign-dialog.png)

**Verify:** drag a PDF onto the drop zone or click it to choose a file. The
check starts at once, and the result shows a verdict and the three checks.

| Signed PDF (valid) | Changed after signing |
| --- | --- |
| ![Valid result: all three checks passed](docs/figures/signing/signing-verify-signed.png) | ![Not valid: integrity failed](docs/figures/signing/signing-verify-tampered.png) |
| **Content added after signing** | **Signed with an unknown key** |
| ![Not valid: coverage failed](docs/figures/signing/signing-verify-appended.png) | ![Valid, but unknown signer](docs/figures/signing/signing-verify-unknown-signer.png) |

Every page also has a light mode (the sun/moon button in the header):

![The verify tab in light mode](docs/figures/signing/signing-light-mode.png)

Frontend details: [`docs/signing-frontend.md`](docs/signing-frontend.md).

### Demo data

```bash
python scripts/seed_signing_demo.py
python run.py
```

The seed script creates the demo users `sign-alice` and `sign-bob` and writes
sample PDFs to `instance/demo-signing/`:

| File | Expected result |
| --- | --- |
| `signed.pdf` | Valid |
| `tampered.pdf` | Not valid: content changed |
| `appended.pdf` | Not valid: not fully covered |
| `unknown-signer.pdf` | Valid, but unknown signer |
| `original.pdf` | No signature found |

Set `MEDVAULT_DEMO_PASSWORD` first to choose the demo password; otherwise a
random one is printed once. A second run changes nothing.

### Checked by a third-party tool (bonus)

The sample PDFs were validated by **pyHanko 0.38.2**, an independent PDF
signature validator, run outside the project:

| File | pyHanko | MedVault |
| --- | --- | --- |
| `signed.pdf` | VALID (once the self-signed certificate is trusted) | Valid |
| `tampered.pdf` | INVALID, "cryptographically unsound" | Not valid |
| `appended.pdf` | Reports that the signature does not cover the entire file | Not valid |
| `unknown-signer.pdf` | INVALID (untrusted key) | Valid, but unknown signer |

Full output and how to read it: [`docs/evidence/`](docs/evidence/README.md).
Adobe Acrobat Reader also finds the embedded signature in its Signature panel.
Its identity warning is explained in limitations 20 and 21.

## Running

```bash
python run.py
```

The development server listens on `http://127.0.0.1:8000` (this machine only).
If port 8000 is in use, choose another port:

```bash
python run.py --port 8001
```

Port 5000 is deliberately not the default because on macOS it is often used by
the AirPlay Receiver service. Available pages: `/` (a landing page when
signed out, the vault when signed in), `/auth/register`, `/auth/login`,
`/auth/logout`, `/sharing` and `/signing`. The vault uses the endpoints under
`/storage/` (list, upload, personal data create/show/update, view, download,
comparison, delete).

## Running the tests

```bash
python -m pytest -q
```

`pytest.ini` turns every warning into an error. Latest result on macOS: 1400
tests passed. Style check (optional, not in `requirements.txt`):
`pip install flake8`, then `flake8 app tests`.

## Folder structure

```
app/
  __init__.py          application factory (create_app), Flask-Login, CSRF, session cookie
  config.py            reading and validating .env (ConfigError if invalid)
  models.py            User, StoredFile, CipherCopy, UserKey, AccessRequest, SharedCopy
  database.py          creating tables and the storage folder (init_db)
  db_pragmas.py        PRAGMA foreign_keys on every SQLite connection
  extensions.py        SQLAlchemy db object
  authz.py             get_owned_or_404, owned_select (data ownership);
                       get_requested_or_404, requested_select (requester side)
  security_headers.py  security headers, CSP, Cache-Control
  request_limits.py    16 KiB body limit for /auth/*
  placeholder.py       pages "/" (landing or vault), "/sharing", "/signing"
  auth/                services (Argon2id), forms, routes, throttle, redirects
  crypto/              AES/DES/RC4 engine, per-copy keys, user RSA key pair (asymmetric.py);
                       Assignment 3: der.py, rsa_sign.py, x509.py, cms.py, signing.py
  signing/             Assignment 3: PDF layer (pdf.py), sign and verify services,
                       JSON routes under /signing/, wrong-password limiter (throttle.py)
  storage/             upload, download and delete service, ciphertext files on disk, routes under /storage/
  templates/           pages, plus the shared header (_app_header.html) and theme switch
  static/              css, js and images for the pages (theme.css holds the colour palette)
docs/
  sharing-api-handoff.md, sharing-frontend.md   key sharing API and page (Assignment 2)
  signing-design.md    signature design decisions K1-K14 and contracts (Assignment 3)
  signing-frontend.md  the signatures page (Assignment 3)
  evidence/            pyHanko output for the sample signed PDFs (Assignment 3 bonus)
  figures/signing/     screenshots used in this README
  Conversation With AI_*  conversation records (PDF and ZIP files)
scripts/               demo seed scripts (seed_sharing_demo.py, seed_signing_demo.py)
tests/                 automated tests (pytest); shared fixtures for the sharing tests: tests/sharing_fixtures.py
init_db.py             creates the tables and the storage folder
run.py                 development server entry point
design.md              design specification of the web interface
crypto_benchmark.csv   benchmark results (default output of tests/test_crypto_performance.py)
```

## Security summary (implemented and tested)

- **Passwords:** Argon2id hashing (`argon2-cffi` default parameters); length 10 to
  128 characters, NFKC-normalized, rejected if it is a common password.
  Usernames are 3 to 32 ASCII characters (`a-z`, `0-9`, `.`, `_`, `-`).
- **Login:** the same failure message for a wrong password and an unknown
  username; `session.clear()` before login (anti-fixation); `strong` session
  protection.
- **Session:** `HttpOnly`, `SameSite=Lax` cookie, `Secure` when
  `SESSION_COOKIE_SECURE=1`; valid for 2 hours and not extended automatically.
- **CSRF:** required for every state-changing request.
- **Rate limiting:** login allows 5 failures per address+username pair and 20 per
  address within 15 minutes; registration allows 10 per address per hour.
  Responds with 429 and `Retry-After`.
- **Headers:** `X-Content-Type-Options`, `X-Frame-Options: DENY`,
  `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, strict CSP (no inline
  scripts/styles), `Cache-Control: no-store` except for static files,
  HSTS only when the `Secure` cookie is enabled.
- **Body size:** `/auth/*` is limited to 16 KiB (413 if larger); other routes
  follow `MAX_UPLOAD_MB`.
- **Access control:** a user's data can only be accessed by its owner through
  `get_owned_or_404` and `owned_select` (every `/storage/` route that reads,
  changes or deletes a record goes through them); data owned by someone else
  and data that does not exist both return 404. An inventory test checks every
  route in `app.url_map` (static files aside): every route outside the public
  ones (`/`, `/auth/login`, `/auth/register`) must require login, and every
  route that changes state must refuse a missing or wrong CSRF token.
- **Secrets:** `.env`, `instance/` and `*.db` files are ignored by Git; tests
  scan responses and logs for passwords, hashes and keys.

## Limitations

Markers: **[T]** proven by automated tests, **[M]** manual observation,
**[K]** design decision (read from the code), **[B]** BLOCKED (cannot be tested
yet).

1. Rate-limit counters live in the memory of a single process: they are lost when
   the server restarts and are not shared between workers. [T]
2. The limiter only reads `request.remote_addr`, so behind a proxy all clients
   appear as one address; a spoofed `X-Forwarded-For` header does not help. [T]
3. Flask-Login's `strong` session protection uses `X-Forwarded-For` to build the
   session identifier; this does not affect the limiter. [M]
4. The session cookie is valid for 2 hours without extension, and logout only
   deletes the cookie (there is no server-side session revocation). [K]
5. IDs of deleted users and files can be reused (SQLite without
   autoincrement), so an old cookie could map to a new user; revisit this if an
   account-deletion feature is added. [M]
6. Forms under `/auth/*` are limited to 16 KiB (413 if larger); other routes are
   limited by `MAX_CONTENT_LENGTH` (50 MB by default). [T]
7. A urlencoded body without Content-Length (chunked) is not rejected, but it is
   truncated at the limit. This was observed on the Werkzeug development server
   [M]; production servers (gunicorn/nginx) have not been tested [B].
8. 413 responses are not rate-limited (the per-request cost is small because the
   body is not read); however, a 413 is not counted as a login attempt. [K, T]
9. CSP is set with `setdefault`, so a route could technically loosen it; the rule
   against doing so exists only in the documentation. [K]
10. The `Server` header from the development server reveals the Werkzeug and
    Python versions. [M]
11. The effect of the CSP has only been tried manually in Safari 26.2 [M];
    Chrome and Firefox [B].
12. The HSTS header and the `Secure` cookie have only been tested through
    configuration settings, not over a real TLS connection. [T, B]
13. Usernames are ASCII only, and the common-password list is small. [T]
14. The application does not keep an audit log (no log of failed logins or
    429s). [K]
15. The schema is created with `create_all()` without migrations. Adding a new
    table needs no reset (`init_db.py` creates what is missing); changing the
    columns of an existing table means recreating the database. [K]
16. Design: DES and RC4 are weak; all three copies contain the same plaintext,
    so data confidentiality is only as strong as the weakest copy; whoever holds
    `.env` and the database can open all data. [K]
17. The mutation figures in the report were run in a sandbox by an AI assistant
    and have not been reproduced on macOS. [M]
18. Only Python 3.9 has been tested. [M]
19. `stored_file.plaintext_sha256` holds an unsalted SHA-256 of the plaintext in
    the database, so whoever has the database can test guesses of low-entropy
    data. `init_db.py` also refuses a database whose `stored_file` table was
    created without that column ("Table 'stored_file' already exists with
    different columns"); delete `instance/app.db` and run it again. [K]

Assignment 3 (signatures):

20. The certificate is self-signed (there is no certificate authority), so
    other PDF readers cannot confirm who the signer is until the certificate
    is trusted manually. MedVault checks the signer against its own accounts
    instead. [K]
21. On a user's **first** signature the certificate's start of validity
    (notBefore) is a few seconds later than the signing time, because the key
    pair is made after the signing time is taken. Adobe Reader then says the
    signer's identity "is not yet valid". MedVault's own check is not
    affected, and later signatures are not affected. [M]
22. The signing time is the server clock, not a trusted timestamp. [K]
23. One signature per PDF; a PDF that is already signed is refused (409). [T]
24. The first signature takes several seconds (key pair generation). [M]
25. `pdfsig` is not part of the Windows build of Poppler, so the third-party
    check used pyHanko instead. [M]

## Team roles

| Member | Responsibility |
| --- | --- |
| Member 1 | Backend, authentication, and database; signing tables and limiter |
| Member 2 | Encryption and decryption algorithms and the key mechanism; DER, RSA signatures, X.509, CMS |
| Member 3 | Storage and API; PDF signing layer, sign and verify services, `/signing` routes |
| Member 4 | Frontend and demo; sharing and signatures pages, demo script, third-party evidence |
