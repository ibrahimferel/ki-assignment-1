# Signing design (Assignment 3: digital signature)

Status: **initial version (M1-CP1), updated in M1-CP2**. The two new tables
of section 5 (Contract 2) are implemented in `app/models.py`; everything
else described here is still a plan. The decisions K1 to K14 are the team's
proposals; they are confirmed at the kickoff and this file is updated when
that happens.

Author: Member 1 (Backend and Database). Read by: Members 2, 3 and 4.

## 1. What the assignment asks

1. Extend the same MedVault application. A PDF that a user uploaded can be
   signed digitally with the private key of the owner of the document.
2. The application can verify that signature.
3. The signature is **embedded** in the PDF file. Bonus: a third-party PDF
   reader can verify it.
4. If the user has no key pair yet, the application makes one.
5. Libraries may be used to make key pairs, compute hashes, encrypt and
   decrypt, and to read and write PDF files. The signing and verification
   **logic must be our own**.
6. Every design decision must be justified.
7. A separate report of at most 2 A4 pages: why signatures are needed and who
   signs and verifies what; the justification of each meaningful decision;
   an analysis of what can go wrong when signing and verifying, and whether
   the design holds.
8. All code is pushed to GitHub with a regular, meaningful commit history.
   The AI conversation is handed in too. Unverified AI content counts as
   plagiarism, so every claim in this project must come from a command that
   was really run.

## 2. Out of scope (on purpose)

Visible signature appearance, several signatures in one PDF, a Certificate
Authority or certificate chain, CRL or OCSP, a trusted timestamp (TSA) or
PAdES, signing formats other than PDF, encrypted PDFs and interactive forms,
verification inside the sharing flow, rotating or exporting the signing key,
any change to the behaviour of Assignments 1 and 2, any change of the KDF,
database migrations, HTTPS, and UI changes outside the new `/signing` page.

## 3. Who builds what

| Member | Part | Files |
| --- | --- | --- |
| 1. Backend and Database | two new tables, `SignLimiter`, test fixtures and sample PDFs, integration tests, this document, the "Analysis" part of the report, the merge | `app/models.py`, `app/database.py`, `app/authz.py` (if needed), `app/signing/__init__.py` (empty), `app/signing/throttle.py`, `tests/`, `docs/signing-design.md`, `README.md` |
| 2. Cryptography | DER, RSA PKCS#1 v1.5 with SHA-256, self-signed X.509, CMS SignedData (detached), the interface of contract 1 | `app/crypto/` |
| 3. Storage and API | PDF layer (placeholder, ByteRange, embed and read a signature) with pypdf, sign and verify services, the `/signing` blueprint and JSON routes; the only owner of `app/__init__.py` and `requirements.txt` | `app/signing/pdf.py`, `services.py`, `routes.py`, `app/__init__.py`, `requirements.txt` |
| 4. Frontend and Demo | the `/signing` page, the sign and result dialogs, the demo script, proof from a third-party reader, the report assembly | static files and templates for signing, and the `GET /signing` page route (see F6) |

## 4. Design decisions K1 to K14

Proposals from the team plan. "Rejected" lists what we looked at and did not
choose. The questions in section 6 may still change K4 and K11.

| ID | Decision | Reason | Rejected |
| --- | --- | --- | --- |
| K1 | Only records of kind `document` that are PDF, not yet signed, not encrypted, at most 50 MiB (the existing upload limit; see F1). | A PDF is the only format the assignment asks for. Leaving out encrypted and already signed files keeps the embed step simple: we rewrite a plain PDF once and never touch an existing signature. | Any file type: not asked, and there is no embedding method for it. Encrypted PDFs: their encryption dictionary and encrypted strings would have to be handled, which is out of scope. |
| K2 | The signing key is separate from the sharing key. It is a new RSA-3072 key pair used only for signatures, made at the first signing and kept in the new table `signing_key`. The private key is PKCS#8 encrypted with the user's password, the same scheme as `generate_user_keypair` (scrypt N = 2^14, NFKC then UTF-8). Table `user_key` (RSA-OAEP, Assignment 2) does not change. | One key should serve one purpose. The `user_key` private key opens share keys; using it to sign too would tie two unrelated features to one secret. Making the key at the first signing meets "create a key pair if the user has none" and leaves registration and login (Assignments 1 and 2) untouched. | Reuse `user_key`: mixes two uses and makes signing depend on Assignment 2 code. Make the key at registration: changes the register flow and needs a backfill for existing accounts. |
| K3 | Format: a PDF signature dictionary with `/Filter /Adobe.PPKLite`, `/SubFilter /adbe.pkcs7.detached`, `/ByteRange` and `/Contents` (hex). The content is a CMS SignedData, detached, with SHA-256 and RSA PKCS#1 v1.5. Signed attributes: contentType, messageDigest, signingTime. The signer's certificate is embedded. | This is the standard layout for an embedded PDF signature, so it is the one a third-party reader can be expected to understand (the bonus). Detached means the digest is taken over the bytes of the PDF outside `/Contents`, so the signature does not have to contain itself. PKCS#1 v1.5 is simpler to write from scratch than RSASSA-PSS (no MGF1, no salt). | A private signature format stored in our own metadata: no third-party reader could check it. PAdES: out of scope. RSASSA-PSS: more code to write by hand for no gain here. |
| K4 | What we write ourselves: EMSA-PKCS1-v1_5, the RSA operations, DER, X.509, CMS, ByteRange, the coverage check and the verification decision. Libraries only for RSA key generation, SHA-256, PKCS#8 encryption and reading and writing PDF (pypdf). Forbidden in application code: the `cryptography` pkcs7 builder, x509 `CertificateBuilder.sign`, `Crypto.Signature.pkcs1_15`, pyHanko and endesive. External tools (`cryptography`, `openssl`, `pdfsig`) only in tests, as independent checkers. | The assignment says the signing and verification logic must be ours. A test that checks our output with a different implementation is stronger evidence than a test that only checks our code against itself. | pyHanko, endesive and the library builders: they do the signing logic for us. Open question: whether a library for ASN.1 is allowed (Q2). |
| K5 | One self-signed X.509 v3 certificate per user: subject `subject C=ID, ST=Jawa Timur, L=Surabaya, O=MedVault, OU=Digital Signature, CN=<username>`, valid for 5 years, serial number of 16 random bytes. | A CMS signature normally carries a certificate so that a verifier can find the public key, and PDF readers expect one. Self-signed because a Certificate Authority is out of scope. A random serial number makes two certificates differ even for the same name. | Public key without a certificate: the signer information in CMS refers to a certificate. A CA or chain: out of scope. |
| K6 | The signed PDF is saved as a NEW record (name `<name>-signed.pdf`) through `create_record`, plus one row in `pdf_signature`. The original file is not changed. | It reuses the Assignment 1 storage path as it is (three ciphertext copies, MAC, plaintext hash). The signature covers exact bytes, and `decrypt_record` checks the stored hash, so the file that comes back is the file that was signed. The original stays available. | Overwrite the original: not reversible, and shared copies made from it would no longer match. Store the signature next to the file: the assignment asks for an embedded one. |
| K7 | Verification gives three checks. integrity: the CMS signature is valid for the digest of the signed bytes. coverage: ByteRange covers the whole file except the content of `/Contents`, with no extra bytes after it, and there is exactly one signature. signer: the fingerprint of the certificate key matches a `signing_key` row. `valid` is integrity AND coverage. | Integrity alone does not catch content appended after signing; coverage does. The signer check says who it is. It is reported separately because a PDF signed elsewhere, or by a user who no longer exists, can be valid without matching a row (see K9). | One yes/no answer: hides the reason. Making signer part of `valid`: every PDF from outside would count as invalid. |
| K8 | The password is typed at every signing (NFKC then UTF-8), used once and thrown away. At most 5 wrong passwords per user per 15 minutes, then HTTP 429. | The private key can only be opened with the password. Nothing that opens the key is kept in the session or in memory, so someone who steals a session cookie still cannot sign without the password, and the limit slows down guessing it online. | Keep the opened key in the session: key material outside the encrypted column. Sign with a key wrapped by MASTER_KEY: the server could then sign for any user. No limit: a stolen session could guess the password freely. |
| K9 | Two ways to verify: a stored document of one's own, and an uploaded PDF that is only checked and not saved. | The owner checks their own documents; anyone can check a PDF that came from elsewhere without putting it in the vault. | Stored documents only: a PDF from outside could not be checked. Verification in the sharing flow: out of scope. |
| K10 | One signature per PDF. A PDF that already has a signature is refused with 409. | Several signatures are out of scope, and the coverage rule of K7 (the whole file is covered) is only simple for exactly one signature. | Several signatures: needs incremental updates and a rule for what each one covers. |
| K11 | PDF library: pypdf (pikepdf as a fallback). The file is fully rewritten only if it has no signature yet. | The assignment allows a library for reading and writing PDF. Rewriting is harmless on an unsigned file because there is nothing to break. An already signed file is refused (K10), never rewritten. | Writing PDF structures by hand: much more work for no gain in the signing logic. Incremental update only: possible later, more complex now. Open question: Q1. |
| K12 | The signing time comes from the server clock (UTC). It is not a trusted timestamp. | A trusted timestamp needs a timestamp authority, which is out of scope. The time is a claim of the signer and the report must say so. | A trusted timestamp (TSA or PAdES-T): out of scope. The browser's clock: the client controls it. |
| K13 | The user interface is a new page, `/signing`. | The assignment does not ask for changes in the existing pages, and a new page keeps Assignments 1 and 2 as they are. The existing CSP allows no inline script or style, so the page uses external files. | Adding the controls to the vault or sharing page: changes pages that were already delivered. |
| K14 | The database gets only two new tables. Existing tables do not change. `EXPECTED_TABLES` is updated. | There are no migrations: `db.create_all` only adds new tables, and `init_db.py` refuses an old table whose columns differ. So a new column on an old table would force everyone to delete the database. | A flag such as `is_signed` on `stored_file`: changes an old table. A migration: out of scope. |

## 5. Contracts between the members

Do not change a contract silently: report the problem to Member 1 so the team
can talk about it. Column types follow the existing models (`UserKey`,
`SharedCopy`): `db.Column`, named constraints, `ondelete` with
`passive_deletes=True`, naive UTC times, `bytes` in `LargeBinary` columns.

### Contract 1: crypto interface (provided by Member 2)

```
create_signing_identity(password, common_name)
    -> (public_pem, encrypted_private_pem, certificate_der)
sign_digest_cms(digest, encrypted_private_pem, certificate_der, password,
                signing_time) -> bytes
verify_digest_cms(cms_der, digest)
    -> SignatureCheck(valid, reason, certificate_der, signing_time)
certificate_info(certificate_der)
    -> CertificateInfo(common_name, not_before, not_after, public_key_pem,
                       key_sha256)
```

`reason` is one of: `ok`, `bad_format`, `digest_mismatch`, `bad_signature`,
`unsupported_algorithm`, `no_certificate`.

### Contract 2: tables (provided by Member 1, used by Member 3)

`signing_key` (model `SigningKey`): one row per user.

| Column | Type | Rules |
| --- | --- | --- |
| `user_id` | integer, PK | FK `user.id`, ON DELETE CASCADE |
| `public_key_pem` | blob | NOT NULL; `bytes`, like `user_key.public_key_pem` |
| `encrypted_private_key` | blob | NOT NULL; `bytes`, PKCS#8 encrypted with the user's password |
| `certificate_der` | blob | NOT NULL; the self-signed certificate |
| `key_sha256` | string(64) | NOT NULL, unique; fingerprint of the public key |
| `created_at` | datetime | NOT NULL, filled by the application |

`pdf_signature` (model `PdfSignature`): one row per signed record.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | integer, PK | automatic |
| `signed_file_id` | integer | NOT NULL, unique; FK `stored_file.id`, ON DELETE CASCADE |
| `source_file_id` | integer | NULL allowed; FK `stored_file.id`, ON DELETE SET NULL |
| `signer_id` | integer | NOT NULL; FK `user.id`, ON DELETE CASCADE |
| `signed_at` | datetime | NOT NULL |
| `digest_sha256` | string(64) | NOT NULL |

Constraint: CHECK `source_file_id` is not equal to `signed_file_id`. Both
tables are added to `EXPECTED_TABLES` in `app/database.py`.

#### As implemented (M1-CP2)

Choices that the contract leaves open, made in `app/models.py`:

| Topic | Choice |
| --- | --- |
| Constraint names | `fk_signing_key_user_id`, `uq_signing_key_key_sha256`, `fk_pdf_signature_signed_file_id`, `fk_pdf_signature_source_file_id`, `fk_pdf_signature_signer_id`, `uq_pdf_signature_signed_file_id`, `ck_pdf_signature_distinct_files` |
| Indexes | `ix_pdf_signature_source_file_id` and `ix_pdf_signature_signer_id`. No index for `signed_file_id`: its unique constraint already serves lookups. |
| `signed_at` | NOT NULL, **no default**. The signing service sets it, to the same time that goes into the signature. |
| CHECK with a NULL source | `source_file_id != signed_file_id` is NULL when the source is NULL, and SQLite accepts that, so a signature without a source row is allowed. |
| Relationships | `User.signing_key` (one), `User.signatures`, `StoredFile.signature` (one), `StoredFile.derived_signatures`, `SigningKey.user`, `PdfSignature.signed_file`, `.source_file`, `.signer`. `StoredFile` names its foreign key explicitly because `pdf_signature` has two foreign keys to it. |
| Cascades | All new relationships use `passive_deletes=True`, like the existing ones: the database does the cascade. The ciphertext files of a deleted record are still removed by `delete_record`, not by the cascade. Cascade and SET NULL behaviour is tested in Task 5. |

### Contract 3: PDF layer (provided by Member 3)

`app/signing/pdf.py` offers `prepare_for_signing`, `embed_signature`,
`extract_signature` and the exception `PdfError`. The arguments and return
values are defined by Member 3; this file only records the names.

### Contract 4: JSON API (provided by Member 3)

| Method and path | Body | Success |
| --- | --- | --- |
| `GET /signing/documents` | none | list of documents; the shape is defined by Member 3 |
| `POST /signing/documents/<id>/sign` | `{"password": "..."}` | 201 |
| `GET /signing/documents/<id>/verify` | none | verification result |
| `POST /signing/verify` | multipart field `file` | verification result |

Errors: 400, 404 (the same answer for "does not exist" and "belongs to
someone else"), 409, 413, 422 and 429 with a `Retry-After` header. Downloads
use the existing route `/storage/<id>/download/AES`. The page `GET /signing`
belongs to Member 4 (F6).

## 6. Questions for the lecturer (not answered yet)

Member 1 sends these. Until an answer arrives, the decisions below keep the
proposal as written.

- **Q1.** May we use pypdf to read and write the PDF structure? (K4, K11)
- **Q2.** May we use a library for ASN.1 and DER, or must the encoder and
  decoder be our own? (K4; the plan assumes our own.)
- **Q3.** Do the attached AI conversation records count in the 2 page limit
  of the report?
- **Q4.** In which time zone is the deadline (Wednesday 2 December 2026,
  15.00)?

## 7. Notes from reading the existing code (M1-CP0)

Each note says where it comes from. None of them was tested by running code;
the ones that matter are measured or tested in the task named in the note.

- **F1. The 50 MiB limit is not exact.** `MAX_CONTENT_LENGTH` (default 50 MiB,
  setting `MAX_UPLOAD_MB`) limits the whole request, and `create_record`
  refuses plaintext above `max_file_bytes()`, which is the same number. A
  signed PDF is bigger than its source (the reserved `/Contents` area, and
  the full rewrite by pypdf). A source close to the limit may therefore be
  signed but then fail to be stored as a new record (`UploadTooLarge`, 413).
  `POST /signing/verify` also carries multipart overhead. Sizes are measured
  in Task 7; K1 states the effective limit once it is known.
- **F2. Upload accepts encrypted and already signed PDFs.** `validate_upload`
  checks the extension, `%PDF-` at the start and `%%EOF` in the last 1024
  bytes, nothing more. K1 and K10 must be enforced in the signing layer
  (Member 3). Contract 4 does not say which status an encrypted PDF gets;
  ask Member 3. A PDF without `%%EOF` is refused by upload, so test fixtures
  of that kind must be saved with `create_record` directly, not through the
  API.
- **F3. The security inventory uses an anonymous client.** `stuck_at_400` and
  `open_routes` in `tests/test_security_inventory.py` never log in, so they
  stop at the login redirect and say nothing about body validation of the
  new routes. Task 6 adds checks for a logged-in user.
- **F4. `check`, open the key, `record_failure` is not atomic.** Parallel
  requests can pass `check` before any of them has recorded a failure, so
  more than 5 password attempts could get through. `UnlockLimiter` avoids it
  by counting in one locked step. The choice is made in CP3. The existing
  limiters keep their counts in the memory of one process (README limitation
  1); `SignLimiter` is expected to do the same, confirmed in CP3.
- **F5. The test key pool has 3 keys.** The pool in `tests/conftest.py` wraps
  after three keys per test. If the signing key comes from the same pool, the
  first user's signing key can equal the first user's sharing key, and more
  than 3 key creations in one test can collide on the unique `key_sha256`.
  `create_signing_identity` must also call `asymmetric._generate_rsa_key()`
  through the module attribute, or the test patch is bypassed. Decided in
  CP4, together with Member 2.
- **F6. The page route.** `GET /signing` is Member 4's and goes in
  `app/placeholder.py`, next to the existing `/sharing` page. That file is not
  Member 1's, so it is not touched here. The exact route table in
  `tests/test_auth_routes.py` has to list it (Task 6).
- **F7. Package layout.** `app/signing/__init__.py` stays empty. The
  blueprint is imported from `app.signing.routes`, in `app/__init__.py`
  (Member 3).
- **F8. Dangling links.** `README.md` and the docstrings of `app/models.py`,
  `app/authz.py`, `app/request_limits.py` and `tests/sharing_fixtures.py`
  still point to `docs/sharing-design.md`, `docs/data-model.md` and
  `docs/auth-integration.md`. Commit `8f4c778` removed those files. They are
  not restored. Noted for Task 8.
- **F9. Impact on existing tests.** `tests/test_models.py` compares the table
  names with `EXPECTED_COLUMNS` and has other table lists, so it changes in
  CP2 together with `tests/test_init_db.py`.

## 8. Test baseline

Reported by Ibrahim Ferel, not run by the assistant: branch
`feature/sharing-frontend`, commit `414fe0a`, Python 3.9.6 on macOS, command
`python -m pytest -q`: **1593 passed in 84.65 s** (1:25 in total).
`pytest.ini` has `filterwarnings = error`, so a new warning fails a test. All
code stays compatible with Python 3.9. The count is taken again in Task 8.

## 9. Still to be written

Added in later checkpoints: the `SignLimiter` usage example (Task 3), the
fixtures (Task 4), the constraint and cascade tests (Task 5), the route
table and security inventory (Task 6), the end-to-end and tamper results and
timings (Task 7), final decisions, routes, limitations and the Analysis
draft (Task 8).
