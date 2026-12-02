# MedVault: Assignment 3 (Digital Signature): Member 4 Project Guide

**Role:** Member 4, Frontend & Demo
**Course:** Information Security (I), Group 2
**Estimate in the plan:** about 11 to 12 hours
**Deadline:** Wednesday 2 December 2026, 15.00 (time zone still an open question). **Send the submission package by Wednesday 14.00.**

**Sources**

1. Team plan *"Assignment 3 — Digital Signature: Rencana Kerja Tim"*, Member 4 pages.
2. `serah_terima_member4_dari_member3.md` (1 December 2026): the handoff for the finished API.
3. `docs/signing-design.md` on branch `origin/feature/signing-api` (decisions K1 to K14, contracts).

> **Precedence rule.** Where the plan and the handoff differ, the handoff wins. Where the handoff and the code differ, **the code and its tests win** (the handoff says so itself). Do not change a JSON shape without agreeing it with Member 3.

> The previous Assignment 2 guide that used this file name is in git history: `git show c9ae4ad:project.md`.

---

## 1. What the assignment asks

| # | Requirement | Where it is met |
|---|---|---|
| 1 | A PDF the user uploaded can be signed with the owner's private key. | Sign API (Member 3), your Sign button and dialog |
| 2 | The application can verify the signature. | Verify API, your result panel and upload panel |
| 3 | The signature is **embedded** in the PDF. Bonus: a third-party reader verifies it. | PDF layer (Member 3); **your** evidence from Adobe / `pdfsig` |
| 4 | If the user has no key pair, the application makes one. | `key_created` in the sign response; you tell the user |
| 5 | Libraries only for keys, hashes, encrypt/decrypt and PDF read/write. Sign and verify logic is our own. | Members 2 and 3 |
| 6 | Every design decision is justified. | Report section 2 (you assemble) |
| 7 | Report of at most **2 A4 pages**. | **Your** assembly job |
| 8 | Code on GitHub with meaningful history, plus AI conversations. Unverified AI content counts as plagiarism. | Everyone; **you** collect the AI records |

**Out of scope, do not build:** visible signature appearance, multiple signatures, CA or certificate chain, CRL/OCSP, trusted timestamp or PAdES, non-PDF signing, encrypted PDFs, verification inside the sharing flow, key rotation or export, changes to Assignment 1 and 2 behaviour, UI changes outside `/signing`.

---

## 2. Team status and your branch

| Member | Part | State (on `origin/feature/signing-api`) |
|---|---|---|
| 1 Backend & DB | `signing_key`, `pdf_signature` tables, `SignLimiter`, fixtures, design doc, report section 3, merge | Tables and design doc present |
| 2 Cryptography | DER, RSA PKCS#1 v1.5, X.509, CMS (`app/crypto/`) | Present |
| 3 Storage & API | `app/signing/{pdf,services,routes}.py`, blueprint, tests | Done. Reports 2155 tests passing, then 84 PDF/E2E/tamper tests re-run after a one-line fix (not re-run by us) |
| 4 You | `/signing` page, demo, evidence, report assembly, submission | Not started |

### Branch setup (do this first)

`feature/sharing-frontend` has no signing code, and `origin/feature/signing-api` lacks your two latest sharing commits (`c9ae4ad`, `c35734b`). A trial merge reported no conflicts.

```bash
git switch -c feature/signing-frontend
```

```bash
git merge origin/feature/signing-api
```

```bash
.venv/Scripts/python.exe -m pip install -r requirements.txt
```

```bash
.venv/Scripts/python.exe init_db.py
```

```bash
.venv/Scripts/python.exe -m pytest -q
```

- `pypdf==6.21.4` is a new dependency and is not yet installed in your `.venv`.
- `init_db.py` only adds the two new tables. No need to delete the database.
- `pytest.ini` turns warnings into errors, and code must stay Python 3.9 compatible.
- Restart any running `python run.py` after the merge (a stale server on port 8000 caused 404s last time).

---

## 3. Your files

| File | Action | Rule |
|---|---|---|
| `app/templates/signing.html` | new | Extends `base.html` |
| `app/static/js/signing.js` | new | Stands alone |
| `app/static/css/signing.css` | new | Same look as `/sharing` |
| `app/placeholder.py` | edit | Add `GET /signing`, function `signing_page` |
| `app/templates/placeholder_home.html` | edit | **One** nav link, "Signatures". Nothing else |
| `scripts/seed_signing_demo.py` | new | Follows `scripts/seed_sharing_demo.py` |
| `docs/signing-frontend.md` | new | Short frontend documentation |
| `docs/evidence/` | new | Screenshots and `pdfsig` output |
| Report PDF | assemble | Max 2 A4 pages |

**Do not edit** `storage.js` or `sharing.js` (merge conflicts). Do not edit `app/__init__.py`, `requirements.txt` (Member 3), `app/crypto/` (Member 2) or the models (Member 1).

**Coordinate:** `tests/test_auth_routes.py` pins the exact route table, so adding `/signing` makes it fail until `("/signing", ("GET",))` is listed. The plan says to tell **Member 1** the route name; the handoff says to tell **Member 3**. Tell both, and agree who commits the line.

---

## 4. API contract

All routes need login. POSTs need the `X-CSRFToken` header.

| Method and path | Body | Success |
|---|---|---|
| `GET /signing/documents` | none | `200` your PDFs, newest first |
| `POST /signing/documents/<id>/sign` | JSON `{"password":"..."}` | `201` new signed record |
| `GET /signing/documents/<id>/verify` | none | `200` result for your own record |
| `POST /signing/verify` | multipart, exactly one field `file` | `200` result; nothing stored |
| `GET /storage/<id>/download/AES` | none | PDF download (existing route) |
| `POST /storage/upload` | multipart `kind=document`, `file` | `201 {"id":n}` (existing route) |

### Document list

```json
{"documents":[
  {"id":2,"name":"hasil-lab-signed.pdf","size":17495,"created_at":"2026-12-01T09:05:16.293206Z",
   "signed":true,"signature":{"signed_at":"2026-12-01T09:05:12Z","signer":"alice"}},
  {"id":1,"name":"hasil-lab.pdf","size":607,"created_at":"2026-12-01T09:05:12.780131Z",
   "signed":false,"signature":null}
]}
```

- `signed: true` means **this record is the product of signing**. The original stays `signed: false`.
- A signed PDF uploaded from outside shows `signed: false`; signing it returns `409`.
- `created_at` has microseconds, `signed_at` does not. Reuse the date parsing from `sharing.js`.

### Sign response

```json
{"signed_file_id":2,"name":"hasil-lab-signed.pdf","signed_at":"2026-12-01T09:05:12Z","key_created":true}
```

The same original can be signed twice and makes two copies.

### Verify response (both paths)

```json
{"valid":true,
 "checks":{"integrity":true,"coverage":true,"signer_known":true},
 "signer":{"username":"alice","common_name":"alice"},
 "signed_at":"2026-12-01T09:05:12Z",
 "reason":"ok"}
```

**How to read it**

- The verdict is **only `valid`** (`integrity` AND `coverage`).
- `signer_known` is **not** part of `valid`.
- With `integrity: false`, `signed_at` and both signer fields are `null`.
- With appended content, `signer` is still filled in but `valid` is `false`. Show **"Not valid"** clearly; the signer is only context.
- `valid: true` with `signer_known: false` means "Unknown signer". `common_name` comes from the certificate and is **unverified**: never present it as a username.
- `signed_at` is the server clock, not a trusted timestamp.

### Reason codes and UI text

| `reason` | `integrity` / `coverage` in the tamper tests | English text to use |
|---|---|---|
| `ok` | true / true | The signature is valid. |
| `digest_mismatch` | false / true or false | The document content was changed. |
| `bad_signature` | false / true | The signature does not match. |
| `bad_format` | false / true or false | The signature data is damaged. |
| `unsupported_algorithm` | false | The signature algorithm is not supported. |
| `no_certificate` | false | The signer's certificate was not found. |
| `not_covered` | true / false | The document was changed after it was signed. |
| `multiple_signatures` | true / false | The document contains more than one signature. |

Add a fallback text for an unknown code.

### Errors

Body is `{"error":"..."}` (Indonesian), **except 404 and CSRF 400, which are HTML**. Map by status code and never show server text.

| Status | Sign | Verify | UI behaviour |
|---|---|---|---|
| redirect | login | login | Go to login (`response.redirected`) |
| 400 HTML | CSRF | CSRF | "This page has expired. Reload." |
| 400 JSON | bad password body | not exactly one file, or empty file | Input message; not counted by the limiter |
| 404 | not yours or missing | same (GET) | "Document not found." Reload the list |
| 409 | already signed | n/a | Close dialog, message, reload |
| 413 | signed result over 50 MiB (adds about 16.9 KB) | upload over 50 MiB | "File too large." |
| 422 `Password salah` | wrong password | n/a | **Stay in the dialog**, retype. Counted |
| 422 other | PDF cannot be processed | not a PDF, damaged, or **no signature** | Sign: close dialog. Verify: "No signature found, or the file cannot be read." |
| 429 + `Retry-After: 900` | 5 wrong passwords in 15 min | n/a | Disable submit with a countdown. Even the right password is refused |

The two sign-side 422 cases share a status, so they can only be told apart by the `error` string: compare `body.error === "Password salah"` to choose "stay in dialog". This is the one place where the server text is read (never displayed).

---

## 5. Task breakdown and acceptance criteria

### T1: Page skeleton (`/signing`)

- [ ] `signing_page` route: `@login_required`, renders HTML only.
- [ ] One "Signatures" nav link in the vault. Also give the new page links back to the vault and sharing.
- [ ] Three areas: (a) your PDF list with name, size, date, "Signed by …" or "Not signed"; (b) verification result panel; (c) "Verify a PDF" upload panel.
- [ ] Loading, empty and error states for the list. Empty state links to the vault upload.
- [ ] CSRF hidden input; no inline script or style; `textContent` only; readable on narrow screens.
- [ ] **Done when:** the page opens after login and lists documents, no CSP violations, the nav link shows, existing page tests pass.

The plan suggests a mock mode (`?mock=1` or `signing.mock.js`) until the API exists. **The API exists, so build against it directly** and there is no mock to remove. Confirm with the team, because the plan's wording says "lists from mock JSON".

### T2: Signing flow

- [ ] "Sign" button only on `signed: false` documents.
- [ ] Password dialog with: *"Your password unlocks your signing key for this one signature. It is not stored."*
- [ ] First time: *"A signing key will be created for you the first time."*
- [ ] While sending: disable button and field; show "Signing..." (plus "Creating your signing key..." first time).
- [ ] Always clear the password field, success or failure. No global variable, `localStorage` or DOM attribute holds it.
- [ ] On 201: close, reload list, show name and time, announce `key_created`, offer Download.
- [ ] Download on signed records via `/storage/<id>/download/AES`.
- [ ] Every error row in section 4 handled with an English message.
- [ ] Optional: disable Sign after success to avoid accidental duplicates.

**Gap to resolve:** no endpoint says whether the user already has a signing key. If any listed document is signed by this user, they have one. If none is, they may or may not (they could have deleted the signed record). So word it conditionally, for example *"If you don't have a signing key yet, one will be created."*, or ask Member 3.

### T3: Verification flow

- [ ] "Verify" on signed records calls the GET route.
- [ ] Show **Valid / Not valid**, then Integrity, Coverage and Signer, each with a tick or cross **and text** (not colour only), signer name or "Unknown signer", signing time, mapped reason.
- [ ] "Verify a PDF" panel: multipart `file`, do **not** set `Content-Type` yourself; same result component; help text says nothing is saved.
- [ ] Note under results: *"Signer identity is checked against MedVault accounts. Other PDF readers may show the certificate as unverified because it is self-signed."*
- [ ] "Unknown signer" and "signature intact but not covering the whole file" look different and are not misleading. (The plan calls the second "valid but not fully covered"; in the API that case is `valid: false`, so show it as **Not valid**.)
- [ ] `aria-live` for status, focus managed in dialogs, fully keyboard operable.
- [ ] Clear an old result before a new check, so a stale "Valid" never stays beside another file.

### T4: Demo data (`scripts/seed_signing_demo.py`)

- [ ] Two demo users; sample PDFs: one signed, one unsigned, one with a changed byte.
- [ ] No real passwords or private keys in the script. Password from an environment variable, or random and printed once. (This differs from the sharing seed, which hardcodes one.)
- [ ] Idempotent; runs only when you run it.
- [ ] One downloadable sample PDF without personal data for the third-party demo.
- [ ] **Done when:** it runs twice without error or duplicates, and `/signing` shows every demo case.

Notes: the tampered record is not a signing product, so it lists as `signed: false` with no Verify button. Demonstrate it by **uploading the file in the Verify panel**, and have the script write it to disk. `tests/signing_support.py` has helpers (`make_pdf`, `flip_page_text`, `append_incremental_update`).

### T5: Third-party reader evidence (bonus)

- [ ] Download a signed PDF, open it in Adobe Acrobat Reader, screenshot the signature panel, write down the exact status.
- [ ] Save `pdfsig <file>` (poppler) output.
- [ ] Repeat both for a one-byte-changed PDF.
- [ ] Store in `docs/evidence/`, with no personal data or secrets.
- [ ] If a tool is unavailable, say so. Never substitute a claim. "Identity unknown" is **not** "verified".

On this laptop `pdfsig` is not on the PATH and no Adobe folder was found under Program Files, so install them or use a teammate's machine. "Issuer is unknown" is expected (self-signed, K5).

### T6: Report assembly (max 2 A4 pages)

| Section | Content | Writer |
|---|---|---|
| 1 | Why signatures are needed; who signs and verifies what | **You** |
| 2 | One decision table: decision, reason, rejected alternative, one sentence each | Rows from Member 2 (crypto), Member 3 (PDF, storage), **you (UI, K13)**; you merge |
| 3 | Analysis: what can go wrong, does the design hold, why this analysis | Member 1 (ask early) |
| 4 | Evidence | **You**, from real results only |

- [ ] Export to PDF and count pages **on the export**; cut the weakest part if over.
- [ ] A non-author checks every claim and number against its source.
- [ ] No claim about anything not actually run.

The plan refers to a page budget per section ("bagian 14") that is on the General Info tab, which is not in the PDF you have. Get it from the team.

### T7: Documentation and submission

- [ ] `docs/signing-frontend.md`: page structure, API used, states and error messages, how to run the demo.
- [ ] Collect AI conversation links and screenshots from all four members; check the links open; screenshots show no `.env`, password or key; never create or edit screenshots.
- [ ] Package: repo link, graded branch, report PDF, AI links and screenshots.
- [ ] Wednesday morning: full demo once from a **new database**, confirm no mock code, send by **14.00**.
- [ ] **Done when:** Member 1 has checked the package.

If you use an exported session as your AI record, review it first: it can contain your email, local paths and demo passwords.

---

## 6. Reusing the sharing page

| From | Reuse |
|---|---|
| `app/placeholder.py` `sharing_page` | Route shape |
| `sharing.html` | Header, panels, dialogs, CSRF input, `data-*` URLs |
| `sharing.js` | `api()`, `csrfToken()`, `busy()`, `el()`, date parsing, countdown. **Copy**, don't edit the original |
| `sharing.css`, `storage.css` | Classes and dialog styles |
| `tests/test_sharing_page.py` | Pattern for a page test |
| `git show c9ae4ad:docs/sharing-frontend.md` | Pattern for your doc (the file was removed in `c35734b`) |

Two changes to the copied `api()`: allow a `FormData` body (no `Content-Type`, no `JSON.stringify`), and keep the server's `error` string on the thrown error so the wrong-password case can be detected.

---

## 7. Test scenarios

| # | Scenario | Manual UI check |
|---|---|---|
| 1 | First signature creates a key; record is valid | Key message, new record, Verify shows Valid |
| 2 | Signing a signed record: 409; key reused | No Sign button; second signature says no new key |
| 3 | Wrong passwords, then 429 | Stays in dialog 5 times, then countdown |
| 4 | **Adobe Reader (manual, yours)** | T5 |
| 5 | Tamper matrix | Upload changed files; each looks different |
| 6 | Verifying uploaded PDFs | Valid, unknown signer, unsigned (422) |
| 7 | Another user or anonymous gets nothing | `/signing` redirects to login; others' ids give 404 |
| 8 | Deleting records | Deleting the signed record removes it; deleting the original keeps the signed copy |
| 9 | Large PDFs | Loading indicator stays; Member 3 measured 49.96 MiB at 6.9 s sign, 1.8 s verify |
| 10 | `init_db` registers the two tables | Run `init_db.py` |

Scenario numbering comes from `tests/test_signing_e2e.py`.

Also check: expired session, bad CSRF token, empty file, file over 50 MiB, double-click on submit, keyboard only, 375 px width.

---

## 8. Suggested order (deadline is close)

| When | Work |
|---|---|
| Tuesday, first | Branch setup, T1; message Members 1 and 3 about the route; ask Member 1 for section 3 and members 2 and 3 for decision rows; ask everyone for AI records |
| Tuesday | T2, T3, then T4 |
| Tuesday evening | T5 evidence, `docs/signing-frontend.md`, report sections 1 and 4 |
| Wednesday morning | Assemble report, peer check, clean-database demo run |
| Wednesday by 14.00 | Send the package |

If time runs short: T1 to T3, the report and the submission come first; the bonus (T5) comes after them.

---

## 9. Rules to keep

- No inline script or style. Server data only through `textContent`.
- Password: cleared right after sending; never in a URL, storage or log.
- No automatic POST retries (a retry could create a second signed copy).
- Add files to git one by one; never commit `.env`, the database, keys or real data.
- Report only what really happened.

## 10. Open items to ask the team

1. Who adds the `/signing` line to `tests/test_auth_routes.py`?
2. Is skipping the mock mode acceptable?
3. How should the "no signing key yet" sentence be decided?
4. General Info tab: sections 12 and 14 (scenarios and report page budget).
5. Lecturer questions Q1 to Q4 in `docs/signing-design.md` (library use, report page limit, deadline time zone). Any answers?
