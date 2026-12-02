# Signing frontend (Assignment 3, Member 4)

What was built for the signatures page, how it behaves, and how to demo it.
The plan is in [`project.md`](../project.md); the backend decisions are in
[`signing-design.md`](signing-design.md).

## 1. Files

| File | Status | Purpose |
|---|---|---|
| `app/templates/signing.html` | new | Document list, upload panel, result panel, sign dialog |
| `app/static/js/signing.js` | new | All behaviour; stands alone (does not use `sharing.js`) |
| `app/static/css/signing.css` | new | Page styles on top of `storage.css` |
| `app/placeholder.py` | changed | `GET /signing` (`main.signing_page`, login required) |
| `app/templates/placeholder_home.html` | changed | One "Signatures" nav link |
| `scripts/seed_signing_demo.py` | new | Demo users and sample PDFs |
| `tests/test_signing_page.py` | new | Page tests |
| `tests/test_auth_routes.py` | changed | `/signing` added to the pinned route table (tell Members 1 and 3) |
| `tests/test_security_inventory.py` | changed | Member 3's route filter narrowed from `/signing` to `/signing/` so the page is not counted as an API route (tell Member 3) |

No mock mode was built: the real API already existed.

## 2. Page structure

The page has two tabs, **Sign a document** and **Verify a signature**. They are
separate because they answer different questions: "put my name on this" and
"can I trust this file". The address ends in `#sign` or `#verify`, so a
reload or a shared link opens the same tab. The tabs follow the ARIA tab
pattern: arrow keys switch between them.

- **Sign tab**
  - **Documents** are split into "Ready to sign" and "Signed copies", each with
    a count. Rows show a PDF badge, name, size, date and status chip.
    - Unsigned rows have **Sign**.
    - Signed rows have **Verify** (which opens the Verify tab with the result)
      and **Download**.
  - **How it works:** three steps (pick, confirm with password, get a signed
    copy), so the password prompt and the new "-signed.pdf" file are not a
    surprise.
  - After a signature, the banner offers **Verify it** and **Download signed
    PDF**.
- **Verify tab**
  - A large **drop zone**: drag a PDF onto it, or click it to open the file
    chooser. It is a `<label>` for the real file input, so keyboard and screen
    reader use stay the same. It highlights while a file is dragged over it.
    The check starts as soon as a file is chosen, because checking saves
    nothing. A card then shows the file name and size with **Check again**. A
    file dropped beside the zone is ignored instead of opening in the browser.
  - The **result** panel sits next to the drop zone on wide screens and below
    it on phones, where it scrolls into view. It has three states:
    - **Idle:** explains the three checks.
    - **Checking:** a spinner.
    - **Result:** a large coloured verdict, three check cards (Integrity,
      Coverage, Signer) and the signer and time.
- **Sign dialog:** lock icon, the document as a file chip, explanation, a
  highlighted first-key note, password field, status, errors.

### Shared header and motion layer

- **Shared header:** `templates/_app_header.html` is the header for the vault,
  sharing and signatures pages. It always shows "Your vault · Sharing ·
  Signatures" and marks the current page from `request.endpoint`.
- **`css/motion.css`:** movement and light on top of the existing styles, on
  all three pages:
  - a slow drifting glow behind the page;
  - the logo line draws itself;
  - nav links get a sliding underline;
  - panels, cards and list rows rise in with a short stagger;
  - hover lift and a pointer-following light on cards;
  - a shine sweep on primary buttons;
  - dialogs scale in over a blurred backdrop;
  - error messages shake.

  On the signatures page:
  - the drop-zone icon floats, and pulses while a file is dragged over it;
  - a sweep runs over the zone while a file is being checked;
  - the result arrives in order: verdict and icon pop, then the three check
    cards one by one, then signer and time.
- **`js/motion.js`:**
  - panels below the first screen fade up when scrolled to
    (IntersectionObserver);
  - cards get a light that follows the mouse.

  It sets positions through the CSSOM (`style.setProperty`), which the
  content security policy allows, and never writes inline style attributes.
- **Reduced motion:** with `prefers-reduced-motion`, all of it is switched off:
  animations and transitions end at once, and the script does nothing.

### Colours and light mode

- **`css/theme.css`** holds the whole palette as tokens (`--panel`,
  `--accent`, `--coral`, `--ok`, `--bad`, …), with a dark and a light set.
  `storage.css`, `storage-refinements.css`, `sharing.css`, `signing.css` and
  `motion.css` contain no hex colours any more; a test checks this.
- **Two brand colours:**
  - **Teal** for actions.
  - **Coral** as the warm second colour: heading dots, the second background
    glow, the nav underline and active-tab gradient, the avatar, "Ready to
    sign" count, step numbers, PDF badges and the sign dialog icon.

  Coral is an orange-red, kept separate from the "Not valid" red, which
  always comes with ✗ and words.
- **Light mode:**
  - The sun/moon button in the shared header switches theme.
  - `js/theme.js` runs in `<head>` before the stylesheets, so the page never
    flashes in the wrong colours.
  - With no saved choice the page follows the system setting.
  - The choice is a display preference stored in `localStorage` (no record
    data).
  - Colours fade between themes, except on first load.
- **Login, register and landing** use the same palette and toggle
  (`templates/_theme_toggle.html`). Their photo areas (the landing hero and
  the image beside the forms) keep the dark colour set in light mode, because
  their text sits on a darkened photo. In light mode the hero is a dark
  banner with rounded bottom corners above the light page. The teal promo
  card on the landing page looks the same in both themes.
- `tests/test_auth_routes.py` pins the scripts each public page may load;
  `theme.js` was added there (tell Member 1).

## 3. API used

| Call | Used for |
|---|---|
| `GET /signing/documents` | list |
| `POST /signing/documents/<id>/sign` `{"password"}` | sign |
| `GET /signing/documents/<id>/verify` | verify a saved record |
| `POST /signing/verify` (multipart `file`) | verify an upload |
| `GET /storage/<id>/download/AES` | download |

POSTs send `X-CSRFToken`. Nothing is retried automatically, because a retried
sign request could create a second signed copy.

## 4. Verification result

| `valid` | `signer_known` | Shown as |
|---|---|---|
| true | true | green "Valid" |
| true | false | yellow, dashed border, "Valid, but unknown signer" |
| false | any | red "Not valid" |

- Only `valid` decides the verdict.
- Integrity, Coverage and Signer each show a symbol **and** words.
- When the document is not valid but integrity passed, the signer is labelled "Signer of the signed part".
- When integrity failed, signer and time are "Not available".
- A certificate name for an unknown signer is labelled "not verified".
- Reason codes are mapped to English text, with a fallback for unknown codes.
- A new check or a new file choice clears the old result.

## 5. States and error messages

| Situation | Behaviour |
|---|---|
| Wrong password | Stays in the dialog, field cleared |
| 429 | Submit disabled with a countdown from `Retry-After`, also after reopening the dialog |
| 409 / 404 / 413 / other 422 on sign | Dialog closes, banner message, list reloads |
| 422 on verify | "No signature found, or the file cannot be read." |
| Empty, oversized or non-PDF upload, or several files dropped | Message before sending |
| CSRF failure (400 HTML) | "This page has expired. Reload the page and try again." |
| Session ended | Redirect to login |
| Network or server error | Message; no retry |

The server returns 422 for both a wrong password and an unreadable PDF. The page
compares the fixed `error` string `Password salah` to tell them apart. Server
text is never displayed.

## 6. Security rules

- No inline script or style; no `innerHTML`; no browser storage (tested).
- The password is read into the request body and the field is emptied at once. It is also cleared when the dialog closes and when the page returns from the back/forward cache.

## 7. Known limitations

- No endpoint says whether the user has a signing key. The "a key will be created" note is hidden only when one of the listed documents proves a key exists.
- The same original can be signed again; each signature makes a new copy.
- A signed PDF uploaded to the vault shows "Not signed" (it is not a signing product); signing it returns 409. Check it with the upload panel.
- Download is a plain link, so a server error would show as raw text.
- The signing time is a clock reading, not a trusted timestamp.
- The first signature took about 15 seconds on the development laptop (key creation). Warn the audience in the demo.
- The 429 countdown is kept in page memory; the server still enforces the limit after a reload.

## 8. Demo

```bash
.venv/Scripts/python.exe scripts/seed_signing_demo.py
```

```bash
.venv/Scripts/python.exe run.py
```

Set `MEDVAULT_DEMO_PASSWORD` first to choose the password; otherwise a random
one is printed once. A second run changes nothing. Sample PDFs are written to
`instance/demo-signing/`.

1. Log in as `sign-bob`, open `/signing`, sign `demo-referral.pdf` (key is created).
2. Verify the new record: Valid. Download it.
3. Upload `tampered.pdf`: Not valid, content changed.
4. Upload `appended.pdf`: Not valid, not fully covered.
5. Upload `unknown-signer.pdf`: Valid, but unknown signer.
6. Upload `original.pdf`: no signature found.
7. Log in as `sign-alice` and verify Bob's downloaded file: signer `sign-bob`.

## 9. Verification done

Checked in the built-in browser against a throwaway database:

- Sign: empty password, wrong password, success, first-key message, five wrong passwords then lockout.
- Errors: 409, 404, bad CSRF token, ended session.
- Verify: saved record and uploaded signed (Valid), tampered (Not valid), unsigned, empty and junk files.
- The five seeded sample PDFs give the expected answers through the real API.
- The "appended" and "unknown signer" screens were checked by feeding the page the real API answers, not by uploading those two files in the browser.
- No CSP violation was recorded; no horizontal scroll at 375 px.

Redesign (tabs, drop zone, result card) checked in the built-in browser
against a throwaway database:

- Verify from a signed row: Valid.
- Drag and drop of a tampered copy: Not valid.
- Dropped an unsigned PDF, a text file, an empty file and two files at once:
  each gave its error message.
- Signing, then **Verify it** from the banner.
- Arrow keys between the tabs.
- 375 px wide without horizontal scroll; no CSP errors.

Drops were simulated with real `DragEvent`s carrying real file bytes, not
dragged by hand.

Third-party check: pyHanko 0.38.2 validated the sample PDFs (signed: VALID once
the certificate is trusted; tampered: unsound). Output and explanation are in
[`evidence/`](evidence/README.md). `pdfsig` is missing from the Windows Poppler
build.

Not done: Adobe Reader screenshots, a keyboard-only pass, a large-file run, and
uploading through the real file chooser.
