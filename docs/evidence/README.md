# Third-party verification evidence (bonus)

MedVault-signed PDFs checked by tools that are not part of MedVault.

## Tool

- **pyHanko 0.38.2** (CLI 0.6.0), an independent PDF signature validator, run
  in a separate environment (not a project dependency), with strict PDF syntax.
- `pdfsig` was planned, but the Windows build of Poppler on winget
  (26.09.0) does not include it.

```
pyhanko sign validate --pretty-print --trust sign-alice-cert.der <file>.pdf
```

`sign-alice-cert.der` is sign-alice's self-signed certificate, taken out of
`signed.pdf`. Passing it with `--trust` is the same step as "Add to Trusted
Certificates" in Adobe Reader. Without it, every file is judged INVALID
only because the certificate is self-signed ("No path to trust anchor found");
the integrity and coverage results are unchanged.

## Results (files from `instance/demo-signing/`)

| File | Integrity | Coverage | Trust | pyHanko | MedVault |
|---|---|---|---|---|---|
| `signed.pdf` | sound | entire file | trusted | **VALID** | Valid |
| `tampered.pdf` | **unsound** | entire file | — | INVALID | Not valid (content changed) |
| `appended.pdf` | sound | **not entire file** | trusted | VALID (see below) | Not valid (not covered) |
| `unknown-signer.pdf` | sound | entire file | untrusted | INVALID | Valid, but unknown signer |

Output: `pyhanko-<file>.txt`.

## How to read it

- pyHanko agrees with MedVault on the signature math (RSA PKCS#1 v1.5,
  SHA-256), on the signed byte ranges and on detecting tampering.
- **appended.pdf:** pyHanko accepts an update added after signing when it
  only touches signature-related objects (PDF incremental updates are allowed
  by the standard). It still reports that the signature does not cover the
  entire file. MedVault is stricter on purpose: anything not covered makes the
  document not valid.
- **unknown-signer.pdf:** both tools find a correct signature from a key they
  do not trust. pyHanko calls that INVALID, MedVault shows it as valid with an
  unknown signer.
- The self-signed certificate is a design decision (see `signing-design.md`):
  there is no certificate authority, so an outside reader cannot confirm the
  signer's identity until the certificate is trusted manually.

## Still to add

- Adobe Acrobat Reader screenshots (`adobe-*.png`).
