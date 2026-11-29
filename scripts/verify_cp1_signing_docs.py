"""M1-CP1 check: the signing design document and the empty package.

Run from the project folder:

    python scripts/verify_cp1_signing_docs.py

It only reads files and imports ``app.signing``; it changes nothing. The
exit code is 0 when every check passes and 1 otherwise.
"""

import importlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DOC = ROOT / "docs" / "signing-design.md"
PACKAGE = ROOT / "app" / "signing"

K_ROW = re.compile(r"^\| (K\d+) \|.*\|\s*$", re.MULTILINE)
CONTRACT = re.compile(r"^### Contract (\d+):", re.MULTILINE)
QUESTION = re.compile(r"^- \*\*Q(\d+)\.\*\*", re.MULTILINE)
FINDING = re.compile(r"^- \*\*F(\d+)\.", re.MULTILINE)


def check_k_table(text):
    rows = [m.group(0) for m in K_ROW.finditer(text)]
    ids = [row.split("|")[1].strip() for row in rows]
    wanted = ["K%d" % n for n in range(1, 15)]
    if ids != wanted:
        return False, "K rows are %s, wanted K1 to K14 in order" % ids
    for row in rows:
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        if len(cells) != 4 or not all(cells):
            return False, "row %s does not have 4 filled cells" % cells[0]
    return True, "K1 to K14, 4 filled cells each"


def check_numbered(pattern, text, count, label):
    found = [int(n) for n in pattern.findall(text)]
    if found != list(range(1, count + 1)):
        return False, "%s found %s, wanted 1 to %d" % (label, found, count)
    return True, "%s 1 to %d" % (label, count)


def check_no_key_material(text):
    if "-----BEGIN" in text:
        return False, "the document contains a PEM marker"
    return True, "no PEM marker"


def check_init_is_empty():
    path = PACKAGE / "__init__.py"
    if not path.is_file():
        return False, "app/signing/__init__.py is missing"
    size = path.stat().st_size
    return size == 0, "app/signing/__init__.py is %d bytes" % size


def check_throttle_exists():
    path = PACKAGE / "throttle.py"
    if not path.is_file():
        return False, "app/signing/throttle.py is missing"
    size = path.stat().st_size
    return True, "app/signing/throttle.py exists (%d bytes)" % size


def check_import(name):
    try:
        importlib.import_module(name)
    except Exception as error:  # report any import failure, never crash
        return False, "%s: %s" % (type(error).__name__, error)
    return True, "imported"


def main():
    results = []
    if DOC.is_file():
        text = DOC.read_text(encoding="utf-8")
        results.append(("design document exists", True, str(DOC.name)))
        results.append(("K table",) + check_k_table(text))
        results.append(
            ("contracts",) + check_numbered(CONTRACT, text, 4, "Contract")
        )
        results.append(
            ("lecturer questions",)
            + check_numbered(QUESTION, text, 4, "Q")
        )
        results.append(
            ("notes",) + check_numbered(FINDING, text, 9, "F")
        )
        results.append(("no key material",) + check_no_key_material(text))
    else:
        results.append(("design document exists", False, "missing"))
    results.append(("empty __init__.py",) + check_init_is_empty())
    results.append(("throttle.py",) + check_throttle_exists())
    for name in ("app.signing", "app.signing.throttle"):
        results.append(("import " + name,) + check_import(name))

    failed = 0
    for name, ok, detail in results:
        print("[%s] %s: %s" % ("ok" if ok else "FAIL", name, detail))
        failed += 0 if ok else 1
    print("\n%d checks, %d failed" % (len(results), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
