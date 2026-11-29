"""M1-CP1: the empty ``app.signing`` package and the design document.

The design document is part of the deliverable, so the tests only guard its
shape (all decisions, contracts and questions are still there), not its
wording.
"""

import importlib
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "app" / "signing"
DOC = ROOT / "docs" / "signing-design.md"

K_ROW = re.compile(r"^\| (K\d+) \|.*\|\s*$", re.MULTILINE)
CONTRACT = re.compile(r"^### Contract (\d+):", re.MULTILINE)
QUESTION = re.compile(r"^- \*\*Q(\d+)\.\*\*", re.MULTILINE)


@pytest.fixture(scope="module")
def doc_text():
    return DOC.read_text(encoding="utf-8")


def test_the_package_init_file_stays_empty():
    # The blueprint is imported from app.signing.routes, not from here.
    assert (PACKAGE / "__init__.py").read_bytes() == b""


@pytest.mark.parametrize("name", ["app.signing", "app.signing.throttle"])
def test_the_modules_can_be_imported(name):
    assert importlib.import_module(name) is not None


def test_the_design_document_has_the_decisions_k1_to_k14(doc_text):
    rows = [m.group(0) for m in K_ROW.finditer(doc_text)]
    assert [r.split("|")[1].strip() for r in rows] == [
        "K%d" % n for n in range(1, 15)
    ]
    for row in rows:
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        assert len(cells) == 4 and all(cells), row[:20]


def test_the_design_document_has_the_four_contracts(doc_text):
    assert [int(n) for n in CONTRACT.findall(doc_text)] == [1, 2, 3, 4]


def test_the_design_document_has_the_four_lecturer_questions(doc_text):
    assert [int(n) for n in QUESTION.findall(doc_text)] == [1, 2, 3, 4]


def test_the_design_document_holds_no_key_material(doc_text):
    assert "-----BEGIN" not in doc_text
