"""Texts shown by both consoles: no internal notes, readable sender cells."""
from pathlib import Path

from analyst_console_support import prepared as analyst_prepared
from operator_console_support import PLAN_ID
from operator_console_support import prepared as operator_prepared

DATA_NOTE = "caratteri di controllo e bidirezionali neutralizzati"


def subdirectory(tmp_path: Path, name: str) -> Path:
    path = tmp_path / name
    path.mkdir()
    return path


def test_data_note_is_not_shown(tmp_path: Path) -> None:
    # The note explained an internal control: the consoles no longer
    # print it (phase 1 of DOCKER 02, texts of a product in use).
    _, operator, _ = operator_prepared(subdirectory(tmp_path, "operatore"))
    _, analyst = analyst_prepared(subdirectory(tmp_path, "analista"))

    assert operator.get(f"/plans/{PLAN_ID}").text.count(DATA_NOTE) == 0

    request_page = analyst.get("/requests/REQ-0001").text

    assert request_page.count("Mittente</div>") == 2  # two messages
    assert request_page.count(DATA_NOTE) == 0


def test_sender_gets_a_wide_cell(tmp_path: Path) -> None:
    _, operator, _ = operator_prepared(subdirectory(tmp_path, "operatore"))
    _, analyst = analyst_prepared(subdirectory(tmp_path, "analista"))

    wide = '<div class="fact-wide"><div class="fact-label">Mittente</div>'

    assert wide in operator.get(f"/plans/{PLAN_ID}").text
    assert analyst.get("/requests/REQ-0001").text.count(wide) == 2
