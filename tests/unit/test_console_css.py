"""Layout rules that keep long values inside their own cell.

No browser is needed: the test reads the style sheet and checks that the
rules exist for every metadata grid and for monospace values.
"""

import re
from pathlib import Path

import pytest

import secure_ioc_agent.web as web_package

CSS_PATH = Path(web_package.__file__).parent / "static" / "console.css"


def load_rules() -> dict[str, dict[str, str]]:
    """Return the declarations of every selector, media queries included."""
    text = re.sub(r"/\*.*?\*/", "", CSS_PATH.read_text(encoding="utf-8"), flags=re.DOTALL)
    text = re.sub(r"@media[^{]*\{", "", text)
    rules: dict[str, dict[str, str]] = {}

    for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", text):
        declarations = {
            name.strip(): value.strip()
            for name, _, value in (
                item.partition(":") for item in body.split(";") if ":" in item
            )
        }

        for selector in selectors.split(","):
            key = " ".join(selector.split())
            rules.setdefault(key, {}).update(declarations)

    return rules


@pytest.mark.parametrize(
    "selector",
    [
        ".facts > *",
        ".tiles > *",
        ".field-row > *",
        ".events li > *",
        ".card-head > *",
        ".card-body > *",
        ".filters > *",
    ],
)
def test_grid_and_flex_cells_can_shrink(selector: str) -> None:
    assert load_rules()[selector]["min-width"] == "0"


@pytest.mark.parametrize(
    "selector",
    ["code", ".mono", ".facts > *", ".tile", ".hash", ".stored-text", ".terminal", "td"],
)
def test_long_values_wrap_inside_their_cell(selector: str) -> None:
    assert load_rules()[selector]["overflow-wrap"] == "anywhere"


def test_every_auto_fit_grid_has_shrinkable_cells() -> None:
    rules = load_rules()
    grids = [
        selector
        for selector, declarations in rules.items()
        if "auto-fit" in declarations.get("grid-template-columns", "")
    ]

    assert sorted(grids) == [".facts", ".field-row", ".tiles"]

    for grid in grids:
        assert rules[f"{grid} > *"]["min-width"] == "0"


def test_wide_tables_scroll_inside_their_box() -> None:
    rules = load_rules()

    assert rules[".table-scroll"]["overflow-x"] == "auto"
    assert rules["table"]["min-width"] == "720px"


def test_form_controls_never_exceed_their_container() -> None:
    rules = load_rules()

    assert rules[".input"]["max-width"] == "100%"
    assert rules["select"]["max-width"] == "100%"


def test_sender_cell_spans_two_columns_only_on_wide_screens() -> None:
    text = re.sub(
        r"/\*.*?\*/",
        "",
        CSS_PATH.read_text(encoding="utf-8"),
        flags=re.DOTALL,
    )
    match = re.search(
        r"@media \(min-width: (\d+)px\) \{\s*\.fact-wide \{([^}]*)\}",
        text,
    )

    assert match is not None
    assert int(match.group(1)) > 390
    assert "grid-column: span 2" in match.group(2)
    # Still a cell of .facts: the last-resort wrapping stays.
    assert load_rules()[".facts > *"]["overflow-wrap"] == "anywhere"


def test_active_tab_is_marked() -> None:
    rules = load_rules()

    assert '.tab[aria-current="page"]' in rules
    assert rules[".tab"]["min-height"] == "44px"
