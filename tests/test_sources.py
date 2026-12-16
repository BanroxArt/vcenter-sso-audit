from __future__ import annotations

import re
from pathlib import Path

from vcenterssoaudit.rules import FAMILIES, RULES
from vcenterssoaudit.sources import SOURCES, Q, cite

ROOT = Path(__file__).parents[1]
SRC = ROOT / "src" / "vcenterssoaudit"


def test_quotes_and_sources() -> None:
    for key, q in Q.items():
        assert q.source in SOURCES, key
        assert len(q.text) > 20 and q.text == q.text.strip(), key
        assert "  " not in q.text, key
    for s in SOURCES.values():
        assert s.url.startswith("https://")
    assert cite("hp_rotate").startswith("\u201cIf vCenter was exposed")


def test_every_rule_rests_on_a_quote() -> None:
    for r in RULES.values():
        assert r.basis in Q, r.rule_id
        assert r.family in FAMILIES


def test_rule_ids_in_code_are_in_the_table_and_readme() -> None:
    readme = (ROOT / "README.md").read_text()
    used: set[str] = set()
    for path in SRC.glob("*.py"):
        used |= set(re.findall(r'"(VSA\d{3})"', path.read_text()))
    assert used == set(RULES), sorted(set(RULES) ^ used)
    missing = sorted(i for i in RULES if f"| {i} |" not in readme)
    assert not missing, missing


def test_sources_doc_lists_every_source() -> None:
    doc = (ROOT / "docs" / "sources.md").read_text()
    for s in SOURCES.values():
        assert s.url in doc, s.key
