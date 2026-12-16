from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st
from synth import d

from vcenterssoaudit import directory, ldif
from vcenterssoaudit.der import try_parse
from vcenterssoaudit.iocs import IocScanner
from vcenterssoaudit.model import Options
from vcenterssoaudit.netutil import parse_ip
from vcenterssoaudit.timeutil import parse_generalized, parse_log_time
from vcenterssoaudit.vmdirlog import LogAnalyzer


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=600))
def test_der_never_raises(blob: bytes) -> None:
    try_parse(blob)
    try_parse(b"\x30\x82" + blob)


@settings(max_examples=150, deadline=None)
@given(st.lists(st.text(max_size=120), max_size=40))
def test_ldif_and_directory_never_raise(lines: list[str]) -> None:
    opts = Options(since=d(2026, 9, 1))
    entries = list(ldif.parse(["dn: cn=x", *lines]))
    directory.check(directory.build(entries, opts), opts, "x")


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=300))
def test_log_feeders_never_raise(line: str) -> None:
    la = LogAnalyzer(Options(since=d(2026, 9, 1), year=2026))
    io = IocScanner()
    for prefix in ("", "Bind Request Failed (", "Add Entry (", "2026-11-29T03:00:00Z "):
        la.feed(prefix + line, 1, "f")
        io.feed(prefix + line, 1, "f")
    la.finish()
    io.finish()
    parse_log_time(line, 2026)
    parse_generalized(line)
    parse_ip(line)
