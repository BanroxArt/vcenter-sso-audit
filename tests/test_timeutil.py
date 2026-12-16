from __future__ import annotations

import pytest
from synth import d

from vcenterssoaudit.timeutil import iso, parse_generalized, parse_log_time, parse_user_time


def test_generalized() -> None:
    assert parse_generalized("20261129031245.0Z") == d(2026, 11, 29, 3, 12, 45)
    assert parse_generalized("20261129031245+0900") == d(2026, 11, 28, 18, 12, 45)
    assert parse_generalized("2026112903Z") == d(2026, 11, 29, 3)
    assert parse_generalized("20261340000000Z") is None
    assert parse_generalized("nope") is None


def test_log_time() -> None:
    assert parse_log_time("2026-11-29T03:12:45.123Z info vmdird", None) == d(2026, 11, 29, 3, 12, 45).replace(
        microsecond=123000
    )
    assert parse_log_time("2026-11-29 12:12:45+09:00 x", None) == d(2026, 11, 29, 3, 12, 45)
    assert parse_log_time("Nov 29 03:12:45 vc vmdird: x", None) is None
    assert parse_log_time("<14>Nov 29 03:12:45 vc vmdird: x", 2026) == d(2026, 11, 29, 3, 12, 45)
    assert parse_log_time("no time here", 2026) is None


def test_user_time() -> None:
    assert parse_user_time("2026-09-01") == d(2026, 9, 1)
    assert iso(parse_user_time("2026-11-24T10:00:00-08:00")) == "2026-11-24T18:00:00Z"
    with pytest.raises(ValueError):
        parse_user_time("last tuesday")
