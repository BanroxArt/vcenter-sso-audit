"""Timestamp parsing for LDAP GeneralizedTime, X.509 times and log lines.

Everything is normalised to timezone-aware UTC. A value we cannot parse is
returned as ``None`` rather than guessed.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, timezone

# RFC 4517 GeneralizedTime as vmdir writes it: 20261129031245.0Z. Minutes and
# seconds are optional in the RFC; the fraction may use a comma.
_GENERALIZED = re.compile(
    r"^(?P<y>\d{4})(?P<mo>\d{2})(?P<d>\d{2})(?P<h>\d{2})(?P<mi>\d{2})?(?P<s>\d{2})?"
    r"(?:[.,](?P<frac>\d+))?(?P<tz>Z|[+-]\d{2}(?:\d{2})?)?$"
)

_ISO = re.compile(
    r"(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})[T ](?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
    r"(?:[.,](?P<frac>\d{1,9}))?(?P<tz>Z|[+-]\d{2}:?\d{2})?"
)
_SYSLOG = re.compile(
    r"^(?:<\d{1,3}>)?(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(?P<d>\d{1,2}) "
    r"(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
)
_MONTH_NAMES = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec"
_MONTHS = {m: i for i, m in enumerate(_MONTH_NAMES.split(" "), 1)}


def _tz(text: str | None) -> timezone:
    if not text or text == "Z":
        return UTC
    sign = -1 if text[0] == "-" else 1
    digits = text[1:].replace(":", "")
    hours = int(digits[:2])
    minutes = int(digits[2:4]) if len(digits) >= 4 else 0
    return timezone(sign * timedelta(hours=hours, minutes=minutes))


def _micro(frac: str | None) -> int:
    return int((frac or "0")[:6].ljust(6, "0"))


def parse_generalized(value: str) -> datetime | None:
    m = _GENERALIZED.match(value.strip())
    if not m:
        return None
    try:
        dt = datetime(
            int(m["y"]),
            int(m["mo"]),
            int(m["d"]),
            int(m["h"]),
            int(m["mi"] or 0),
            int(m["s"] or 0),
            _micro(m["frac"]),
            tzinfo=_tz(m["tz"]),
        )
    except ValueError:
        return None
    return dt.astimezone(UTC)


def parse_log_time(line: str, year: int | None) -> datetime | None:
    """Timestamp at or near the start of a log line.

    ISO 8601 is looked for in the first 64 characters, which covers the
    vCenter ``vmdird-syslog.log`` layout and most SIEM exports. Classic
    syslog stamps have no year, so they are only used when ``year`` is given.
    """
    head = line[:64]
    m = _ISO.search(head)
    if m:
        try:
            dt = datetime(
                int(m["y"]),
                int(m["mo"]),
                int(m["d"]),
                int(m["h"]),
                int(m["mi"]),
                int(m["s"]),
                _micro(m["frac"]),
                tzinfo=_tz(m["tz"]),
            )
        except ValueError:
            return None
        return dt.astimezone(UTC)
    if year is not None:
        s = _SYSLOG.match(head)
        if s:
            try:
                return datetime(
                    year, _MONTHS[s["mon"]], int(s["d"]), int(s["h"]), int(s["mi"]), int(s["s"]), tzinfo=UTC
                )
            except ValueError:
                return None
    return None


def parse_user_time(value: str) -> datetime:
    """``--since`` and similar options: a date or an ISO 8601 timestamp."""
    text = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        text += "T00:00:00Z"
    m = _ISO.fullmatch(text)
    if not m:
        raise ValueError(f"not a date or ISO 8601 time: {value!r}")
    dt = parse_log_time(text, None)
    if dt is None:
        raise ValueError(f"not a valid time: {value!r}")
    return dt


def iso(dt: datetime | None) -> str | None:
    return None if dt is None else dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
