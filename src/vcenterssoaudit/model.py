from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class Finding:
    rule_id: str
    subject: str
    evidence: list[str]
    where: str
    when: datetime | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    severity: str | None = None  # overrides the rule's severity for this finding


@dataclass
class Options:
    since: datetime
    patched_on: datetime | None = None
    approved: frozenset[str] = frozenset()
    have_approved: bool = False
    admin_nets: tuple[str, ...] = ()
    allowed_idp_hosts: frozenset[str] = frozenset()
    extra_groups: tuple[str, ...] = ()
    window_seconds: int = 300
    year: int | None = None
    max_bytes: int = 512 * 1024 * 1024
    scanned_at: datetime | None = None  # end of the exposure window when --patched-on is not given
