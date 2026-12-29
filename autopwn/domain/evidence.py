"""What proves a finding. The bytes are stored once under their SHA-256; this record says what they are."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Evidence:
    sha256: str
    size: int
    kind: str                           # scanner_output | proof | validation
    source: str                         # the scanner or check it came from
    address: str = ""
    fingerprint: str = ""               # the finding it proves; "" for a whole scanner run
    command: str = ""
    summary: dict[str, Any] = field(default_factory=dict)       # what a student may see (G19)
