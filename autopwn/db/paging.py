"""Keyset pagination: every list continues from the last row seen, never by OFFSET (L4)."""
from __future__ import annotations

import base64
import binascii
import json
import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Select, literal, tuple_
from sqlalchemy.orm import InstrumentedAttribute, Session

MAX_LIMIT = 200


class BadCursor(ValueError):
    pass


def _reject_constant(val: str) -> Any:
    raise ValueError(f"invalid JSON constant: {val}")


@dataclass(frozen=True)
class Page[T]:
    items: list[T]
    next: str | None = None

    def map[R](self, fn: Callable[[T], R]) -> Page[R]:
        return Page([fn(i) for i in self.items], self.next)


def encode(values: Sequence[Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(list(values), allow_nan=False).encode()).decode().rstrip("=")


def decode(cursor: str, columns: Sequence[InstrumentedAttribute]) -> list[Any]:
    try:
        values = json.loads(
            base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)),
            parse_constant=_reject_constant,
        )
    except (binascii.Error, ValueError):
        raise BadCursor("the cursor is not valid") from None
    kinds = [c.type.python_type for c in columns]
    if not isinstance(values, list) or len(values) != len(kinds):
        raise BadCursor("the cursor is not valid")
    for value, kind in zip(values, kinds, strict=True):
        if isinstance(value, bool) or not isinstance(value, (int, float) if kind is float else kind):
            raise BadCursor("the cursor is not valid")
        if kind is float and not math.isfinite(float(value)):
            raise BadCursor("the cursor is not valid")
    return values


def page(s: Session, query: Select, columns: Sequence[InstrumentedAttribute], *, limit: int = 50, after: str | None = None,
         descending: bool = True) -> Page:
    """One page ordered by `columns`, all in the same direction. The last column must be unique."""
    limit = max(1, min(limit, MAX_LIMIT))
    if after:
        last = tuple_(*(literal(v, c.type) for v, c in zip(decode(after, columns), columns, strict=True)))
        key = tuple_(*columns)
        query = query.where(key < last if descending else key > last)
    rows = list(s.scalars(query.order_by(*(c.desc() if descending else c.asc() for c in columns)).limit(limit + 1)))
    more = len(rows) > limit
    rows = rows[:limit]
    return Page(rows, encode([getattr(rows[-1], c.key) for c in columns]) if more else None)
