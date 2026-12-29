"""Text from targets can hold characters PostgreSQL refuses to store."""
from __future__ import annotations

from typing import Any


def storable(value: Any) -> Any:
    """The same JSON value without NUL characters and lone surrogates."""
    if isinstance(value, str):
        return value.replace("\x00", "�").encode("utf-8", "replace").decode()
    if isinstance(value, dict):
        return {storable(k): storable(v) for k, v in value.items()}
    return [storable(v) for v in value] if isinstance(value, list) else value
