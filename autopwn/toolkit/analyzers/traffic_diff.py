"""Pure HTTP header and JSON/text unified diff helpers (stdlib only)."""
from __future__ import annotations

import difflib
import json
from typing import Any

_MAX_DIFF_INPUT_CHARS = 100_000


def diff_headers(left: dict[str, str], right: dict[str, str]) -> dict[str, Any]:
    """Compare two header maps case-insensitively."""
    ha = {str(k).lower(): str(v) for k, v in (left or {}).items()}
    hb = {str(k).lower(): str(v) for k, v in (right or {}).items()}
    return {
        "added": sorted(k for k in hb if k not in ha)[:20],
        "removed": sorted(k for k in ha if k not in hb)[:20],
        "changed": {
            k: {"a": ha[k][:100], "b": hb[k][:100]}
            for k in sorted(hb)
            if k in ha and ha[k] != hb[k]
        },
    }


def _diff_json_objects(left: str, right: str) -> dict[str, Any]:
    try:
        obj_a = json.loads(left)
        obj_b = json.loads(right)
    except (ValueError, TypeError):
        return {}
    if not isinstance(obj_a, dict) or not isinstance(obj_b, dict):
        return {}
    return {
        "only_a": sorted(k for k in obj_a if k not in obj_b)[:25],
        "only_b": sorted(k for k in obj_b if k not in obj_a)[:25],
        "changed": sorted(k for k in obj_a if k in obj_b and obj_a[k] != obj_b[k])[:25],
    }


def diff_bodies(
    left: str,
    right: str,
    *,
    max_lines: int = 120,
    fromfile: str = "left",
    tofile: str = "right",
) -> dict[str, Any]:
    """Compare two text/JSON response bodies with bounded unified diff output."""
    text_a = left or ""
    text_b = right or ""
    cap_lines = max(1, int(max_lines))
    diff_lines = list(difflib.unified_diff(
        text_a[:_MAX_DIFF_INPUT_CHARS].splitlines(),
        text_b[:_MAX_DIFF_INPUT_CHARS].splitlines(),
        fromfile=fromfile,
        tofile=tofile,
        lineterm="",
        n=1,
    ))
    clipped = diff_lines[:cap_lines]
    return {
        "same_body": text_a.strip() == text_b.strip(),
        "size_delta": len(text_b) - len(text_a),
        "json_diff": _diff_json_objects(text_a, text_b),
        "total_lines": len(diff_lines),
        "truncated": len(diff_lines) > cap_lines,
        "diff": "\n".join(clipped),
    }
