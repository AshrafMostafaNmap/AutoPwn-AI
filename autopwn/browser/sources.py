"""Live DOM, script/stylesheet inventory, SourceMap discovery, and JS surface helpers (Pro-CDP T1.3).

All DOM queries are capped at <=50 nodes with redacted attributes and outerHTML <=2000 chars.
Script sources are capped at <=512 KB (paged) and stylesheet previews at <=16 KB.
SourceMap references are discovered passively from headers and comments — never auto-fetched.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from ..domain.redaction import Redactor
from ..toolkit.analyzers import js_surface
from . import checks

MAX_DOM_NODES = 50
MAX_OUTER_HTML = 2000
MAX_SCRIPT_SOURCE_BYTES = 512 * 1024
MAX_STYLE_PREVIEW_BYTES = 16 * 1024
MAX_SOURCE_MAPS = 50
MAX_STYLESHEETS = 80
MAX_SCRIPTS_LIST = 100

_SOURCEMAP_COMMENT_RX = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
_SENSITIVE_ATTR_NAMES = frozenset({"value", "data-token", "data-secret", "data-key", "data-auth", "data-csrf"})

_HIDDEN_FIELDS_JS = """() => {
  const out = [];
  for (const el of document.querySelectorAll('input,select,textarea,[hidden],[aria-hidden="true"]')) {
    const cs = getComputedStyle(el);
    const isHidden = el.type === 'hidden' || el.hasAttribute('hidden') ||
      el.getAttribute('aria-hidden') === 'true' || cs.display === 'none' || cs.visibility === 'hidden';
    if (!isHidden) continue;
    out.push({
      tag: el.tagName.toLowerCase(),
      type: String(el.type || ''),
      name: String(el.name || ''),
      id: String(el.id || ''),
      value: el.type === 'password' ? '' : String(el.value || '').slice(0, 200),
      reason: el.type === 'hidden' ? 'type=hidden' : (el.hasAttribute('hidden') ? 'hidden-attr' : 'css-or-aria-hidden'),
    });
    if (out.length >= 50) break;
  }
  return out;
}"""

_STYLESHEETS_JS = """() => Array.from(document.styleSheets || []).slice(0, 80).map((s, idx) => ({
  id: String(idx),
  url: String(s.href || (location.href + '#inline-style-' + (idx + 1))),
  inline: !s.href,
  disabled: !!s.disabled,
  media: s.media ? String(s.media.mediaText || '') : '',
}))"""


def _clip_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def _pair_attrs(flat: list[Any], redactor: Redactor, origin: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    is_password = False
    raw_pairs: list[tuple[str, str]] = []
    for i in range(0, len(flat) - 1, 2):
        k = str(flat[i] or "")
        v = str(flat[i + 1] or "")
        raw_pairs.append((k, v))
        if k.lower() == "type" and v.lower() == "password":
            is_password = True
    for k, v in raw_pairs[:40]:
        lk = k.lower()
        if is_password and lk == "value" and v:
            attrs[k] = "[redacted-password]"
        elif lk in _SENSITIVE_ATTR_NAMES or checks.SENSITIVE_KEY.search(lk):
            scrubbed = str(redactor.scrub(v, origin=origin))
            attrs[k] = scrubbed[:200] if "«secret:" in scrubbed else ("" if not v else "[redacted]")
        else:
            attrs[k] = str(redactor.scrub(v, origin=origin))[:300]
    return attrs


def query_dom(
    cdp: Any,
    selector: str,
    *,
    limit: int = MAX_DOM_NODES,
    redactor: Redactor,
    origin: str = "",
) -> dict[str, Any]:
    """Query live DOM nodes via CDP CSS selector (<=50 nodes, redacted attrs, outerHTML<=2000)."""
    sel = str(selector or "").strip()
    if not sel:
        raise ValueError("query_dom requires a CSS selector")
    cap = max(1, min(int(limit or MAX_DOM_NODES), MAX_DOM_NODES))
    doc = cdp.send("DOM.getDocument", {"depth": 4}) or {}
    root_id = int((doc.get("root") or {}).get("nodeId") or 0)
    if not root_id:
        return {"selector": sel, "count": 0, "truncated": False, "nodes": []}
    res = cdp.send("DOM.querySelectorAll", {"nodeId": root_id, "selector": sel}) or {}
    node_ids = [int(n) for n in (res.get("nodeIds") or [])]
    nodes: list[dict[str, Any]] = []
    for nid in node_ids[:cap]:
        raw_attrs = (cdp.send("DOM.getAttributes", {"nodeId": nid}) or {}).get("attributes") or []
        raw_html = str((cdp.send("DOM.getOuterHTML", {"nodeId": nid}) or {}).get("outerHTML") or "")
        scrubbed_html = str(redactor.scrub(raw_html, origin=origin))[:MAX_OUTER_HTML]
        nodes.append({
            "node_id": nid,
            "attrs": _pair_attrs(list(raw_attrs), redactor, origin),
            "outer_html": scrubbed_html,
            "html_truncated": len(raw_html) > MAX_OUTER_HTML,
        })
    return {
        "selector": sel,
        "count": len(nodes),
        "total": len(node_ids),
        "truncated": len(node_ids) > cap,
        "nodes": nodes,
    }


def inspect_hidden_fields(page: Any, redactor: Redactor, *, origin: str = "") -> dict[str, Any]:
    """List hidden inputs and hidden form/UI controls (<=50, values scrubbed)."""
    raw = page.evaluate(_HIDDEN_FIELDS_JS) or []
    if not isinstance(raw, list):
        raw = []
    fields = [
        {
            "tag": str(f.get("tag") or ""),
            "type": str(f.get("type") or ""),
            "name": str(f.get("name") or ""),
            "id": str(f.get("id") or ""),
            "value": str(redactor.scrub(str(f.get("value") or ""), origin=origin))[:200],
            "reason": str(f.get("reason") or ""),
        }
        for f in raw[:MAX_DOM_NODES]
        if isinstance(f, dict)
    ]
    return {"count": len(fields), "fields": fields, "truncated": len(raw) > MAX_DOM_NODES}


def _safe_event_listeners(cdp: Any, node_id: int) -> list[dict[str, Any]]:
    object_id = ""
    try:
        resolved = cdp.send("DOM.resolveNode", {"nodeId": node_id}) or {}
        object_id = str((resolved.get("object") or {}).get("objectId") or "")
        if not object_id:
            return []
        res = cdp.send("DOMDebugger.getEventListeners", {"objectId": object_id, "depth": 1}) or {}
        return [
            {
                "type": str(ev.get("type") or ""),
                "use_capture": bool(ev.get("useCapture", False)),
                "passive": bool(ev.get("passive", False)),
                "once": bool(ev.get("once", False)),
                "script_id": str(ev.get("scriptId") or ""),
                "line": ev.get("lineNumber"),
            }
            for ev in (res.get("listeners") or [])[:40]
        ]
    except Exception:
        return []
    finally:
        if object_id:
            try:
                cdp.send("Runtime.releaseObject", {"objectId": object_id})
            except Exception:
                pass


def inspect_element_styles(
    cdp: Any,
    selector: str,
    *,
    include_matched: bool = True,
    include_computed: bool = True,
    include_box: bool = True,
    include_listeners: bool = True,
    redactor: Redactor,
    origin: str = "",
) -> dict[str, Any]:
    """Read computed style, matched rules, box model, and event listeners for one element."""
    sel = str(selector or "").strip()
    if not sel:
        raise ValueError("inspect_element_styles requires a CSS selector")
    doc = cdp.send("DOM.getDocument", {"depth": 4}) or {}
    root_id = int((doc.get("root") or {}).get("nodeId") or 0)
    node_id = int((cdp.send("DOM.querySelector", {"nodeId": root_id, "selector": sel}) or {}).get("nodeId") or 0)
    if not node_id:
        return {"selector": sel, "found": False}
    out: dict[str, Any] = {"selector": sel, "found": True, "node_id": node_id}
    if include_computed or include_matched:
        try:
            cdp.send("DOM.enable", {})
        except Exception:
            pass
        cdp.send("CSS.enable", {})
    if include_computed:
        raw_comp = (cdp.send("CSS.getComputedStyleForNode", {"nodeId": node_id}) or {}).get("computedStyle") or []
        out["computed_style"] = {
            str(item.get("name")): str(redactor.scrub(str(item.get("value") or ""), origin=origin))[:200]
            for item in raw_comp[:120]
            if item.get("name")
        }
    if include_matched:
        matched = (cdp.send("CSS.getMatchedStylesForNode", {"nodeId": node_id}) or {}).get("matchedCSSRules") or []
        out["matched_styles"] = [
            {
                "selector": str(((m.get("rule") or {}).get("selectorList") or {}).get("text") or "")[:200],
                "origin": str((m.get("rule") or {}).get("origin") or ""),
            }
            for m in matched[:40]
        ]
    if include_box:
        out["box_model"] = (cdp.send("DOM.getBoxModel", {"nodeId": node_id}) or {}).get("model") or {}
    if include_listeners:
        out["listeners"] = _safe_event_listeners(cdp, node_id)
    return out


def _source_map_from_body(body: str) -> str:
    match = _SOURCEMAP_COMMENT_RX.search(body[-4000:])
    if not match:
        return ""
    ref = match.group(1).strip()
    return "" if ref.startswith("data:") else ref


def discover_source_maps(
    scripts: list[dict[str, str]],
    headers_by_url: dict[str, dict[str, str]] | None = None,
) -> list[dict[str, str]]:
    """Passively discover SourceMap headers and sourceMappingURL comments (zero auto-fetch)."""
    hdrs_map = headers_by_url or {}
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in scripts:
        url = str(item.get("url") or "")
        body = str(item.get("body") or "")
        if ref := _source_map_from_body(body):
            key = (url, ref)
            if key not in seen:
                seen.add(key)
                found.append({"script": url, "map": ref, "source": "comment"})
    for url, hdrs in hdrs_map.items():
        low = {str(k).lower(): str(v) for k, v in (hdrs or {}).items()}
        hdr_ref = low.get("sourcemap") or low.get("x-sourcemap") or ""
        if hdr_ref and not hdr_ref.startswith("data:"):
            key = (url, hdr_ref.strip())
            if key not in seen:
                seen.add(key)
                found.append({"script": url, "map": hdr_ref.strip(), "source": "header"})
    return found[:MAX_SOURCE_MAPS]


def _script_id_for_url(url: str) -> str:
    return f"src-{hashlib.sha256(url.encode('utf-8', errors='replace')).hexdigest()[:12]}"


def find_url_by_script_id(scripts_map: dict[str, str], script_id: str) -> str:
    """Resolve a synthetic script_id produced by ``inventory_scripts`` back to its cached URL."""
    sid = str(script_id or "").strip()
    if not sid:
        return ""
    for url in scripts_map:
        if _script_id_for_url(url) == sid:
            return url
    return ""


def inventory_scripts(
    scripts: dict[str, str],
    inline_scripts: list[dict[str, str]],
    script_headers: dict[str, dict[str, str]] | None = None,
    redactor: Redactor | None = None,
    origin: str = "",
    script_ids: dict[str, str] | None = None,
) -> dict[str, Any]:
    """List loaded external and inline JS sources with byte sizes and SourceMap metadata."""
    hdrs_map = script_headers or {}
    ids_map = script_ids or {}
    rows: list[dict[str, Any]] = []
    for url, body in scripts.items():
        low = {str(k).lower(): str(v) for k, v in (hdrs_map.get(url) or {}).items()}
        safe_url = str(redactor.scrub(url, origin=origin)) if redactor else url
        rows.append({
            "script_id": str(ids_map.get(url) or _script_id_for_url(url)),
            "url": safe_url[:400],
            "inline": False,
            "bytes": len(body.encode("utf-8", errors="replace")),
            "source_map_header": (low.get("sourcemap") or low.get("x-sourcemap") or "")[:300],
            "source_map_url": _source_map_from_body(body)[:300],
        })
    for idx, item in enumerate(inline_scripts):
        url = str(item.get("url") or "")
        body = str(item.get("body") or "")
        safe_url = str(redactor.scrub(url, origin=origin)) if redactor else url
        sid = str(item.get("script_id") or item.get("id") or _script_id_for_url(url or f"inline-{idx + 1}"))
        rows.append({
            "script_id": sid,
            "url": safe_url[:400],
            "inline": True,
            "bytes": len(body.encode("utf-8", errors="replace")),
            "source_map_header": "",
            "source_map_url": _source_map_from_body(body)[:300],
        })
    return {
        "count": min(len(rows), MAX_SCRIPTS_LIST),
        "total": len(rows),
        "truncated": len(rows) > MAX_SCRIPTS_LIST,
        "scripts": rows[:MAX_SCRIPTS_LIST],
    }


def read_script_source(
    scripts_map: dict[str, str],
    *,
    script_id: str = "",
    url: str = "",
    cdp: Any = None,
    offset: int = 0,
    limit: int = 65_536,
    redactor: Redactor,
    origin: str = "",
) -> dict[str, Any]:
    """Read a paged slice of a JS source (<=512 KB total), scrubbed before slicing."""
    raw = ""
    source_key = url or script_id
    if url and url in scripts_map:
        raw = scripts_map[url]
    elif script_id and (matched_url := find_url_by_script_id(scripts_map, script_id)):
        raw = scripts_map[matched_url]
        source_key = matched_url
    elif script_id and cdp is not None:
        res = cdp.send("Debugger.getScriptSource", {"scriptId": str(script_id)}) or {}
        raw = str(res.get("scriptSource") or "")
    clipped, capped = _clip_utf8(raw, MAX_SCRIPT_SOURCE_BYTES)
    # Scrub full bounded script text BEFORE slicing so secrets straddling offset/limit cannot leak.
    scrubbed = str(redactor.scrub(clipped, origin=origin))
    start = max(0, int(offset or 0))
    span = max(256, min(int(limit or 65_536), MAX_SCRIPT_SOURCE_BYTES))
    chunk = scrubbed[start:start + span]
    total_bytes = len(clipped.encode("utf-8", errors="replace"))
    return {
        "source": str(redactor.scrub(source_key, origin=origin))[:400],
        "offset": start,
        "limit": span,
        "total_chars": len(scrubbed),
        "total_bytes": total_bytes,
        "capped": capped,
        "has_more": start + span < len(scrubbed),
        "text": chunk,
    }


def inventory_stylesheets(page: Any, redactor: Redactor, *, origin: str = "") -> dict[str, Any]:
    """List loaded external and inline CSS stylesheets (passive metadata only)."""
    try:
        raw = page.evaluate(_STYLESHEETS_JS) or []
    except Exception:
        raw = []
    if not isinstance(raw, list):
        raw = []
    sheets = [
        {
            "id": str(s.get("id") or ""),
            "stylesheet_id": str(s.get("stylesheet_id") or s.get("id") or ""),
            "url": str(redactor.scrub(str(s.get("url") or ""), origin=origin))[:400],
            "inline": bool(s.get("inline", False)),
            "disabled": bool(s.get("disabled", False)),
            "media": str(s.get("media") or "")[:120],
        }
        for s in raw[:MAX_STYLESHEETS]
        if isinstance(s, dict)
    ]
    return {"count": len(sheets), "stylesheets": sheets, "truncated": len(raw) > MAX_STYLESHEETS}


_READ_STYLESHEET_JS = """(idx) => {
  const sheet = (document.styleSheets || [])[idx];
  if (!sheet) return null;
  try {
    return Array.from(sheet.cssRules || []).map((r) => r.cssText).join('\\n');
  } catch (e) {
    if (sheet.ownerNode && sheet.ownerNode.textContent) return String(sheet.ownerNode.textContent);
    return '';
  }
}"""


def read_stylesheet_from_page(
    page: Any,
    stylesheet_id: str,
    *,
    max_bytes: int = MAX_STYLE_PREVIEW_BYTES,
    redactor: Redactor,
    origin: str = "",
) -> dict[str, Any]:
    """Read a stylesheet by its `document.styleSheets` index (matching `inventory_stylesheets`)."""
    sid = str(stylesheet_id or "").strip()
    if not sid.isdigit():
        raise ValueError("stylesheet_id must be a numeric index")
    cap = max(256, min(int(max_bytes or MAX_STYLE_PREVIEW_BYTES), MAX_STYLE_PREVIEW_BYTES))
    raw = page.evaluate(_READ_STYLESHEET_JS, int(sid))
    if raw is None:
        raise ValueError(f"no stylesheet at index {sid}")
    scrubbed = str(redactor.scrub(str(raw), origin=origin))
    preview, truncated = _clip_utf8(scrubbed, cap)
    return {
        "stylesheet_id": sid,
        "bytes": len(preview.encode("utf-8", errors="replace")),
        "truncated": truncated,
        "text": preview,
    }


def read_stylesheet_preview(
    cdp: Any,
    stylesheet_id: str,
    *,
    max_bytes: int = MAX_STYLE_PREVIEW_BYTES,
    redactor: Redactor,
    origin: str = "",
) -> dict[str, Any]:
    """Read a CSS stylesheet preview via CDP capped at <=16 KB, scrubbed before slicing."""
    sid = str(stylesheet_id or "").strip()
    if not sid:
        raise ValueError("read_stylesheet_preview requires stylesheet_id")
    cap = max(256, min(int(max_bytes or MAX_STYLE_PREVIEW_BYTES), MAX_STYLE_PREVIEW_BYTES))
    for cmd in ("DOM.enable", "CSS.enable"):
        try:
            cdp.send(cmd, {})
        except Exception:
            pass
    raw = str((cdp.send("CSS.getStyleSheetText", {"styleSheetId": sid}) or {}).get("text") or "")
    scrubbed = str(redactor.scrub(raw, origin=origin))
    preview, truncated = _clip_utf8(scrubbed, cap)
    return {
        "stylesheet_id": sid,
        "bytes": len(preview.encode("utf-8", errors="replace")),
        "truncated": truncated,
        "text": preview,
    }


def extract_surface(
    page_url: str,
    scripts: list[dict[str, str]],
    headers_by_url: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Delegate frontend surface extraction to pure ``autopwn.toolkit.analyzers.js_surface.extract``."""
    endpoints: set[str] = set()
    spa_routes: set[str] = set()
    graphql_ops: set[str] = set()
    auth_headers: set[str] = set()
    vuln_libs: list[dict[str, Any]] = []
    secrets_found: list[dict[str, Any]] = []
    dom_sinks: dict[str, int] = {}
    sink_samples: list[str] = []
    for item in scripts:
        s_url = str(item.get("url") or "")
        body = str(item.get("body") or "")
        parsed = js_surface.extract(body, url=s_url)
        endpoints.update(parsed.get("endpoints") or [])
        spa_routes.update(parsed.get("spa_routes") or [])
        graphql_ops.update(parsed.get("graphql_operations") or [])
        auth_headers.update(parsed.get("auth_headers") or [])
        vuln_libs.extend(parsed.get("vulnerable_libs") or [])
        secrets_found.extend(parsed.get("secrets") or [])
        sinks = parsed.get("dom_sinks") or {}
        for k, v in (sinks.get("counts") or {}).items():
            dom_sinks[k] = dom_sinks.get(k, 0) + int(v)
        for sample in sinks.get("samples") or []:
            if len(sink_samples) < 10:
                sink_samples.append(sample)
    source_maps = discover_source_maps(scripts, headers_by_url)
    return {
        "url": page_url,
        "script_count": len(scripts),
        "endpoints": sorted(endpoints)[:200],
        "spa_routes": sorted(spa_routes)[:100],
        "graphql_operations": sorted(graphql_ops)[:80],
        "auth_headers": sorted(auth_headers)[:20],
        "source_maps": source_maps,
        "dom_sinks": {"counts": dom_sinks, "samples": sink_samples} if dom_sinks else {},
        "vulnerable_libs": vuln_libs[:50],
        "secrets": secrets_found[:50],
    }
