"""Bounded, origin-scoped browser storage inspection and write helpers (Pro-CDP T1.3).

Read-only helpers cover IndexedDB (paginated, capped, vaulted/scrubbed), Cache Storage
(metadata only — never binary blobs), passive Service Worker registrations (no mutation,
push, or sync dispatch), and same-origin Web App Manifest inspection. Write helpers
(cookies and localStorage/sessionStorage) are strictly bound to ``canonical_origin``.
"""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from ..domain.redaction import Redactor
from ..domain.vault import Vault, canonical_origin
from . import checks

MAX_IDB_DATABASES = 20
MAX_IDB_STORES = 30
MAX_IDB_PAGE_SIZE = 50
MAX_IDB_ENTRY_BYTES = 1024
MAX_CACHE_NAMES = 30
MAX_CACHE_ENTRIES = 100
MAX_SERVICE_WORKERS = 30
MAX_MANIFEST_BYTES = 64 * 1024

_SW_READ_JS = """async () => {
  if (!navigator.serviceWorker || !navigator.serviceWorker.getRegistrations) return [];
  const regs = await navigator.serviceWorker.getRegistrations();
  return regs.slice(0, 30).map(r => {
    const w = r.active || r.installing || r.waiting || {};
    return {
      scope: String(r.scope || ''),
      scriptURL: String(w.scriptURL || ''),
      state: String(w.state || ''),
      updateViaCache: String(r.updateViaCache || ''),
    };
  });
}"""

_DOM_SET_ITEM_JS = """({area, key, value}) => {
  const store = area === 'session' ? sessionStorage : localStorage;
  store.setItem(key, value);
  return {area, key, length: store.length};
}"""

_DOM_REMOVE_ITEM_JS = """({area, key}) => {
  const store = area === 'session' ? sessionStorage : localStorage;
  store.removeItem(key);
  return {area, key, length: store.length};
}"""


def safe_origin(url: str) -> str:
    """Return RFC 6454 canonical origin for http(s) URLs, or empty string otherwise."""
    try:
        parts = urlsplit(str(url or ""))
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return ""
        return canonical_origin(url)
    except ValueError:
        return ""


def _require_http_url(url: str) -> str:
    text = str(url or "").strip()
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError(f"URL must use http:// or https:// with a valid host: {text[:120]}")
    return text


def _cookie_effective_origin(cookie: dict[str, Any], current_origin: str) -> str:
    raw_url = str(cookie.get("url") or "").strip()
    if raw_url:
        return safe_origin(_require_http_url(raw_url))
    domain = str(cookie.get("domain") or "").strip().lstrip(".")
    if domain:
        if current_origin:
            cur = urlsplit(current_origin)
            scheme = "https" if cookie.get("secure") else (cur.scheme or "http")
            port = f":{cur.port}" if cur.port else ""
            if cur.hostname and cur.hostname.lower() == domain.lower():
                return current_origin
            return safe_origin(f"{scheme}://{domain}{port}")
        scheme = "https" if cookie.get("secure") else "http"
        return safe_origin(f"{scheme}://{domain}")
    return current_origin


def _validate_cookie_scope(cookie: dict[str, Any], current_origin: str) -> str:
    """Enforce cookie operations stay strictly inside ``current_origin`` when known."""
    target_origin = _cookie_effective_origin(cookie, current_origin)
    if not target_origin:
        raise ValueError("cookie operation requires a valid http(s) origin")
    if current_origin and target_origin != current_origin:
        raise ValueError(
            f"cross-origin cookie operation denied: {target_origin} != {current_origin}"
        )
    return target_origin


def _clip_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def _format_idb_value(
    raw: Any,
    *,
    hint: str,
    origin: str,
    vault: Vault,
    redactor: Redactor,
) -> tuple[str, bool]:
    if isinstance(raw, dict) and "value" in raw and len(raw) <= 3:
        inner = raw["value"]
        text = inner if isinstance(inner, str) else json.dumps(inner, default=str, ensure_ascii=False)
    elif isinstance(raw, str):
        text = raw
    else:
        text = json.dumps(raw, default=str, ensure_ascii=False)
    if checks.JWT.search(text) or (checks.SENSITIVE_KEY.search(hint) and len(text) >= 8):
        return vault.tokenize(text, kind="storage", hint=f"indexeddb:{hint}"[:60], origin=origin), False
    scrubbed = redactor.scrub(text, origin=origin)
    return _clip_utf8(str(scrubbed), MAX_IDB_ENTRY_BYTES)


def _describe_idb_database(cdp: Any, security_origin: str, name: str) -> dict[str, Any]:
    try:
        res = cdp.send(
            "IndexedDB.requestDatabase",
            {"securityOrigin": security_origin, "databaseName": name},
        ) or {}
    except Exception:
        return {"name": name, "version": None, "object_stores": []}
    db = res.get("databaseWithObjectStores") or {}
    stores = []
    for st in (db.get("objectStores") or [])[:MAX_IDB_STORES]:
        stores.append({
            "name": str(st.get("name") or ""),
            "key_path": st.get("keyPath"),
            "auto_increment": bool(st.get("autoIncrement", False)),
            "indexes": [str(ix.get("name") or "") for ix in (st.get("indexes") or [])[:20]],
        })
    return {"name": str(db.get("name") or name), "version": db.get("version"), "object_stores": stores}


def read_indexeddb_data(
    cdp: Any,
    security_origin: str,
    database_name: str,
    object_store_name: str,
    *,
    skip_count: int = 0,
    page_size: int = 20,
    vault: Vault,
    redactor: Redactor,
) -> dict[str, Any]:
    """Read one paginated slice of an IndexedDB object store (<=50 rows, <=1 KB/entry)."""
    origin = safe_origin(security_origin)
    if not origin:
        raise ValueError("IndexedDB inspection requires a valid http(s) origin")
    skip = max(0, int(skip_count or 0))
    limit = max(1, min(int(page_size or 20), MAX_IDB_PAGE_SIZE))
    res = cdp.send(
        "IndexedDB.requestData",
        {
            "securityOrigin": origin,
            "databaseName": str(database_name),
            "objectStoreName": str(object_store_name),
            "indexName": "",
            "skipCount": skip,
            "pageSize": limit,
        },
    ) or {}
    raw_entries = list(res.get("objectStoreDataEntries") or [])
    truncated = len(raw_entries) > limit
    entries: list[dict[str, Any]] = []
    for item in raw_entries[:limit]:
        key_text, key_trunc = _format_idb_value(
            item.get("key"), hint="key", origin=origin, vault=vault, redactor=redactor,
        )
        val_text, val_trunc = _format_idb_value(
            item.get("value"), hint=f"{object_store_name}:{key_text[:32]}",
            origin=origin, vault=vault, redactor=redactor,
        )
        truncated = truncated or key_trunc or val_trunc
        entries.append({"key": key_text, "value": val_text, "truncated": val_trunc})
    return {
        "origin": origin,
        "database": str(database_name),
        "object_store": str(object_store_name),
        "skip": skip,
        "page_size": limit,
        "has_more": bool(res.get("hasMore", False)),
        "truncated": truncated,
        "entries": entries,
    }


def inspect_indexeddb(
    cdp: Any,
    security_origin: str,
    *,
    database: str = "",
    store: str = "",
    skip_count: int = 0,
    page_size: int = 20,
    vault: Vault,
    redactor: Redactor,
) -> dict[str, Any]:
    """List IndexedDB databases/stores, or paginate entries when ``database`` + ``store`` are set."""
    origin = safe_origin(security_origin)
    if not origin:
        raise ValueError("IndexedDB inspection requires a valid http(s) origin")
    if database and store:
        return read_indexeddb_data(
            cdp, origin, database, store,
            skip_count=skip_count, page_size=page_size, vault=vault, redactor=redactor,
        )
    res = cdp.send("IndexedDB.requestDatabaseNames", {"securityOrigin": origin}) or {}
    names = [str(n) for n in (res.get("databaseNames") or [])]
    dbs = [_describe_idb_database(cdp, origin, name) for name in names[:MAX_IDB_DATABASES]]
    if database:
        dbs = [d for d in dbs if d["name"] == database]
    return {
        "origin": origin,
        "databases": dbs,
        "total": len(names),
        "truncated": len(names) > MAX_IDB_DATABASES,
    }


def _scrub_cache_entry(entry: dict[str, Any], origin: str, redactor: Redactor) -> dict[str, Any]:
    hdrs: dict[str, str] = {}
    for h in (entry.get("responseHeaders") or [])[:40]:
        name = str(h.get("name") or "")
        val = str(h.get("value") or "")
        if name:
            hdrs[name.lower()] = str(redactor.scrub(val, origin=origin))[:256]
    return {
        "request_url": str(redactor.scrub(str(entry.get("requestURL") or ""), origin=origin))[:300],
        "method": str(entry.get("requestMethod") or "GET"),
        "status": int(entry.get("responseStatus") or 0),
        "status_text": str(entry.get("responseStatusText") or "")[:80],
        "response_type": str(entry.get("responseType") or ""),
        "response_time": entry.get("responseTime"),
        "headers": hdrs,
    }


def inspect_cache_storage(
    cdp: Any,
    security_origin: str,
    *,
    cache_name: str = "",
    skip_count: int = 0,
    page_size: int = 50,
    redactor: Redactor,
) -> dict[str, Any]:
    """List Cache Storage caches and metadata entries only (never reads binary response blobs)."""
    origin = safe_origin(security_origin)
    if not origin:
        raise ValueError("Cache Storage inspection requires a valid http(s) origin")
    res = cdp.send("CacheStorage.requestCacheNames", {"securityOrigin": origin}) or {}
    raw_caches = list(res.get("caches") or [])
    caches = [
        {
            "cache_id": str(c.get("cacheId") or ""),
            "name": str(c.get("cacheName") or ""),
            "origin": str(c.get("securityOrigin") or origin),
        }
        for c in raw_caches[:MAX_CACHE_NAMES]
    ]
    entries: list[dict[str, Any]] = []
    truncated = len(raw_caches) > MAX_CACHE_NAMES
    if cache_name:
        selected = next((c for c in caches if c["name"] == cache_name or c["cache_id"] == cache_name), None)
        if selected and selected["cache_id"]:
            limit = max(1, min(int(page_size or 50), MAX_CACHE_ENTRIES))
            er = cdp.send(
                "CacheStorage.requestEntries",
                {"cacheId": selected["cache_id"], "skipCount": max(0, int(skip_count or 0)), "pageSize": limit},
            ) or {}
            raw_entries = list(er.get("cacheDataEntries") or [])
            truncated = truncated or len(raw_entries) > limit
            entries = [_scrub_cache_entry(e, origin, redactor) for e in raw_entries[:limit]]
    return {"origin": origin, "caches": caches, "entries": entries, "truncated": truncated}


def inspect_service_workers(page: Any, redactor: Redactor, *, current_origin: str = "") -> dict[str, Any]:
    """Passive Service Worker registration snapshot (scope/script/state; zero mutation or dispatch)."""
    try:
        raw = page.evaluate(_SW_READ_JS) or []
    except Exception:
        raw = []
    if not isinstance(raw, list):
        raw = []
    workers = [
        {
            "scope": str(redactor.scrub(str(w.get("scope") or ""), origin=current_origin))[:300],
            "script_url": str(redactor.scrub(str(w.get("scriptURL") or ""), origin=current_origin))[:300],
            "state": str(w.get("state") or ""),
            "update_via_cache": str(w.get("updateViaCache") or ""),
        }
        for w in raw[:MAX_SERVICE_WORKERS]
        if isinstance(w, dict)
    ]
    return {"origin": current_origin, "count": len(workers), "workers": workers, "truncated": len(raw) > MAX_SERVICE_WORKERS}


def inspect_manifest(cdp: Any, current_origin: str, redactor: Redactor) -> dict[str, Any]:
    """Inspect same-origin Web App Manifest via CDP (<=64 KB, scrubbed, zero cross-origin fetch)."""
    origin = safe_origin(current_origin)
    if not origin:
        raise ValueError("manifest inspection requires a valid http(s) origin")
    res = cdp.send("Page.getAppManifest", {}) or {}
    manifest_url = str(res.get("url") or "")
    same_origin = (not manifest_url) or (safe_origin(manifest_url) == origin)
    raw_data = str(res.get("data") or "") if same_origin else ""
    errors = [redactor.scrub(str(e), origin=origin) for e in (res.get("errors") or [])[:20]]
    if manifest_url and not same_origin:
        errors.append("cross-origin manifest skipped (same-origin policy)")
    try:
        install = (cdp.send("Page.getInstallabilityErrors", {}) or {}).get("installabilityErrors") or []
    except Exception:
        install = []
    scrubbed_raw = str(redactor.scrub(raw_data, origin=origin)) if raw_data else ""
    parsed: Any = None
    if scrubbed_raw:
        try:
            parsed = redactor.scrub(json.loads(scrubbed_raw), origin=origin)
        except (ValueError, TypeError):
            parsed = None
    clipped_raw, truncated = _clip_utf8(scrubbed_raw, MAX_MANIFEST_BYTES)
    if truncated:
        parsed = None
    return {
        "origin": origin,
        "url": str(redactor.scrub(manifest_url, origin=origin))[:300],
        "same_origin": same_origin,
        "raw": clipped_raw,
        "data": parsed,
        "errors": errors,
        "installability_errors": [redactor.scrub(e, origin=origin) for e in install[:20]],
        "truncated": truncated,
    }


def cookie_flag_summary(cookies: list[dict[str, Any]], vault: Vault, *, current_origin: str = "") -> list[dict[str, Any]]:
    """Return cookie metadata + security flags with every value vaulted."""
    out: list[dict[str, Any]] = []
    for c in cookies:
        raw_val = str(c.get("value") or "")
        name = str(c.get("name") or "")
        c_origin = _cookie_effective_origin(c, current_origin) or current_origin
        out.append({
            "name": name,
            "value": vault.tokenize(raw_val, kind="cookie", hint=name, origin=c_origin) if raw_val else "",
            "length": len(raw_val),
            "domain": str(c.get("domain") or ""),
            "path": str(c.get("path") or "/"),
            "expires": c.get("expires"),
            "session": bool(c.get("expires", -1) in (-1, None, 0)),
            "httpOnly": bool(c.get("httpOnly", False)),
            "secure": bool(c.get("secure", False)),
            "sameSite": str(c.get("sameSite") or ""),
        })
    return out


def set_cookie(
    context: Any,
    cookie: dict[str, Any],
    *,
    current_origin: str,
    vault: Vault,
    fallback_url: str = "",
) -> dict[str, Any]:
    """Set one cookie strictly bound to ``current_origin`` with vault secret injection."""
    if not isinstance(cookie, dict) or not cookie.get("name"):
        raise ValueError("set_cookie requires a cookie object with a name")
    fields = ("name", "value", "url", "domain", "path", "expires", "httpOnly", "secure", "sameSite")
    prepared = {k: v for k, v in cookie.items() if k in fields}
    if not prepared.get("url") and not (prepared.get("domain") and prepared.get("path")):
        prepared["url"] = fallback_url or current_origin
    target_origin = _validate_cookie_scope(prepared, current_origin)
    prepared["value"] = vault.inject(str(prepared.get("value") or ""), origin=target_origin)
    context.add_cookies([prepared])
    return {"origin": target_origin, "name": str(prepared["name"]), "set": True}


def delete_cookie(
    context: Any,
    *,
    name: str,
    current_origin: str,
    domain: str = "",
    path: str = "/",
    url: str = "",
) -> dict[str, Any]:
    """Delete one cookie strictly inside ``current_origin`` (never invokes denied Network.deleteCookies)."""
    cookie_name = str(name or "").strip()
    if not cookie_name:
        raise ValueError("delete_cookie requires name")
    probe: dict[str, Any] = {"name": cookie_name, "path": path or "/"}
    if url:
        probe["url"] = url
    elif domain:
        probe["domain"] = domain
    target_origin = _validate_cookie_scope(probe, current_origin)
    host = urlsplit(target_origin).hostname or ""
    if hasattr(context, "clear_cookies"):
        kw: dict[str, Any] = {"name": cookie_name, "path": path or "/"}
        if domain:
            kw["domain"] = domain.lstrip(".")
        elif host:
            kw["domain"] = host
        context.clear_cookies(**kw)
        return {"origin": target_origin, "name": cookie_name, "deleted": True}
    raise RuntimeError("browser context does not support safe cookie deletion")


def dom_storage_set_item(
    page: Any,
    *,
    area: str,
    key: str,
    value: Any,
    current_origin: str,
    vault: Vault,
) -> dict[str, Any]:
    """Write one origin-scoped localStorage/sessionStorage entry with vault secret injection."""
    norm_area = str(area or "local").strip().lower()
    if norm_area not in ("local", "session"):
        raise ValueError("storage area must be 'local' or 'session'")
    origin = safe_origin(current_origin)
    if not origin:
        raise ValueError("dom_storage write requires a valid http(s) origin")
    item_key = str(key or "")
    if not item_key:
        raise ValueError("dom_storage set_item requires a non-empty key")
    injected = vault.inject(str(value if value is not None else ""), origin=origin)
    page.evaluate(_DOM_SET_ITEM_JS, {"area": norm_area, "key": item_key, "value": injected})
    return {"origin": origin, "area": norm_area, "key": item_key, "set": True}


def dom_storage_remove_item(
    page: Any,
    *,
    area: str,
    key: str,
    current_origin: str,
) -> dict[str, Any]:
    """Remove one origin-scoped localStorage/sessionStorage entry."""
    norm_area = str(area or "local").strip().lower()
    if norm_area not in ("local", "session"):
        raise ValueError("storage area must be 'local' or 'session'")
    origin = safe_origin(current_origin)
    if not origin:
        raise ValueError("dom_storage remove_item requires a valid http(s) origin")
    item_key = str(key or "")
    if not item_key:
        raise ValueError("dom_storage remove_item requires a non-empty key")
    page.evaluate(_DOM_REMOVE_ITEM_JS, {"area": norm_area, "key": item_key})
    return {"origin": origin, "area": norm_area, "key": item_key, "removed": True}
