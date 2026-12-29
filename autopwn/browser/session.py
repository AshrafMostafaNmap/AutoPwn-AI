"""Remote Playwright Chromium session with hardened Pro-CDP, intercept, and privacy masking (T1.3).

Every network request leaves Chromium strictly through the scope-enforcing proxy using per-run
HMAC credentials (`proxy_url_for`). Raw CDP commands pass through a strict default-deny
method allowlist (`_CDP_ALLOWED_METHODS`), parameter validation, ephemeral sessions, and
`Debugger.setSkipAllPauses(true)`.
"""
from __future__ import annotations

import base64
import json
import logging
import math
import re
import threading
import time
import uuid
from collections import Counter, OrderedDict, deque
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from ..domain.redaction import Redactor
from ..domain.vault import PLACEHOLDER, Vault
from . import checks, sources, storage
from .devtools import (
    InitiatorTracker,
    RealtimeEventBuffer,
    correlate_network_with_flows,
    diff_context_results,
    format_aria_snapshot,
    vault_storage,
)

log = logging.getLogger(__name__)

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 AutoPwnAI/3.0"
MAX_SCRIPTS = 40
MAX_SCRIPT_BYTES = 512 * 1024
MAX_SCRIPTS_TOTAL_BYTES = 8 * 1024 * 1024
MAX_PW_TIMEOUT_MS = 40_000                              # strictly below WarmSessionPool's 45s call timeout
MAX_CHECKPOINT_BYTES = 256 * 1024
MAX_ONDEMAND_BYTES = 1024 * 1024
MAX_SCREENSHOT_BYTES = MAX_ONDEMAND_BYTES
MAX_CLIP_DIM = 1440
CHECKPOINT_DEBOUNCE_MS = 1500
MAX_CONSOLE = 400
MAX_AUDIT_ISSUES = 200
MAX_EVAL_EXPR = 8000
MAX_EVAL_ARG_BYTES = 8192
MAX_EVAL_TIMEOUT_MS = 10_000
MIN_EVAL_TIMEOUT_MS = 100
DEFAULT_EVAL_TIMEOUT_MS = 5000
DEFAULT_EVAL_MAX_BYTES = 16_384
MAX_EVAL_BYTES = 32_768
MIN_EVAL_BYTES = 256
INTERCEPT_HOLD_TTL_S = 30.0
MAX_PAUSED = 32
MAX_INTERCEPT_RULES = 32
_NAV_POOL_BUDGET_MS = 36_000
DEFAULT_VIEWPORT = {"width": 1280, "height": 720}
MAX_DOC_DEPTH = 4
MAX_AX_DEPTH = 5
_REF_RX = re.compile(r"^@?(e\d+)$")
_SAFE_LOCALE_RX = re.compile(r"^[A-Za-z0-9_/\-+.]{1,64}$")
_UNSAFE_URL_ATTRS = frozenset({"href", "src", "action", "formaction", "xlink:href", "data", "poster"})
_FORBIDDEN_SCHEMES = ("file:", "chrome:", "chrome-extension:", "devtools:", "javascript:", "data:", "vbscript:")
_PROXY_BYPASS_KEYS = frozenset({"proxy", "bypassproxy", "ignorecertificateerrors", "proxybypasslist"})
_URL_PARAM_KEYS = frozenset({"url", "urls", "origin", "securityorigin", "sourceurl", "scripturl", "targeturl"})
_EDIT_DOM_ACTIONS = frozenset({
    "enable", "remove_disabled", "remove_readonly", "remove_maxlength",
    "unhide", "set_attr", "remove_attr", "set_value",
})
_BENIGN_COOKIE_NAMES = frozenset({
    "language", "lang", "locale", "theme", "cookieconsent_status",
    "currency", "tz", "timezone", "i18n", "color_mode",
})
_SENSITIVE_COOKIE_NAME_RX = re.compile(
    r"(?i)(token|auth|jwt|csrf|xsrf|session|sess|sid|phpsessid|jsessionid|api[_-]?key|secret|bearer|pass|pwd|key)"
)
_JWT_VALUE_RX = re.compile(r"^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}$")

# Strict default-deny CDP method allowlist (Pro-CDP T1.3).
# Note: Network.getCertificate (NOT Security.getCertificate) and Security.visibleSecurityStateChanged
# (NOT deprecated Security.securityStateChanged) per ToT DevTools Protocol.
_CDP_ALLOWED_METHODS = frozenset({
    # DOM read
    "DOM.getDocument", "DOM.querySelector", "DOM.querySelectorAll", "DOM.getOuterHTML",
    "DOM.getAttributes", "DOM.getBoxModel", "DOM.getNodeForLocation", "DOM.describeNode",
    "DOM.getFrameOwner", "DOM.getContentQuads",
    # DOMDebugger
    "DOMDebugger.getEventListeners",
    # Accessibility
    "Accessibility.getFullAXTree", "Accessibility.getPartialAXTree", "Accessibility.queryAXTree",
    # CSS read
    "CSS.enable", "CSS.getMatchedStylesForNode", "CSS.getComputedStyleForNode", "CSS.getInlineStylesForNode",
    "CSS.getStyleSheetText", "CSS.getPlatformFontsForNode", "CSS.getMediaQueries",
    # Network read
    "Network.getAllCookies", "Network.getCookies", "Network.getResponseBody",
    "Network.getRequestPostData", "Network.getCertificate", "Network.getSecurityIsolationStatus",
    # Security ToT
    "Security.visibleSecurityStateChanged",
    # Page read + non-universal isolated world
    "Page.getFrameTree", "Page.getLayoutMetrics", "Page.getResourceTree", "Page.getResourceContent",
    "Page.getAppManifest", "Page.getInstallabilityErrors", "Page.getNavigationHistory",
    "Page.getOriginTrials", "Page.getPermissionsPolicyState", "Page.createIsolatedWorld",
    # Debugger safe read/skip
    "Debugger.getScriptSource", "Debugger.getPossibleBreakpoints", "Debugger.setSkipAllPauses",
    # Runtime passive/cleanup
    "Runtime.getProperties", "Runtime.consoleAPICalled", "Runtime.exceptionThrown",
    "Runtime.releaseObject", "Runtime.releaseObjectGroup",
    # Telemetry / Logs / Audits / Perf
    "Log.entryAdded", "Audits.issueAdded", "Performance.getMetrics",
    # Storage read + current-origin clear
    "Storage.getUsageAndQuota", "Storage.getTrustTokens", "Storage.getStorageKeyForFrame",
    "Storage.getCookies", "Storage.clearDataForOrigin",
    # Bounded emulation
    "Emulation.setDeviceMetricsOverride", "Emulation.setUserAgentOverride",
    "Emulation.setLocaleOverride", "Emulation.setTimezoneOverride",
    # Scoped Fetch interception
    "Fetch.enable", "Fetch.continueRequest", "Fetch.fulfillRequest", "Fetch.failRequest", "Fetch.disable",
})

_CDP_DENIED_HINTS: dict[str, str] = {
    "Page.captureScreenshot": "use capture_screenshot / browser_eval_capture(action='screenshot')",
    "Page.navigate": "use navigate / browser_session(action='navigate')",
    "Page.navigateToHistoryEntry": "use history / browser_session(action='history')",
    "DOM.setFileInputFiles": "use staged upload tool instead of raw DOM.setFileInputFiles",
    "Runtime.evaluate": "use hardened evaluate / browser_eval_capture(action='evaluate')",
    "Runtime.callFunctionOn": "use hardened evaluate / browser_eval_capture(action='evaluate')",
    "Runtime.addBinding": "bindings are disabled; use hardened evaluate",
    "Runtime.runScript": "use hardened evaluate",
    "Network.setCookie": "use origin-scoped set_cookie / browser_inspect_storage",
    "Network.setCookies": "use origin-scoped set_cookie / browser_inspect_storage",
    "Network.deleteCookies": "use origin-scoped delete_cookie / browser_inspect_storage",
    "Network.setExtraHTTPHeaders": "use scoped intercept rules instead",
    "Network.setRequestInterception": "use Fetch.* or browser_inspect_network intercept rules",
    "Storage.setCookies": "use origin-scoped set_cookie / browser_inspect_storage",
    "Security.getCertificate": "use Network.getCertificate (Security.getCertificate does not exist in ToT CDP)",
    "Security.securityStateChanged": "use Security.visibleSecurityStateChanged (deprecated event)",
}

_SNAPSHOT_JS = """() => {
  const sel = 'a[href],button,input,select,textarea,[role=button],[role=link],[onclick],summary,form';
  const out = []; let n = 0;
  for (const el of document.querySelectorAll(sel)) {
    const r = el.getBoundingClientRect();
    const visible = !!(r.width || r.height) && getComputedStyle(el).visibility !== 'hidden';
    const ref = 'e' + (++n);
    el.setAttribute('data-autopwn-ref', ref);
    const val = el.type === 'password' ? '' : (el.value || '');
    out.push({ref, tag: el.tagName.toLowerCase(), role: el.getAttribute('role') || '', type: el.type || '',
      name: el.name || el.id || '',
      text: (el.innerText || val || el.placeholder || el.getAttribute('aria-label') || '').trim().slice(0, 80),
      href: el.getAttribute('href') || '', action: el.getAttribute('action') || '', visible});
    if (n >= 300) break;
  }
  return out;
}"""

_DOM_JS = """(selector) => {
  const q = s => Array.from(document.querySelectorAll(s));
  const comments = []; const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
  while (walker.nextNode() && comments.length < 30) comments.push(walker.currentNode.nodeValue.trim().slice(0, 200));
  const forms = q('form').slice(0, 30).map(f => ({action: f.getAttribute('action') || '', method: (f.method || 'get').toUpperCase(),
    inputs: Array.from(f.elements).slice(0, 40).map(i => ({name: i.name || '', type: i.type || i.tagName.toLowerCase(),
      autocomplete: i.getAttribute('autocomplete') || '', hidden: i.type === 'hidden', required: !!i.required}))}));
  const handlers = q('*').filter(e => Array.from(e.attributes).some(a => a.name.startsWith('on'))).length;
  const el = selector ? document.querySelector(selector) : null;
  return {title: document.title, url: location.href, forms, comments,
    links: q('a[href]').slice(0, 300).map(a => a.href),
    iframes: q('iframe').map(f => f.src).slice(0, 20),
    meta: q('meta[name],meta[http-equiv]').map(m => (m.name || m.httpEquiv) + '=' + (m.content || '').slice(0, 120)).slice(0, 30),
    inline_scripts: q('script:not([src])').length, external_scripts: q('script[src]').map(s => s.src).slice(0, 100),
    inline_handlers: handlers, html: el ? el.outerHTML.slice(0, 20000) : null};
}"""

_APP_JS = """async () => {
  const dump = s => { const o = {}; for (let i = 0; i < s.length; i++) { const k = s.key(i); o[k] = s.getItem(k); } return o; };
  let idb = [], caches_ = [], workers = [];
  try { idb = (await indexedDB.databases()).map(d => ({name: d.name, version: d.version})); } catch (e) {}
  try { caches_ = await caches.keys(); } catch (e) {}
  try { workers = (await navigator.serviceWorker.getRegistrations()).map(r => ({scope: r.scope,
        script: (r.active || r.installing || r.waiting || {}).scriptURL || '',
        state: ((r.active || r.installing || r.waiting || {}).state) || ''})); } catch (e) {}
  const manifest = (document.querySelector('link[rel=manifest]') || {}).href || '';
  return {localStorage: dump(localStorage), sessionStorage: dump(sessionStorage), indexedDB: idb,
          cacheStorage: caches_, serviceWorkers: workers, manifest,
          frames: Array.from(document.querySelectorAll('iframe')).map(f => f.src)};
}"""

_INLINE_SCRIPTS_JS = """() => Array.from(document.querySelectorAll('script:not([src])'))
  .slice(0, 30).map((s, i) => ({url: location.href + '#inline-' + (i + 1), body: (s.textContent || '').slice(0, 100000)}))"""

_EDIT_DOM_JS = """({selector, action, attr, value}) => {
  const nodes = Array.from(document.querySelectorAll(selector)).slice(0, 20);
  let changed = 0;
  for (const el of nodes) {
    if (action === 'enable' || action === 'remove_disabled') { el.removeAttribute('disabled'); el.disabled = false; changed++; }
    else if (action === 'remove_readonly') { el.removeAttribute('readonly'); el.readOnly = false; changed++; }
    else if (action === 'remove_maxlength') { el.removeAttribute('maxlength'); changed++; }
    else if (action === 'unhide') {
      if (el.type === 'hidden') el.type = 'text';
      el.removeAttribute('hidden');
      if (el.style) { if (el.style.display === 'none') el.style.display = ''; if (el.style.visibility === 'hidden') el.style.visibility = ''; }
      changed++;
    } else if (action === 'set_attr') { el.setAttribute(attr, value); changed++; }
    else if (action === 'remove_attr') { el.removeAttribute(attr); changed++; }
    else if (action === 'set_value') {
      el.value = value;
      el.dispatchEvent(new Event('input', {bubbles: true}));
      el.dispatchEvent(new Event('change', {bubbles: true}));
      changed++;
    }
  }
  return {matched: nodes.length, changed};
}"""

_MASK_JS = """(secrets) => {
  /* autopwn-mask */
  const state = window.__autopwnMaskState = {styles: [], texts: [], values: []};
  const sel = 'input[type=password],[autocomplete*="password"],[autocomplete="one-time-code"],[data-sensitive]';
  for (const el of document.querySelectorAll(sel)) {
    state.styles.push([el, el.style.filter, el.style.webkitTextSecurity, el.style.color]);
    el.style.filter = 'blur(8px)';
    el.style.webkitTextSecurity = 'disc';
    el.style.color = 'transparent';
    if ('value' in el && el.value) {
      state.values.push([el, el.value]);
      el.value = '•'.repeat(Math.min(el.value.length, 16));
    }
  }
  const needles = (secrets || []).filter(s => typeof s === 'string' && s.length >= 4);
  if (needles.length && document.body) {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      let text = node.nodeValue || '';
      let replaced = text;
      for (const n of needles) {
        if (replaced.includes(n)) replaced = replaced.split(n).join('[MASKED]');
      }
      if (replaced !== text) {
        state.texts.push([node, text]);
        node.nodeValue = replaced;
      }
    }
    for (const inp of document.querySelectorAll('input,textarea')) {
      const val = inp.value || '';
      if (!val) continue;
      let replaced = val;
      for (const n of needles) {
        if (replaced.includes(n)) replaced = replaced.split(n).join('[MASKED]');
      }
      if (replaced !== val) {
        state.values.push([inp, val]);
        inp.value = replaced;
      }
    }
  }
  return {masked: state.styles.length + state.texts.length + state.values.length};
}"""

_UNMASK_JS = """() => {
  /* autopwn-unmask */
  const state = window.__autopwnMaskState;
  if (!state) return {restored: 0};
  for (const [el, f, w, c] of state.styles || []) {
    el.style.filter = f;
    el.style.webkitTextSecurity = w;
    el.style.color = c;
  }
  for (const [node, orig] of state.texts || []) node.nodeValue = orig;
  for (const [el, orig] of state.values || []) el.value = orig;
  const total = (state.styles || []).length + (state.texts || []).length + (state.values || []).length;
  delete window.__autopwnMaskState;
  return {restored: total};
}"""


def _is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    return "timeout" in name or "timeout" in msg or "timed out" in msg


def _looks_high_entropy_or_jwt(val: str) -> bool:
    if _JWT_VALUE_RX.match(val):
        return True
    if len(val) < 20:
        return False
    counts = Counter(val)
    total = len(val)
    entropy = -sum((n / total) * math.log2(n / total) for n in counts.values())
    return entropy >= 3.8


def _should_vault_cookie(name: str, val: str) -> bool:
    if not val:
        return False
    if name.strip().lower() in _BENIGN_COOKIE_NAMES and not _looks_high_entropy_or_jwt(val):
        return False
    if len(val) < 6 and not _SENSITIVE_COOKIE_NAME_RX.search(name):
        return False
    return True


def _safe_origin(url: str) -> str:
    return storage.safe_origin(url)


def _cookie_origin(cookie: dict[str, Any], fallback: str) -> str:
    raw_url = str(cookie.get("url") or "")
    if raw_url:
        return _safe_origin(raw_url)
    domain = str(cookie.get("domain") or "").lstrip(".")
    if domain:
        scheme = "https" if cookie.get("secure") else "http"
        return _safe_origin(f"{scheme}://{domain}")
    return fallback


def _require_http_url(url: str) -> str:
    text = str(url or "").strip()
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError(f"URL must use http:// or https:// with a valid host: {text[:120]}")
    return text


def _build_safe_eval_expr(expression: str, arg: Any) -> str:
    """Wrap user expression with a cycle/DOM/BigInt/Map/Set/ArrayBuffer-safe bounded serializer."""
    arg_literal = "undefined" if arg is None else json.dumps(arg, ensure_ascii=False)
    return (
        "(() => {"
        " const __safeSer = (v, seen = new WeakSet(), d = 0) => {"
        "   if (v === null || v === undefined) return v;"
        "   const t = typeof v;"
        "   if (t === 'bigint') return v.toString() + 'n';"
        "   if (t === 'function' || t === 'symbol') return '[' + t + ']';"
        "   if (t !== 'object') return v;"
        "   if (d >= 6) return '[MaxDepth]';"
        "   if (v.nodeType === 1) return '[Element <' + String(v.tagName || '').toLowerCase() + '>]';"
        "   if (v.nodeType) return '[Node ' + v.nodeType + ']';"
        "   if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) return '[ArrayBuffer ' + v.byteLength + ' bytes]';"
        "   if (seen.has(v)) return '[Circular]';"
        "   seen.add(v);"
        "   if (v instanceof Map) return {__type: 'Map', entries: Array.from(v.entries()).slice(0, 50).map(([k, val]) => [__safeSer(k, seen, d + 1), __safeSer(val, seen, d + 1)])};"
        "   if (v instanceof Set) return {__type: 'Set', values: Array.from(v.values()).slice(0, 50).map(val => __safeSer(val, seen, d + 1))};"
        "   if (Array.isArray(v)) return v.slice(0, 100).map(x => __safeSer(x, seen, d + 1));"
        "   const out = {}; let n = 0;"
        "   for (const k of Object.keys(v)) { if (n++ >= 50) { out.__truncated = true; break; } out[k] = __safeSer(v[k], seen, d + 1); }"
        "   return out;"
        " };"
        f" const __arg = {arg_literal};"
        f" const __fn = () => ({expression});"
        " const __v = __fn();"
        " const __res = typeof __v === 'function' ? (__arg !== undefined ? __v(__arg) : __v()) : __v;"
        " return Promise.resolve(__res).then(r => __safeSer(r));"
        "})()"
    )


def _check_url_and_proxy_params(obj: Any, scope_check: Callable[[str], None]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            lk = str(k).lower().replace("-", "").replace("_", "")
            if lk in _PROXY_BYPASS_KEYS:
                raise ValueError(f"CDP param '{k}' is denied (proxy/TLS isolation guard)")
            if lk in _URL_PARAM_KEYS and isinstance(v, str) and v.strip():
                _validate_cdp_url_param(v, scope_check)
            elif lk == "urlpattern" and isinstance(v, str) and v.strip():
                low = v.strip().lower()
                if any(low.startswith(s) for s in _FORBIDDEN_SCHEMES):
                    raise ValueError(f"non-http(s) URL pattern denied: {v[:80]}")
            elif lk == "args" and isinstance(v, list):
                for item in v:
                    s = str(item).lower()
                    if "proxy-bypass" in s or "no-proxy-server" in s or "disable-web-security" in s:
                        raise ValueError("proxy bypass flag denied in CDP params")
            else:
                _check_url_and_proxy_params(v, scope_check)
    elif isinstance(obj, list):
        for item in obj:
            _check_url_and_proxy_params(item, scope_check)


def _validate_cdp_url_param(raw: str, scope_check: Callable[[str], None]) -> None:
    low = raw.strip().lower()
    if any(low.startswith(s) for s in _FORBIDDEN_SCHEMES):
        raise ValueError(f"non-http(s) URL param denied (must use http:// or https://): {raw[:80]}")
    if "://" in low:
        scope_check(raw)


def _validate_emulation_params(method: str, params: dict[str, Any]) -> None:
    if method == "Emulation.setDeviceMetricsOverride":
        w = int(params.get("width", 1280))
        h = int(params.get("height", 720))
        dsf = float(params.get("deviceScaleFactor", 1))
        if not (1 <= w <= 1920 and 1 <= h <= 1440 and 0 < dsf <= 2):
            raise ValueError("Emulation.setDeviceMetricsOverride out of bounds (max 1920x1440, dsf<=2)")
    elif method == "Emulation.setUserAgentOverride":
        ua = str(params.get("userAgent") or "")
        if len(ua) > 512 or "\r" in ua or "\n" in ua:
            raise ValueError("Emulation.setUserAgentOverride userAgent invalid or >512 chars")
    elif method in ("Emulation.setLocaleOverride", "Emulation.setTimezoneOverride"):
        key = "locale" if "Locale" in method else "timezoneId"
        val = str(params.get(key) or "")
        if val and not _SAFE_LOCALE_RX.match(val):
            raise ValueError(f"{method} {key} invalid")


def _validate_cdp_method_specific(method: str, params: dict[str, Any], current_origin: str, scope_check: Callable[[str], None]) -> dict[str, Any]:
    out = dict(params)
    if method == "DOM.getDocument":
        depth = int(out.get("depth", MAX_DOC_DEPTH))
        if depth < 0 or depth > MAX_DOC_DEPTH:
            raise ValueError(f"DOM.getDocument depth must be 0..{MAX_DOC_DEPTH}")
        out["depth"] = depth
    elif method == "Accessibility.getFullAXTree":
        depth = int(out.get("depth", MAX_AX_DEPTH))
        if depth < 1 or depth > MAX_AX_DEPTH:
            raise ValueError(f"Accessibility.getFullAXTree depth must be 1..{MAX_AX_DEPTH}")
        out["depth"] = depth
    elif method == "Page.createIsolatedWorld":
        if out.get("grantUniversalAccess") or out.get("grantUniveralAccess"):
            raise ValueError("Page.createIsolatedWorld grantUniversalAccess must be False")
        out["grantUniveralAccess"] = False
    elif method == "Storage.clearDataForOrigin":
        req_origin = _safe_origin(str(out.get("origin") or ""))
        if not current_origin or req_origin != current_origin:
            raise ValueError(f"Storage.clearDataForOrigin origin must match current origin ({current_origin})")
    elif method.startswith("Emulation."):
        _validate_emulation_params(method, out)
    elif method in ("Fetch.continueRequest", "Fetch.fulfillRequest") and out.get("url"):
        scope_check(str(out["url"]))
    return out


def playwright_proxy(proxy_url: str) -> dict[str, str]:
    """Convert `http://user:pass@host:port` into Playwright's `{server, username, password}` dict."""
    parts = urlsplit(proxy_url)
    host = parts.hostname or ""
    host = f"[{host}]" if ":" in host else host
    server = f"{parts.scheme or 'http'}://{host}" + (f":{parts.port}" if parts.port else "")
    cfg: dict[str, str] = {"server": server}
    if parts.username:
        cfg["username"] = parts.username
    if parts.password:
        cfg["password"] = parts.password
    return cfg


def _selector_for(ref: str) -> str:
    m = _REF_RX.match(ref.strip())
    return f'[data-autopwn-ref="{m.group(1)}"]' if m else ref


def _glob_match(pattern: str, url: str) -> bool:
    if not pattern:
        return True
    if "*" not in pattern:
        return pattern in url
    rx: list[str] = []
    i, n = 0, len(pattern)
    while i < n:
        if pattern[i] == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                rx.append(".*")
                i += 2
            else:
                rx.append("[^/]*")
                i += 1
        else:
            rx.append(re.escape(pattern[i]))
            i += 1
    return re.fullmatch("".join(rx), url) is not None


def _default_pw_factory():
    from playwright.sync_api import sync_playwright
    return sync_playwright().start()


def _is_blank_image(raw: bytes, *, std_threshold: float = 3.0) -> bool:
    """Return True only when Pillow decodes a valid image that is effectively a single solid color."""
    if not raw:
        return False
    try:
        import io

        from PIL import Image, ImageStat

        with Image.open(io.BytesIO(raw)) as img:
            gray = img.convert("L").resize((64, 64))
            stddev = ImageStat.Stat(gray).stddev
            return bool(stddev and stddev[0] < std_threshold)
    except Exception:
        return False


def _wait_paint_ready(page: Any, timeout_ms: int) -> None:
    wait_fn = getattr(page, "wait_for_function", None)
    if not callable(wait_fn):
        return
    try:
        wait_fn(
            "() => Boolean(document.body && (document.body.innerText.trim().length > 0 "
            "|| document.querySelectorAll('input,button,a,form,canvas,svg,img').length > 0))",
            timeout=min(1_500, max(400, timeout_ms)),
        )
    except Exception:
        pass


class BrowserSession:
    """One proxied Chromium session connected to the isolated remote Playwright server."""

    def __init__(
        self,
        ws_url: str,
        proxy_url: str,
        *,
        vault: Vault | None = None,
        storage_state: dict[str, Any] | None = None,
        nav_timeout_ms: int = 20_000,
        pw_factory: Callable[[], Any] | None = None,
        scope_checker: Callable[[str], bool] | None = None,
    ):
        if not ws_url:
            raise RuntimeError("AUTOPWN_BROWSER_WS_URL is not configured")
        if not proxy_url:
            raise RuntimeError("AUTOPWN_PROXY_URL is required for browser sessions")
        self.ws_url = ws_url
        self.proxy_cfg = playwright_proxy(proxy_url)
        self.vault = vault if vault is not None else Vault()
        self.redactor = Redactor(self.vault)
        self._storage_state = storage_state
        self.nav_timeout_ms = min(max(1_000, int(nav_timeout_ms)), MAX_PW_TIMEOUT_MS)
        self._pw_factory = pw_factory or _default_pw_factory
        self._scope_checker = scope_checker
        self.initiators = InitiatorTracker()
        self.realtime = RealtimeEventBuffer(self.redactor)
        self._console: deque[dict[str, str]] = deque(maxlen=MAX_CONSOLE)
        self._cdp_responses: deque[dict[str, Any]] = deque(maxlen=200)
        self._audit_issues: deque[dict[str, Any]] = deque(maxlen=MAX_AUDIT_ISSUES)
        self._security_state: dict[str, Any] = {}
        self._scripts: OrderedDict[str, str] = OrderedDict()
        self._script_headers: OrderedDict[str, dict[str, str]] = OrderedDict()
        self._scripts_bytes = 0
        self._scripts_origin = ""
        self._doc_headers: OrderedDict[str, dict[str, str]] = OrderedDict()
        self._doc_status: OrderedDict[str, int] = OrderedDict()
        self._doc_error_bodies: OrderedDict[str, str] = OrderedDict()
        self._requests: deque[dict[str, str]] = deque(maxlen=1000)
        self._known_refs: set[str] = set()
        self._intercept_rules: list[dict[str, Any]] = []
        self._intercept_on = False
        self._paused: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._paused_lock = threading.Lock()
        self._last_checkpoint_ts = 0.0
        self._pw = self._browser = self._context = self._page = self._cdp = None

    @property
    def current_url(self) -> str:
        return str(getattr(self._page, "url", "") or "")

    def set_scope_checker(self, checker: Callable[[str], bool] | None) -> None:
        self._scope_checker = checker

    def reload_vault(self, vault: Vault) -> None:
        if vault is not self.vault:
            self.vault.merge_from(vault)
        self.redactor = Redactor(self.vault)
        self.realtime.set_redactor(self.redactor)

    def has_ref(self, ref: str) -> bool:
        m = _REF_RX.match(ref.strip())
        return bool(m and m.group(1) in self._known_refs)

    def _verify_target_url(self, url: str) -> str:
        checked = _require_http_url(url)
        if self._scope_checker is not None and not self._scope_checker(checked):
            raise ValueError(f"target URL is out of scope: {checked[:160]}")
        return checked

    def __enter__(self) -> BrowserSession:
        self.open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def open(self) -> None:
        try:
            self._pw = self._pw_factory()
            self._browser = self._pw.chromium.connect(self.ws_url, timeout=15_000)
            ctx_kw: dict[str, Any] = {
                "proxy": self.proxy_cfg,
                "ignore_https_errors": True,
                "user_agent": USER_AGENT,
                "viewport": dict(DEFAULT_VIEWPORT),
            }
            if self._storage_state:
                ctx_kw["storage_state"] = self._storage_state
            self._context = self._browser.new_context(**ctx_kw)
            self._page = self._context.new_page()
            self._attach_listeners(self._context, self._page)
        except BaseException:
            self.close()
            raise

    def _attach_listeners(self, context: Any, page: Any) -> None:
        try:
            self._cdp = context.new_cdp_session(page)
            for cmd, params in (
                ("Network.enable", {}),
                ("Performance.enable", {}),
                ("Security.enable", {}),
                ("Log.enable", {}),
                ("Audits.enable", {}),
                ("Debugger.setSkipAllPauses", {"skip": True}),
            ):
                try:
                    self._cdp.send(cmd, params) if params else self._cdp.send(cmd)
                except Exception:
                    pass
            self._cdp.on("Network.requestWillBeSent", self.initiators.on_request_will_be_sent)
            self._cdp.on("Network.responseReceived", self._on_cdp_response)
            self._cdp.on("Network.webSocketFrameReceived", lambda p: self.realtime.on_ws_frame("received", p))
            self._cdp.on("Network.webSocketFrameSent", lambda p: self.realtime.on_ws_frame("sent", p))
            self._cdp.on("Network.eventSourceMessageReceived", self.realtime.on_sse_message)
            self._cdp.on("Security.visibleSecurityStateChanged", self._on_cdp_security)
            self._cdp.on("Log.entryAdded", self._on_log_entry)
            self._cdp.on("Audits.issueAdded", self._on_audit_issue)
        except Exception:
            log.debug("CDP session unavailable on remote browser", exc_info=True)
        page.on("console", self._on_console)
        page.on("pageerror", self._on_pageerror)
        page.on("response", self._on_response)

    def force_abort(self) -> None:
        """Best-effort hard disconnect of the Playwright transport to kill stuck remote Chromium renderers."""
        try:
            impl = getattr(self._pw, "_impl_obj", None)
            conn = getattr(impl, "_connection", None)
            transport = getattr(conn, "_transport", None)
            proc = getattr(transport, "_proc", None)
            if proc is not None and hasattr(proc, "kill"):
                proc.kill()
        except Exception:
            pass

    def _with_ephemeral_cdp(self, fn: Callable[[Any], Any]) -> Any:
        if self._context is None:
            raise RuntimeError("no browser context is open")
        cdp = self._context.new_cdp_session(self._page)
        try:
            try:
                cdp.send("Debugger.setSkipAllPauses", {"skip": True})
            except Exception:
                pass
            return fn(cdp)
        finally:
            try:
                cdp.detach()
            except Exception:
                pass

    def _on_console(self, msg: Any) -> None:
        self._console.append({"type": str(getattr(msg, "type", "log")), "text": str(getattr(msg, "text", ""))[:1000]})

    def _on_pageerror(self, err: Any) -> None:
        self._console.append({"type": "pageerror", "text": str(err)[:1000]})

    def _on_log_entry(self, params: dict[str, Any]) -> None:
        entry = params.get("entry") or {}
        if entry:
            self._console.append({
                "type": str(entry.get("level") or "log"),
                "text": str(entry.get("text") or "")[:1000],
            })

    def _on_audit_issue(self, params: dict[str, Any]) -> None:
        issue = params.get("issue") or {}
        if issue:
            self._audit_issues.append({"code": str(issue.get("code") or ""), "details": self.redactor.scrub(issue.get("details") or {})})

    def _on_cdp_response(self, params: dict[str, Any]) -> None:
        self.initiators.on_response_received(params)
        resp = params.get("response") or {}
        url = str(resp.get("url") or "")
        if not url:
            return
        self._cdp_responses.append({
            "url": url[:300],
            "status": int(resp.get("status") or 0),
            "protocol": str(resp.get("protocol") or ""),
            "mime": str(resp.get("mimeType") or ""),
            "security_state": str(resp.get("securityState") or ""),
            "from_sw": bool(resp.get("fromServiceWorker", False)),
            "from_cache": bool(resp.get("fromDiskCache", False) or resp.get("fromPrefetchCache", False)),
        })

    def _on_cdp_security(self, params: dict[str, Any]) -> None:
        vis = params.get("visibleSecurityState") or {}
        state = str(vis.get("securityState") or "")
        cert = vis.get("certificateSecurityState") or {}
        if state:
            self._security_state = {
                "state": state,
                "protocol": str(cert.get("protocol") or "")[:80],
                "cipher": str(cert.get("cipher") or "")[:80],
                "scheme_is_cryptographic": bool(cert),
            }

    def _clear_scripts(self) -> None:
        self._scripts.clear()
        self._script_headers.clear()
        self._scripts_bytes = 0

    def _store_script(self, url: str, raw_text: str, headers: dict[str, str] | None = None) -> None:
        clipped = raw_text[:MAX_SCRIPT_BYTES]
        encoded = clipped.encode("utf-8", errors="replace")
        if len(encoded) > MAX_SCRIPT_BYTES:
            clipped = encoded[:MAX_SCRIPT_BYTES].decode("utf-8", errors="ignore")
            size = len(clipped.encode("utf-8", errors="replace"))
        else:
            size = len(encoded)
        if prev := self._scripts.pop(url, None):
            self._scripts_bytes = max(0, self._scripts_bytes - len(prev.encode("utf-8", errors="replace")))
        while self._scripts and (
            len(self._scripts) >= MAX_SCRIPTS or self._scripts_bytes + size > MAX_SCRIPTS_TOTAL_BYTES
        ):
            evicted_url, evicted = self._scripts.popitem(last=False)
            self._script_headers.pop(evicted_url, None)
            self._scripts_bytes = max(0, self._scripts_bytes - len(evicted.encode("utf-8", errors="replace")))
        self._scripts[url] = clipped
        self._scripts.move_to_end(url)
        if headers:
            self._script_headers[url] = {str(k).lower(): str(v) for k, v in headers.items()}
            self._script_headers.move_to_end(url)
        self._scripts_bytes += size

    def _record_doc_response(self, resp: Any, url: str, hdrs: dict[str, str], req: Any) -> None:
        frame = getattr(req, "frame", None)
        if frame is None or getattr(frame, "parent_frame", None) is None:
            doc_origin = _safe_origin(url)
            if self._scripts_origin and doc_origin and doc_origin != self._scripts_origin:
                self._clear_scripts()
            if doc_origin:
                self._scripts_origin = doc_origin
        doc_key = url.split("#", 1)[0]
        doc_status = int(getattr(resp, "status", 0) or 0)
        self._doc_headers[doc_key] = hdrs
        self._doc_headers.move_to_end(doc_key)
        self._doc_status[doc_key] = doc_status
        self._doc_status.move_to_end(doc_key)
        if doc_status in (403, 407):
            try:
                preview = str(resp.text() or "")[:1024]
            except Exception:
                preview = ""
            if preview:
                self._doc_error_bodies[doc_key] = preview
                self._doc_error_bodies.move_to_end(doc_key)
        else:
            self._doc_error_bodies.pop(doc_key, None)
        while len(self._doc_headers) > 200:
            evicted_key, _ = self._doc_headers.popitem(last=False)
            self._doc_status.pop(evicted_key, None)
            self._doc_error_bodies.pop(evicted_key, None)
        while len(self._doc_status) > 200:
            evicted_status_key, _ = self._doc_status.popitem(last=False)
            self._doc_error_bodies.pop(evicted_status_key, None)

    def _on_response(self, resp: Any) -> None:
        url = str(getattr(resp, "url", "") or "")
        req = getattr(resp, "request", None)
        rtype = str(getattr(req, "resource_type", "") or "")
        hdrs = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
        if url:
            self._requests.append({"url": url, "type": rtype, "status": str(getattr(resp, "status", ""))})
        if rtype == "document" and url:
            self._record_doc_response(resp, url, hdrs, req)
        if rtype == "script" and url:
            try:
                self._store_script(url, resp.text(), headers=hdrs)
            except Exception:
                pass

    def close(self) -> None:
        self._release_all_paused()
        for obj in (self._context, self._browser):
            try:
                if obj is not None:
                    obj.close()
            except Exception:
                pass
        try:
            if self._pw is not None:
                self._pw.stop()
        except Exception:
            pass
        self._context = self._browser = self._page = self._cdp = self._pw = None
        self._known_refs.clear()
        self._clear_scripts()
        self._scripts_origin = ""

    def export_state(self) -> dict[str, Any]:
        state = self._context.storage_state() if self._context is not None else {}
        return {"url": str(getattr(self._page, "url", "") or ""), "storage_state": state}

    def _current_origin(self) -> str:
        return _safe_origin(str(getattr(self._page, "url", "") or ""))

    def sync_cookies_to_vault(self) -> None:
        if self._context is None:
            return
        page_origin = self._current_origin()
        for c in self._context.cookies() or []:
            name = str(c.get("name") or "")
            val = str(c.get("value") or "")
            if not _should_vault_cookie(name, val):
                continue
            domain = str(c.get("domain") or "").lstrip(".")
            scheme = "https" if c.get("secure") else "http"
            cookie_origin = f"{scheme}://{domain}" if domain else page_origin
            if domain and page_origin:
                p = urlsplit(page_origin)
                if p.hostname and p.hostname.lower() == domain.lower():
                    cookie_origin = page_origin
            self.vault.tokenize(val, kind="cookie", hint=name, origin=cookie_origin)
        self._sync_storage_to_vault()

    def _sync_storage_to_vault(self) -> None:
        origin = self._current_origin()
        if self._page is None or not origin:
            return
        try:
            app = self._page.evaluate(_APP_JS) or {}
        except Exception:
            return
        secret_key_rx = re.compile(r"(?i)(token|auth|jwt|csrf|xsrf|session|sid|api[_-]?key|secret|bearer|pass|cookie)")
        jwt_rx = re.compile(r"^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}$")
        for bucket in ("localStorage", "sessionStorage"):
            for k, v in (app.get(bucket) or {}).items():
                text = str(v or "")
                if len(text) >= 8 and (secret_key_rx.search(str(k)) or jwt_rx.match(text) or text.lower().startswith("bearer ")):
                    self.vault.tokenize(text, kind="storage", hint=str(k)[:40], origin=origin)

    # ── Privacy masking + bounded screenshots ───────────────────────────────────────

    def _mask_secrets_list(self) -> list[str]:
        return [val for val, _tok in self.vault._plain_tokens() if len(val) >= 4][:100]

    def _apply_mask(self, secrets: list[str]) -> Any:
        # Use isolated-world masking via CDP when real isolated world is supported; fallback to page.evaluate.
        if self._context is not None:
            try:
                world_res = self._with_ephemeral_cdp(lambda cdp: self._cdp_mask(cdp, secrets))
                if world_res is not None:
                    return world_res
            except Exception:
                pass
        return self._page.evaluate(_MASK_JS, secrets)

    def _cdp_mask(self, cdp: Any, secrets: list[str]) -> Any:
        tree = cdp.send("Page.getFrameTree", {}) or {}
        frame_id = str(((tree.get("frameTree") or {}).get("frame") or {}).get("id") or "")
        if not frame_id:
            return None
        iso = cdp.send("Page.createIsolatedWorld", {
            "frameId": frame_id, "worldName": "autopwn-mask", "grantUniveralAccess": False,
        }) or {}
        ctx_id = iso.get("executionContextId")
        if not ctx_id:
            return None
        expr = f"({_MASK_JS})({json.dumps(secrets, ensure_ascii=False)})"
        res = cdp.send("Runtime.evaluate", {"expression": expr, "contextId": ctx_id, "returnByValue": True}) or {}
        return ctx_id if res.get("result") else None

    def _restore_mask(self, mask_ctx: Any) -> None:
        if isinstance(mask_ctx, int) and self._context is not None:
            try:
                self._with_ephemeral_cdp(lambda cdp: cdp.send("Runtime.evaluate", {
                    "expression": f"({_UNMASK_JS})()", "contextId": mask_ctx, "returnByValue": True,
                }))
                return
            except Exception:
                pass
        try:
            self._page.evaluate(_UNMASK_JS)
        except Exception:
            log.debug("failed restoring screenshot privacy mask", exc_info=True)

    def _try_viewport_thumb(self) -> bytes | None:
        try:
            shot = self.screenshot(checkpoint=True)
            if shot.get("skipped"):
                return None
            raw = shot.get("image_bytes")
            return bytes(raw) if isinstance(raw, (bytes, bytearray)) and raw else None
        except Exception:
            return None

    def _validate_clip(self, clip: dict[str, Any] | None) -> dict[str, float] | None:
        if not clip:
            return None
        x = float(clip.get("x", 0))
        y = float(clip.get("y", 0))
        w = float(clip.get("width", 0))
        h = float(clip.get("height", 0))
        if x < 0 or y < 0 or w <= 0 or h <= 0 or w > MAX_CLIP_DIM or h > MAX_CLIP_DIM:
            raise ValueError(f"screenshot clip must be positive and <= {MAX_CLIP_DIM}x{MAX_CLIP_DIM}")
        return {"x": x, "y": y, "width": w, "height": h}

    def _console_error_count(self) -> int:
        return sum(1 for m in self._console if m["type"] in ("error", "pageerror"))

    def screenshot(
        self,
        *,
        full_page: bool = False,
        selector: str = "",
        image_type: str = "jpeg",
        quality: int = 80,
        checkpoint: bool = False,
        clip: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Capture a bounded, privacy-masked screenshot (checkpoint<=256KB jpeg q60->40, on-demand<=1MB)."""
        if checkpoint:
            now_ms = time.monotonic() * 1000.0
            if self._last_checkpoint_ts and (now_ms - self._last_checkpoint_ts) < CHECKPOINT_DEBOUNCE_MS:
                return {"url": self.current_url, "skipped": True, "reason": "debounced"}
        safe_clip = self._validate_clip(clip)
        raw_fmt = str(image_type or "jpeg").lower()
        fmt = "jpeg" if checkpoint else (raw_fmt if raw_fmt in ("jpeg", "webp", "png") else "jpeg")
        q = 60 if checkpoint else max(30, min(95, int(quality)))
        max_bytes = MAX_CHECKPOINT_BYTES if checkpoint else MAX_ONDEMAND_BYTES
        mask_ctx = self._apply_mask(self._mask_secrets_list())
        try:
            raw, fmt, full_page = self._capture_bounded(
                fmt, q=q, max_bytes=max_bytes, checkpoint=checkpoint,
                full_page=(False if checkpoint else full_page), selector=selector, clip=safe_clip,
            )
            wait_ms = getattr(self._page, "wait_for_timeout", None)
            if _is_blank_image(raw) and callable(wait_ms):
                try:
                    wait_ms(800)
                except Exception:
                    pass
                retry_raw, retry_fmt, retry_full = self._capture_bounded(
                    fmt, q=q, max_bytes=max_bytes, checkpoint=checkpoint,
                    full_page=(False if checkpoint else full_page), selector=selector, clip=safe_clip,
                )
                if retry_raw and not _is_blank_image(retry_raw):
                    raw, fmt, full_page = retry_raw, retry_fmt, retry_full
        finally:
            self._restore_mask(mask_ctx)
        if checkpoint:
            self._last_checkpoint_ts = time.monotonic() * 1000.0
        return {
            "url": self.current_url,
            "title": str(self._page.title() or ""),
            "mime": f"image/{fmt}",
            "full_page": bool(full_page),
            "selector": selector,
            "checkpoint": bool(checkpoint),
            "console_errors": self._console_error_count(),
            "bytes": len(raw),
            "image_bytes": raw,
        }

    def _capture_bounded(
        self,
        fmt: str,
        *,
        q: int,
        max_bytes: int,
        checkpoint: bool,
        full_page: bool,
        selector: str,
        clip: dict[str, float] | None,
    ) -> tuple[bytes, str, bool]:
        raw = self._capture_bytes(fmt, full_page=full_page, selector=selector, quality=q, clip=clip, optimize=checkpoint)
        if checkpoint and len(raw) > max_bytes:
            raw = self._capture_bytes("jpeg", full_page=False, selector=selector, quality=40, clip=clip, optimize=True)
            fmt = "jpeg"
        if not checkpoint and len(raw) > max_bytes and fmt in ("png", "webp"):
            fmt = "jpeg"
            raw = self._capture_bytes("jpeg", full_page=full_page, selector=selector, quality=72, clip=clip, optimize=False)
        if not checkpoint and len(raw) > max_bytes and full_page:
            full_page = False
            raw = self._capture_bytes("jpeg", full_page=False, selector=selector, quality=60, clip=clip, optimize=False)
            fmt = "jpeg"
        if len(raw) > max_bytes:
            raise ValueError(f"screenshot exceeds {max_bytes} byte cap")
        return raw, fmt, full_page

    def _capture_bytes(
        self,
        fmt: str,
        *,
        full_page: bool,
        selector: str,
        quality: int,
        clip: dict[str, float] | None = None,
        optimize: bool = False,
    ) -> bytes:
        if optimize and not selector.strip() and self._context is not None:
            try:
                cdp_raw = self._with_ephemeral_cdp(lambda cdp: cdp.send("Page.captureScreenshot", {
                    "format": fmt,
                    "quality": quality,
                    "optimizeForSpeed": True,
                    "captureBeyondViewport": False,
                    **({"clip": {**clip, "scale": 1}} if clip else {}),
                }))
                data_b64 = (cdp_raw or {}).get("data") if isinstance(cdp_raw, dict) else ""
                if data_b64:
                    return base64.b64decode(data_b64)
            except Exception:
                pass
        pw_fmt = "png" if fmt == "webp" else fmt
        kw: dict[str, Any] = {"type": pw_fmt, "timeout": 10_000}
        if pw_fmt == "jpeg":
            kw["quality"] = quality
        if clip:
            kw["clip"] = clip
        if selector.strip():
            raw = self._page.locator(_selector_for(selector)).first.screenshot(**kw)
        else:
            raw = self._page.screenshot(full_page=full_page, **kw)
        if not isinstance(raw, (bytes, bytearray)) or not raw:
            raise RuntimeError("browser screenshot returned empty image")
        raw_bytes = bytes(raw)
        if fmt == "webp" and not (len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP"):
            try:
                import io

                from PIL import Image

                with Image.open(io.BytesIO(raw_bytes)) as im:
                    buf = io.BytesIO()
                    im.save(buf, format="WEBP", quality=quality)
                    return buf.getvalue()
            except Exception:
                pass
        return raw_bytes

    # ── Navigation & hardened eval ──────────────────────────────────────────────────

    def _wait_for_spa_settle(
        self,
        timeout_ms: int,
        *,
        max_idle_ms: int = 4_000,
        settle_ms: int = 350,
    ) -> None:
        """Let SPA frameworks finish async bundles and initial paint after navigation or interaction."""
        wait_load = getattr(self._page, "wait_for_load_state", None)
        if not callable(wait_load):
            return
        try:
            wait_load("networkidle", timeout=min(max_idle_ms, max(500, timeout_ms)))
        except Exception:
            pass
        wait_ms = getattr(self._page, "wait_for_timeout", None)
        if callable(wait_ms) and settle_ms > 0:
            try:
                wait_ms(settle_ms)
            except Exception:
                pass
        _wait_paint_ready(self._page, timeout_ms)

    def _settle_after_action(self, *, wait_load: bool = True) -> None:
        if wait_load:
            try:
                self._page.wait_for_load_state("domcontentloaded", timeout=3_000)
            except Exception:
                pass
        self._wait_for_spa_settle(2_000, max_idle_ms=2_000, settle_ms=200)

    def navigate(self, url: str, *, wait_until: str = "domcontentloaded", timeout_ms: int | None = None,
                 capture_screenshot: bool = True) -> dict[str, Any]:
        url = self._verify_target_url(url)
        next_origin = _safe_origin(url)
        prev_origin = self._current_origin()
        if prev_origin and next_origin and prev_origin != next_origin:
            self._clear_scripts()
        if next_origin:
            self._scripts_origin = next_origin
        self._known_refs.clear()
        timeout = min(self.nav_timeout_ms, MAX_PW_TIMEOUT_MS)
        if timeout_ms:
            try:
                timeout = max(1_000, min(int(timeout_ms), MAX_PW_TIMEOUT_MS))
            except (TypeError, ValueError):
                pass
        nav_start = time.monotonic()
        resp = self._page.goto(url, wait_until=wait_until, timeout=timeout)
        if wait_until == "domcontentloaded":
            elapsed_ms = int((time.monotonic() - nav_start) * 1000)
            remaining_ms = max(0, _NAV_POOL_BUDGET_MS - elapsed_ms)
            if remaining_ms >= 500:
                self._wait_for_spa_settle(min(timeout, remaining_ms))
        status = int(getattr(resp, "status", 0) or 0) if resp is not None else 0
        self.sync_cookies_to_vault()
        snap = self.snapshot()
        doc_key = self._page.url.split("#", 1)[0]
        if doc_key not in self._doc_status and status > 0:
            self._doc_status[doc_key] = status
        doc_hdrs = self._doc_headers.get(doc_key, {})
        doc_status = self._doc_status.get(doc_key)
        doc_err_body = self._doc_error_bodies.get(doc_key, "")
        sec_issues = [
            i.as_dict()
            for i in checks.header_issues(self._page.url, doc_hdrs, status=doc_status, body=doc_err_body)
        ]
        out: dict[str, Any] = {
            "url": self._page.url,
            "status": status,
            "title": snap["title"],
            "snapshot": snap["snapshot"],
            "dom": snap["dom"],
            "security_issues": sec_issues,
            "console_errors": self._console_error_count(),
            "raw_html": self.redactor.scrub(self._page.content()),
        }
        if self._security_state:
            out["security_state"] = dict(self._security_state)
        if capture_screenshot:
            thumb = self._try_viewport_thumb()
            if thumb is not None:
                out["image_bytes"] = thumb
        return out

    def evaluate(
        self,
        expression: str,
        arg: Any = None,
        *,
        world: str = "isolated",
        timeout_ms: int = DEFAULT_EVAL_TIMEOUT_MS,
        max_bytes: int = DEFAULT_EVAL_MAX_BYTES,
    ) -> dict[str, Any]:
        """Run a hardened JS expression (isolated-world default, opt-in main) with full-vault scrub."""
        if not expression:
            raise ValueError("browser_evaluate requires an expression")
        if len(expression) > MAX_EVAL_EXPR:
            raise ValueError(f"evaluate expression exceeds {MAX_EVAL_EXPR} character limit")
        norm_world = str(world or "isolated").strip().lower()
        if norm_world not in ("isolated", "main"):
            raise ValueError("evaluate world must be 'isolated' or 'main'")
        if arg is not None and len(json.dumps(arg, default=str, ensure_ascii=False).encode("utf-8")) > MAX_EVAL_ARG_BYTES:
            raise ValueError(f"evaluate arg exceeds {MAX_EVAL_ARG_BYTES} byte limit (8 KB)")
        t_ms = max(MIN_EVAL_TIMEOUT_MS, min(int(timeout_ms or DEFAULT_EVAL_TIMEOUT_MS), MAX_EVAL_TIMEOUT_MS))
        byte_cap = max(MIN_EVAL_BYTES, min(int(max_bytes or DEFAULT_EVAL_MAX_BYTES), MAX_EVAL_BYTES))
        self.sync_cookies_to_vault()
        injected_arg = self.vault.inject_args(arg, origin=self._current_origin()) if arg is not None else None
        raw_result, exc_info = self._exec_eval(expression, injected_arg, world=norm_world, timeout_ms=t_ms)
        self.sync_cookies_to_vault()
        # Scrub FULL serialized text across ALL vault origins BEFORE truncating to byte_cap.
        scrubbed_full = str(self.redactor.scrub(json.dumps(raw_result, default=str, ensure_ascii=False)))
        encoded = scrubbed_full.encode("utf-8", errors="replace")
        truncated = len(encoded) > byte_cap
        if truncated:
            scrubbed_text = encoded[:byte_cap].decode("utf-8", errors="ignore")
            value: Any = scrubbed_text
        else:
            try:
                value = json.loads(scrubbed_full)
            except (ValueError, TypeError):
                value = scrubbed_full
        out: dict[str, Any] = {
            "url": self.current_url,
            "world": norm_world,
            "result": value,
            "truncated": truncated,
        }
        if exc_info is not None:
            out["exception"] = self.redactor.scrub(exc_info)
        return out

    def _exec_eval(self, expression: str, injected_arg: Any, *, world: str, timeout_ms: int) -> tuple[Any, dict[str, Any] | None]:
        def _dismiss(dialog: Any) -> None:
            try:
                dialog.dismiss()
            except Exception:
                pass

        has_dialog_api = hasattr(self._page, "on") and hasattr(self._page, "remove_listener")
        if has_dialog_api:
            try:
                self._page.on("dialog", _dismiss)
            except Exception:
                has_dialog_api = False
        try:
            cdp_out = self._try_cdp_eval(expression, injected_arg, world=world, timeout_ms=timeout_ms)
            if cdp_out is not None:
                return cdp_out
            if world == "isolated":
                raise RuntimeError(
                    "isolated-world evaluation unavailable: CDP isolated world creation or Runtime.evaluate failed "
                    "(refusing silent fallback to main world; pass world='main' explicitly if intended)"
                )
            # Explicit world='main' fallback is bounded externally by WarmSessionPool.execute(call_timeout_s) -> force_abort().
            wrapped = _build_safe_eval_expr(expression, injected_arg)
            return self._page.evaluate(wrapped), None
        finally:
            if has_dialog_api:
                try:
                    self._page.remove_listener("dialog", _dismiss)
                except Exception:
                    pass

    def _try_cdp_eval(self, expression: str, injected_arg: Any, *, world: str, timeout_ms: int) -> tuple[Any, dict[str, Any] | None] | None:
        if self._context is None:
            return None
        try:
            def _run(cdp: Any) -> tuple[Any, dict[str, Any] | None] | None:
                params: dict[str, Any] = {
                    "expression": _build_safe_eval_expr(expression, injected_arg),
                    "returnByValue": True,
                    "awaitPromise": True,
                    "timeout": timeout_ms,
                }
                if world == "isolated":
                    tree = cdp.send("Page.getFrameTree", {}) or {}
                    frame_id = str(((tree.get("frameTree") or {}).get("frame") or {}).get("id") or "")
                    if not frame_id:
                        return None
                    iso = cdp.send("Page.createIsolatedWorld", {
                        "frameId": frame_id, "worldName": "autopwn-eval", "grantUniveralAccess": False,
                    }) or {}
                    ctx_id = iso.get("executionContextId")
                    if not ctx_id:
                        return None
                    params["contextId"] = ctx_id
                started = time.monotonic()
                try:
                    res = cdp.send("Runtime.evaluate", params) or {}
                except Exception as exc:
                    elapsed_ms = (time.monotonic() - started) * 1000.0
                    msg = str(exc).lower()
                    is_cdp_timeout = _is_timeout_error(exc) or (
                        "runtime.evaluate" in msg and ("internal error" in msg or elapsed_ms >= timeout_ms * 0.75)
                    )
                    if is_cdp_timeout:
                        try:
                            cdp.send("Runtime.terminateExecution", {})
                        except Exception:
                            pass
                        return None, {"text": f"evaluation timed out after {timeout_ms}ms"}
                    if "protocol error (runtime.evaluate)" in msg:
                        return None, {"text": str(exc)[:400]}
                    return None
                if "result" not in res and "exceptionDetails" not in res:
                    return None
                if exc := res.get("exceptionDetails"):
                    return None, {
                        "text": str(exc.get("text") or "evaluation exception")[:400],
                        "line": exc.get("lineNumber"),
                        "column": exc.get("columnNumber"),
                        "description": str((exc.get("exception") or {}).get("description") or "")[:600],
                    }
                val = (res.get("result") or {}).get("value")
                return val, None

            return self._with_ephemeral_cdp(_run)
        except Exception as exc:
            if _is_timeout_error(exc):
                return None, {"text": f"evaluation timed out after {timeout_ms}ms"}
            return None

    # ── DOM & Sources ───────────────────────────────────────────────────────────────

    def snapshot(self, *, selector: str = "") -> dict[str, Any]:
        raw_els = self._page.evaluate(_SNAPSHOT_JS) or []
        dom = self.redactor.scrub_obj(self._page.evaluate(_DOM_JS, selector) or {})
        title = self.redactor.scrub(str(self._page.title() or ""))
        snap = self.redactor.scrub_obj(format_aria_snapshot(raw_els, url=self._page.url, title=title))
        self._known_refs = {str(el.get("ref") or "").lstrip("@") for el in snap.get("elements") or []}
        return {
            "url": self.redactor.scrub(self._page.url),
            "title": title,
            "snapshot": snap,
            "dom": dom,
            "raw_html": self.redactor.scrub(self._page.content()),
        }

    def query_dom(self, selector: str, *, limit: int = sources.MAX_DOM_NODES) -> dict[str, Any]:
        return self._with_ephemeral_cdp(
            lambda cdp: sources.query_dom(cdp, selector, limit=limit, redactor=self.redactor, origin=self._current_origin())
        )

    def hidden_fields(self) -> dict[str, Any]:
        return sources.inspect_hidden_fields(self._page, self.redactor, origin=self._current_origin())

    def element_styles(
        self,
        selector: str,
        *,
        include_matched: bool = True,
        include_computed: bool = True,
        include_box: bool = True,
        include_listeners: bool = True,
    ) -> dict[str, Any]:
        return self._with_ephemeral_cdp(lambda cdp: sources.inspect_element_styles(
            cdp, selector,
            include_matched=include_matched, include_computed=include_computed,
            include_box=include_box, include_listeners=include_listeners,
            redactor=self.redactor, origin=self._current_origin(),
        ))

    def ax_tree(self, *, depth: int = MAX_AX_DEPTH) -> dict[str, Any]:
        cap = max(1, min(int(depth or MAX_AX_DEPTH), MAX_AX_DEPTH))
        res = self._with_ephemeral_cdp(lambda cdp: cdp.send("Accessibility.getFullAXTree", {"depth": cap}) or {})
        nodes = (res.get("nodes") or [])[:300]
        return {"url": self.current_url, "depth": cap, "count": len(nodes), "nodes": self.redactor.scrub(nodes)}

    def edit_dom(self, selector: str, action: str, *, attr: str = "", value: str = "") -> dict[str, Any]:
        """Safe in-page DOM tweak on the current in-scope page (zero navigation)."""
        sel = str(selector or "").strip()
        if not sel:
            raise ValueError("edit_dom requires a selector")
        act = str(action or "").strip().lower()
        if act not in _EDIT_DOM_ACTIONS:
            raise ValueError(f"edit_dom action must be one of {sorted(_EDIT_DOM_ACTIONS)}")
        attr_name = str(attr or "").strip()
        if act in ("set_attr", "remove_attr") and not attr_name:
            raise ValueError(f"edit_dom action '{act}' requires attr")
        if act == "set_attr":
            low_attr = attr_name.lower()
            if low_attr.startswith("on") or low_attr == "srcdoc":
                raise ValueError(f"edit_dom denies unsafe attribute '{attr_name}'")
            if low_attr in _UNSAFE_URL_ATTRS and any(str(value or "").strip().lower().startswith(s) for s in _FORBIDDEN_SCHEMES):
                raise ValueError(f"edit_dom denies unsafe URL scheme in '{attr_name}'")
        injected = self.vault.inject(str(value or ""), origin=self._current_origin()) if act in ("set_attr", "set_value") else ""
        res = self._page.evaluate(_EDIT_DOM_JS, {"selector": sel, "action": act, "attr": attr_name, "value": injected}) or {}
        self.sync_cookies_to_vault()
        snap = self.snapshot()
        return {
            "url": snap["url"],
            "title": snap["title"],
            "selector": sel,
            "action": act,
            "matched": int(res.get("matched") or 0) if isinstance(res, dict) else 0,
            "changed": int(res.get("changed") or 0) if isinstance(res, dict) else 0,
            "console_errors": self._console_error_count(),
            "snapshot": snap["snapshot"],
        }

    # ── Interaction primitives ──────────────────────────────────────────────────────

    @staticmethod
    def _require_ref(ref: str, action: str) -> str:
        text = str(ref or "").strip()
        if not text:
            raise ValueError(f"browser_act {action} requires ref (e.g. '@e1' from snapshot) or CSS selector")
        return text

    def click(self, ref: str) -> dict[str, Any]:
        sel = _selector_for(self._require_ref(ref, "click"))
        self._page.locator(sel).first.click(timeout=10_000)
        self._settle_after_action()
        self.sync_cookies_to_vault()
        snap = self.snapshot()
        return {**snap, "console_errors": self._console_error_count()}

    def type_text(self, ref: str, value: str, *, submit: bool = False) -> dict[str, Any]:
        sel = _selector_for(self._require_ref(ref, "type"))
        real_value = self.vault.inject(value, origin=self._current_origin())
        known_placeholders = {item["placeholder"] for item in self.vault.manifest()}
        unknown = [m.group(0) for m in PLACEHOLDER.finditer(real_value) if m.group(0) not in known_placeholders]
        if unknown:
            avail_text = ", ".join(sorted(known_placeholders)[:10]) if known_placeholders else "none"
            raise ValueError(
                f"unresolved vault placeholder '{unknown[0]}' (not in session vault); "
                f"available vault placeholders: {avail_text}. "
                "Never invent «secret:...» names — use an exact vaulted token or pass operator-supplied lab credentials directly."
            )
        loc = self._page.locator(sel).first
        loc.fill(real_value, timeout=10_000)
        if submit:
            loc.press("Enter", timeout=10_000)
            self._settle_after_action()
        self.sync_cookies_to_vault()
        snap = self.snapshot()
        return {
            "url": snap["url"],
            "title": snap["title"],
            "ref": ref,
            "submitted": submit,
            "console_errors": self._console_error_count(),
            "snapshot": snap["snapshot"],
        }

    def _acted(self) -> dict[str, Any]:
        self.sync_cookies_to_vault()
        snap = self.snapshot()
        return {
            "url": snap["url"],
            "title": snap["title"],
            "console_errors": self._console_error_count(),
            "snapshot": snap["snapshot"],
        }

    def wait(self, *, selector: str = "", load_state: str = "", ms: int = 0, timeout_ms: int = 10_000) -> dict[str, Any]:
        t = max(100, min(int(timeout_ms or 10_000), MAX_PW_TIMEOUT_MS))
        if selector:
            self._page.wait_for_selector(_selector_for(selector), timeout=t)
        elif load_state:
            self._page.wait_for_load_state(load_state, timeout=t)
        elif ms:
            self._page.wait_for_timeout(max(0, min(int(ms), 30_000)))
        else:
            raise ValueError("browser_wait needs selector, load_state, or ms")
        return self._acted()

    def scroll(self, *, selector: str = "", dy: int = 0) -> dict[str, Any]:
        if selector:
            self._page.locator(_selector_for(selector)).first.scroll_into_view_if_needed(timeout=10_000)
        else:
            self._page.mouse.wheel(0, int(dy or 800))
        return self._acted()

    def press(self, keys: str, ref: str = "") -> dict[str, Any]:
        if not keys:
            raise ValueError("browser_press needs keys")
        if ref:
            self._page.locator(_selector_for(ref)).first.press(keys, timeout=10_000)
        else:
            self._page.keyboard.press(keys)
        self._settle_after_action()
        return self._acted()

    def select_option(self, ref: str, *, value: str = "", label: str = "") -> dict[str, Any]:
        sel = _selector_for(self._require_ref(ref, "select"))
        if not value and not label:
            raise ValueError("browser_act select requires value or label")
        loc = self._page.locator(sel).first
        if label:
            loc.select_option(label=label, timeout=10_000)
        else:
            loc.select_option(value, timeout=10_000)
        self._settle_after_action(wait_load=False)
        return self._acted()

    def hover(self, ref: str) -> dict[str, Any]:
        self._page.locator(_selector_for(self._require_ref(ref, "hover"))).first.hover(timeout=10_000)
        return self._acted()

    def history(self, action: str) -> dict[str, Any]:
        act = (action or "").lower()
        if act == "back":
            self._page.go_back(timeout=self.nav_timeout_ms)
        elif act == "forward":
            self._page.go_forward(timeout=self.nav_timeout_ms)
        elif act == "reload":
            self._page.reload(timeout=self.nav_timeout_ms)
        else:
            raise ValueError("browser_history action must be back, forward, or reload")
        self._settle_after_action()
        return self._acted()

    # ── Network, Realtime, Correlate, Intercept & Replay ───────────────────────────

    def network_requests(self, *, kind: str = "", contains: str = "", limit: int = 150) -> dict[str, Any]:
        rows: list[dict[str, str]] = []
        for r in self._requests:
            if kind and r.get("type") != kind:
                continue
            url = str(r.get("url") or "")
            if contains and contains.lower() not in url.lower():
                continue
            rows.append({"url": self.redactor.scrub(url), "type": str(r.get("type") or ""), "status": str(r.get("status") or "")})
        rows = rows[-max(1, min(int(limit or 150), 500)):]
        return {"url": self.current_url, "count": len(rows), "requests": rows}

    def websocket_frames(self, *, limit: int = 100) -> dict[str, Any]:
        frames = self.realtime.ws_frames(limit=limit)
        return {"url": self.current_url, "count": len(frames), "frames": frames}

    def sse_messages(self, *, limit: int = 100) -> dict[str, Any]:
        msgs = self.realtime.sse_messages(limit=limit)
        return {"url": self.current_url, "count": len(msgs), "messages": msgs}

    def correlate_flows(self, flows: list[Any], *, tool_run_id: str = "") -> dict[str, Any]:
        meta = self.initiators.recent_requests()
        matched = correlate_network_with_flows(meta, flows, tool_run_id=tool_run_id)
        return {"url": self.current_url, "count": len(matched), "matches": matched}

    def _validate_intercept_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(rule, dict):
            raise ValueError("each intercept rule must be an object")
        action = str(rule.get("action") or "").lower()
        if action not in ("block", "modify", "modify_response", "fulfill", "pause"):
            raise ValueError("intercept action must be block, modify, modify_response, fulfill, or pause")
        if rule.get("set_url"):
            self._verify_target_url(str(rule["set_url"]))
        rid = str(rule.get("id") or uuid.uuid4().hex[:10])
        return {**rule, "id": rid, "action": action, "url": str(rule.get("url") or "")}

    def _ensure_route_installed(self) -> None:
        if not self._intercept_on:
            self._page.route("**/*", self._on_route)
            self._intercept_on = True

    def _sweep_paused(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        active: list[dict[str, Any]] = []
        with self._paused_lock:
            expired_ids = [pid for pid, entry in self._paused.items() if now >= float(entry["expires_at"])]
            for pid in expired_ids:
                entry = self._paused.pop(pid, None)
                if entry is not None:
                    entry["decision"] = {"decision": "forward"}
                    entry["event"].set()
            for pid, entry in self._paused.items():
                active.append({
                    "id": pid,
                    "url": str(self.redactor.scrub(str(entry["url"])))[:300],
                    "method": str(entry["method"]),
                    "phase": str(entry["phase"]),
                    "headers": self.redactor.scrub(dict(entry.get("headers") or {})),
                    "expires_in_s": round(max(0.0, float(entry["expires_at"]) - now), 1),
                })
        return active

    def _release_all_paused(self) -> None:
        with self._paused_lock:
            entries = list(self._paused.values())
            self._paused.clear()
        for entry in entries:
            if entry.get("decision") is None:
                entry["decision"] = {"decision": "forward"}
            entry["event"].set()

    def intercept(self, rules: list[dict[str, Any]] | None = None, *, clear: bool = False) -> dict[str, Any]:
        """Install request/response interception rules (block/modify/modify_response/fulfill/pause)."""
        rules = rules or []
        if clear and not rules:
            return self.intercept_clear()
        norm = [self._validate_intercept_rule(r) for r in rules]
        if not norm:
            raise ValueError("browser_intercept needs at least one rule (or clear=true)")
        self._intercept_rules = norm
        self._ensure_route_installed()
        return {
            "url": self.current_url,
            "active": True,
            "rules": [{"id": r["id"], "url": r["url"], "action": r["action"]} for r in norm],
        }

    def intercept_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        if len(self._intercept_rules) >= MAX_INTERCEPT_RULES:
            raise ValueError(f"max {MAX_INTERCEPT_RULES} intercept rules reached; call intercept_clear first")
        norm = self._validate_intercept_rule(rule)
        self._intercept_rules.append(norm)
        self._ensure_route_installed()
        return {"url": self.current_url, "active": True, "id": norm["id"], "rule": {"id": norm["id"], "url": norm["url"], "action": norm["action"]}}

    def intercept_list(self) -> dict[str, Any]:
        paused = self._sweep_paused()
        return {
            "url": self.current_url,
            "active": self._intercept_on,
            "rules": [{"id": r.get("id", ""), "url": r.get("url", ""), "action": r.get("action", "")} for r in self._intercept_rules],
            "paused_count": len(paused),
        }

    def intercept_clear(self, rule_id: str = "") -> dict[str, Any]:
        if rule_id:
            self._intercept_rules = [r for r in self._intercept_rules if r.get("id") != rule_id]
            if not self._intercept_rules and self._intercept_on:
                self._release_all_paused()
                try:
                    self._page.unroute("**/*", self._on_route)
                except Exception:
                    pass
                self._intercept_on = False
            safe_rules = [{"id": r.get("id", ""), "url": r.get("url", ""), "action": r.get("action", "")} for r in self._intercept_rules]
            return {"url": self.current_url, "active": self._intercept_on, "rules": safe_rules}
        self._release_all_paused()
        if self._intercept_on:
            try:
                self._page.unroute("**/*", self._on_route)
            except Exception:
                pass
        self._intercept_on, self._intercept_rules = False, []
        return {"url": self.current_url, "active": False, "rules": []}

    def intercept_paused(self) -> dict[str, Any]:
        return {"url": self.current_url, "paused": self._sweep_paused()}

    def intercept_decide(
        self,
        pause_id: str,
        decision: str,
        *,
        set_url: str = "",
        method: str = "",
        headers: dict[str, Any] | None = None,
        post_data: Any = None,
        status: int | None = None,
        body: str | None = None,
    ) -> dict[str, Any]:
        act = str(decision or "").strip().lower()
        if act not in ("forward", "modify", "fulfill", "drop"):
            raise ValueError("intercept decision must be forward, modify, fulfill, or drop")
        if set_url:
            self._verify_target_url(set_url)
        self._sweep_paused()
        with self._paused_lock:
            entry = self._paused.pop(str(pause_id), None)
        if entry is None:
            raise ValueError(f"no active paused intercept '{pause_id}' (may have expired after {int(INTERCEPT_HOLD_TTL_S)}s)")
        entry["decision"] = {
            "decision": act, "set_url": set_url, "method": method,
            "headers": headers, "post_data": post_data, "status": status, "body": body,
        }
        entry["event"].set()
        return {"id": pause_id, "decision": act, "released": True}

    def _apply_route_decision(self, route: Any, url: str, dec: dict[str, Any]) -> None:
        kind = str(dec.get("decision") or "forward")
        if kind == "drop":
            route.abort()
            return
        if kind == "fulfill":
            # NEVER inject vault secrets into fulfill response headers or body!
            route.fulfill(
                status=int(dec.get("status") if dec.get("status") is not None else 200),
                headers={str(k): str(v) for k, v in (dec.get("headers") or {}).items()},
                body=str(dec.get("body") or ""),
            )
            return
        if kind == "modify":
            self._continue_modified(route, url, dec)
            return
        route.continue_()

    def _continue_modified(self, route: Any, url: str, spec: dict[str, Any]) -> None:
        target_url = self._verify_target_url(str(spec["set_url"])) if spec.get("set_url") else url
        target_origin = _safe_origin(target_url)
        headers = {**(route.request.headers or {})}
        headers.update({
            str(k): self.vault.inject(str(v), origin=target_origin)
            for k, v in (spec.get("headers") or {}).items()
        })
        kw: dict[str, Any] = {"headers": headers}
        if spec.get("set_url"):
            kw["url"] = target_url
        if spec.get("method"):
            kw["method"] = str(spec["method"])
        if spec.get("post_data") is not None:
            kw["post_data"] = self.vault.inject(str(spec["post_data"]), origin=target_origin)
        route.continue_(**kw)

    def _handle_pause_rule(self, route: Any, url: str) -> None:
        pid = uuid.uuid4().hex[:10]
        now = time.monotonic()
        entry: dict[str, Any] = {
            "id": pid,
            "url": url,
            "method": str(getattr(route.request, "method", "GET") or "GET"),
            "headers": dict(getattr(route.request, "headers", None) or {}),
            "phase": "request",
            "created_at": now,
            "expires_at": now + INTERCEPT_HOLD_TTL_S,
            "event": threading.Event(),
            "decision": None,
        }
        with self._paused_lock:
            while len(self._paused) >= MAX_PAUSED:
                _old_id, evicted = self._paused.popitem(last=False)
                evicted["decision"] = {"decision": "forward"}
                evicted["event"].set()
            self._paused[pid] = entry
        woke = entry["event"].wait(timeout=INTERCEPT_HOLD_TTL_S)
        with self._paused_lock:
            self._paused.pop(pid, None)
        dec = entry.get("decision") if woke and entry.get("decision") else {"decision": "forward"}
        self._apply_route_decision(route, url, dec)

    def _handle_modify_response(self, route: Any, rule: dict[str, Any]) -> None:
        if not hasattr(route, "fetch"):
            route.continue_()
            return
        resp = route.fetch()
        body = str(rule["body"]) if rule.get("body") is not None else resp.text()
        hdrs = {str(k): str(v) for k, v in (resp.headers or {}).items()}
        hdrs.update({str(k): str(v) for k, v in (rule.get("headers") or {}).items()})
        route.fulfill(
            status=int(rule.get("status") if rule.get("status") is not None else resp.status),
            headers=hdrs,
            body=body,
        )

    def _on_route(self, route: Any) -> None:
        """Catch-all intercept handler: always resolves the route (auto-forwards on error or TTL)."""
        try:
            url = str(getattr(route.request, "url", "") or "")
            for rule in self._intercept_rules:
                if not _glob_match(rule["url"], url):
                    continue
                act = rule["action"]
                if act == "block":
                    route.abort()
                    return
                if act == "fulfill":
                    route.fulfill(
                        status=int(rule.get("status", 200)),
                        headers={str(k): str(v) for k, v in (rule.get("headers") or {}).items()},
                        body=str(rule.get("body", "")),
                    )
                    return
                if act == "pause":
                    self._handle_pause_rule(route, url)
                    return
                if act == "modify_response":
                    self._handle_modify_response(route, rule)
                    return
                self._continue_modified(route, url, rule)
                return
            route.continue_()
        except Exception:
            log.debug("intercept handler failed; continuing the request", exc_info=True)
            try:
                route.continue_()
            except Exception:
                pass

    def replay(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, Any] | None = None,
        body: str = "",
        follow_redirects: bool = False,
    ) -> dict[str, Any]:
        """Replay one HTTP request through the proxied browser context after scope re-verification."""
        target_url = self._verify_target_url(url)
        origin = _safe_origin(target_url)
        req_headers = {str(k): self.vault.inject(str(v), origin=origin) for k, v in (headers or {}).items()}
        kw: dict[str, Any] = {
            "method": str(method or "GET").upper(),
            "headers": req_headers,
            "max_redirects": 5 if follow_redirects else 0,
            "timeout": min(self.nav_timeout_ms, 20_000),
        }
        if body:
            kw["data"] = self.vault.inject(str(body), origin=origin)
        req_api = getattr(self._context, "request", None)
        if req_api is None:
            raise RuntimeError("browser context request API is unavailable")
        resp = req_api.fetch(target_url, **kw)
        self.sync_cookies_to_vault()
        raw_body = resp.text()
        scrubbed = str(self.redactor.scrub(raw_body))
        return {
            "url": self.redactor.scrub(str(getattr(resp, "url", target_url))),
            "status": int(getattr(resp, "status", 0) or 0),
            "headers": self.redactor.scrub(dict(getattr(resp, "headers", None) or {})),
            "body_preview": scrubbed[:16_384],
            "truncated": len(scrubbed) > 16_384,
        }

    # ── Storage & Sources ───────────────────────────────────────────────────────────

    def set_cookies(self, cookies: list[dict[str, Any]]) -> dict[str, Any]:
        if not isinstance(cookies, list) or not cookies:
            raise ValueError("browser_set_cookies requires a non-empty list of cookies")
        cur_origin = self._current_origin()
        names: list[str] = []
        for c in cookies:
            res = storage.set_cookie(self._context, c, current_origin=cur_origin, vault=self.vault, fallback_url=self.current_url)
            names.append(res["name"])
        self.sync_cookies_to_vault()
        return {"url": self.current_url, "set": names}

    def delete_cookie(self, name: str, *, domain: str = "", path: str = "/", url: str = "") -> dict[str, Any]:
        res = storage.delete_cookie(self._context, name=name, current_origin=self._current_origin(), domain=domain, path=path, url=url)
        self.sync_cookies_to_vault()
        return {"url": self.current_url, **res}

    def set_storage(self, *, local: dict[str, Any] | None = None, session: dict[str, Any] | None = None) -> dict[str, Any]:
        origin = self._current_origin()
        loc = {str(k): self.vault.inject(str(v), origin=origin) for k, v in (local or {}).items()}
        ses = {str(k): self.vault.inject(str(v), origin=origin) for k, v in (session or {}).items()}
        if not loc and not ses:
            raise ValueError("browser_set_storage requires local and/or session entries")
        self._page.evaluate(
            "({local, session}) => { for (const [k, v] of Object.entries(local)) localStorage.setItem(k, v);"
            " for (const [k, v] of Object.entries(session)) sessionStorage.setItem(k, v); }",
            {"local": loc, "session": ses},
        )
        return {"url": self.current_url, "local_keys": list(loc), "session_keys": list(ses)}

    def set_storage_item(self, area: str, key: str, value: Any) -> dict[str, Any]:
        return storage.dom_storage_set_item(self._page, area=area, key=key, value=value, current_origin=self._current_origin(), vault=self.vault)

    def remove_storage_item(self, area: str, key: str) -> dict[str, Any]:
        return storage.dom_storage_remove_item(self._page, area=area, key=key, current_origin=self._current_origin())

    def indexeddb(self, *, database: str = "", store: str = "", skip_count: int = 0, page_size: int = 20) -> dict[str, Any]:
        return self._with_ephemeral_cdp(lambda cdp: storage.inspect_indexeddb(
            cdp, self._current_origin(), database=database, store=store,
            skip_count=skip_count, page_size=page_size, vault=self.vault, redactor=self.redactor,
        ))

    def cache_storage(self, *, cache_name: str = "", skip_count: int = 0, page_size: int = 50) -> dict[str, Any]:
        return self._with_ephemeral_cdp(lambda cdp: storage.inspect_cache_storage(
            cdp, self._current_origin(), cache_name=cache_name,
            skip_count=skip_count, page_size=page_size, redactor=self.redactor,
        ))

    def service_workers(self) -> dict[str, Any]:
        return storage.inspect_service_workers(self._page, self.redactor, current_origin=self._current_origin())

    def manifest(self) -> dict[str, Any]:
        return self._with_ephemeral_cdp(lambda cdp: storage.inspect_manifest(cdp, self._current_origin(), self.redactor))

    def cookies_summary(self) -> dict[str, Any]:
        raw = list(self._context.cookies() or [])
        return {"url": self.current_url, "cookies": storage.cookie_flag_summary(raw, self.vault, current_origin=self._current_origin())}

    def _collect_scripts(self) -> list[dict[str, str]]:
        inline = self._page.evaluate(_INLINE_SCRIPTS_JS) or []
        return [{"url": u, "body": b} for u, b in self._scripts.items()] + [
            {"url": str(s.get("url") or ""), "body": str(s.get("body") or "")} for s in inline if isinstance(s, dict)
        ]

    def get_sources(self) -> dict[str, Any]:
        scripts = self._collect_scripts()
        surface = sources.extract_surface(self._page.url, scripts, self._script_headers)
        legacy_maps = [{"script": m["script"], "map": m["map"]} for m in surface.get("source_maps") or []]
        bundle_parts = [f"// === {s['url']} ===\n{self.redactor.scrub(s['body'])}" for s in scripts]
        return {**surface, "source_maps": legacy_maps, "url": self._page.url, "bundle_text": "\n\n".join(bundle_parts)}

    def list_sources(self) -> dict[str, Any]:
        inline = self._page.evaluate(_INLINE_SCRIPTS_JS) or []
        return sources.inventory_scripts(self._scripts, inline, self._script_headers, self.redactor, origin=self._current_origin())

    def read_script(self, *, script_id: str = "", url: str = "", offset: int = 0, limit: int = 65_536) -> dict[str, Any]:
        combined: dict[str, str] = dict(self._scripts)
        try:
            for item in (self._page.evaluate(_INLINE_SCRIPTS_JS) or []):
                if isinstance(item, dict) and item.get("url"):
                    combined.setdefault(str(item["url"]), str(item.get("body") or ""))
        except Exception:
            pass
        if url and url in combined:
            return sources.read_script_source(
                combined, script_id=script_id, url=url, offset=offset, limit=limit,
                redactor=self.redactor, origin=self._current_origin(),
            )
        if script_id and (matched_url := sources.find_url_by_script_id(combined, script_id)):
            return sources.read_script_source(
                combined, script_id=script_id, url=matched_url, offset=offset, limit=limit,
                redactor=self.redactor, origin=self._current_origin(),
            )
        return self._with_ephemeral_cdp(lambda cdp: sources.read_script_source(
            combined, script_id=script_id, url=url, cdp=cdp, offset=offset, limit=limit,
            redactor=self.redactor, origin=self._current_origin(),
        ))

    def list_stylesheets(self) -> dict[str, Any]:
        return sources.inventory_stylesheets(self._page, self.redactor, origin=self._current_origin())

    def read_stylesheet(self, stylesheet_id: str, *, max_bytes: int = sources.MAX_STYLE_PREVIEW_BYTES) -> dict[str, Any]:
        sid = str(stylesheet_id or "").strip()
        if sid.isdigit():
            return sources.read_stylesheet_from_page(
                self._page, sid, max_bytes=max_bytes, redactor=self.redactor, origin=self._current_origin(),
            )
        return self._with_ephemeral_cdp(lambda cdp: sources.read_stylesheet_preview(
            cdp, sid, max_bytes=max_bytes, redactor=self.redactor, origin=self._current_origin(),
        ))

    def source_maps(self) -> dict[str, Any]:
        scripts = self._collect_scripts()
        return {"url": self.current_url, "source_maps": sources.discover_source_maps(scripts, self._script_headers)}

    def _raw_application(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        cookies = list(self._context.cookies() or [])
        app = self._page.evaluate(_APP_JS) or {}
        return cookies, app

    def get_storage(self) -> dict[str, Any]:
        cookies, app = self._raw_application()
        vaulted = vault_storage(
            cookies, app.get("localStorage") or {}, app.get("sessionStorage") or {},
            self.vault, origin=self._current_origin(),
        )
        return {
            "url": self._page.url,
            **vaulted,
            "indexedDB": app.get("indexedDB") or [],
            "cacheStorage": app.get("cacheStorage") or [],
            "serviceWorkers": app.get("serviceWorkers") or [],
            "manifest": str(app.get("manifest") or ""),
            "frames": app.get("frames") or [],
        }

    def audit_storage(self) -> dict[str, Any]:
        cookies, app = self._raw_application()
        url = self._page.url
        doc_key = url.split("#", 1)[0]
        doc_hdrs = self._doc_headers.get(doc_key, {})
        doc_status = self._doc_status.get(doc_key)
        doc_err_body = self._doc_error_bodies.get(doc_key, "")
        issues = [
            *checks.cookie_issues(url, cookies),
            *checks.storage_issues(url, {
                "localStorage": app.get("localStorage") or {},
                "sessionStorage": app.get("sessionStorage") or {},
            }),
            *checks.header_issues(url, doc_hdrs, status=doc_status, body=doc_err_body),
            *checks.console_issues(url, list(self._console)),
            *checks.mixed_content_issues(url, self._requests),
        ]
        vaulted = vault_storage(
            cookies, app.get("localStorage") or {}, app.get("sessionStorage") or {},
            self.vault, origin=_safe_origin(url),
        )
        return {
            "url": url,
            "issue_count": len(issues),
            "issues": [i.as_dict() for i in issues],
            "storage": vaulted,
        }

    def get_console(self, *, level: str = "") -> dict[str, Any]:
        wanted = level.strip().lower()
        msgs = [
            {"type": m["type"], "text": self.redactor.scrub(m["text"])}
            for m in self._console
            if not wanted or m["type"].lower() == wanted
        ]
        issues = [i.as_dict() for i in checks.console_issues(self._page.url, msgs)]
        return {"url": self._page.url, "count": len(msgs), "messages": msgs[-100:], "issues": issues}

    def status_summary(self) -> dict[str, Any]:
        return {
            "url": self.current_url,
            "origin": self._current_origin(),
            "security_state": dict(self._security_state),
            "scripts_cached": len(self._scripts),
            "requests_seen": len(self._requests),
            "console_count": len(self._console),
            "audit_issues_count": len(self._audit_issues),
            "intercept_active": self._intercept_on,
            "paused_count": len(self._sweep_paused()),
        }

    # ── Strict default-deny raw CDP escape hatch ───────────────────────────────────

    def cdp(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send a raw CDP command strictly gated by ``_CDP_ALLOWED_METHODS`` and parameter guards."""
        if not method or "." not in method:
            raise ValueError("browser_cdp requires a 'Domain.method' (e.g. Network.getAllCookies)")
        if method not in _CDP_ALLOWED_METHODS:
            hint = _CDP_DENIED_HINTS.get(method, "use a dedicated safe Pro-CDP action")
            raise ValueError(f"CDP method {method} is not allowed (default-deny guard): {hint}")
        safe_params = dict(params or {})
        _check_url_and_proxy_params(safe_params, self._verify_target_url)
        safe_params = _validate_cdp_method_specific(method, safe_params, self._current_origin(), self._verify_target_url)
        self.sync_cookies_to_vault()
        result = self._with_ephemeral_cdp(lambda c: c.send(method, safe_params))
        scrubbed = self.redactor.scrub(json.dumps(result, default=str, ensure_ascii=False))
        try:
            value = json.loads(scrubbed)
        except (ValueError, TypeError):
            value = scrubbed
        return {"method": method, "result": value}

    # ── Isolated multi-context diff ────────────────────────────────────────────────

    def diff_contexts(
        self,
        url: str,
        *,
        headers_a: dict[str, str] | None = None,
        headers_b: dict[str, str] | None = None,
        cookies_a: list[dict[str, Any]] | None = None,
        cookies_b: list[dict[str, Any]] | None = None,
        label_a: str = "context_a",
        label_b: str = "context_b",
    ) -> dict[str, Any]:
        target_url = self._verify_target_url(url)
        res_a = self._fetch_isolated_context(target_url, label_a, headers_a, cookies_a)
        res_b = self._fetch_isolated_context(target_url, label_b, headers_b, cookies_b)
        return diff_context_results(res_a, res_b)

    def _fetch_isolated_context(
        self,
        url: str,
        label: str,
        headers: dict[str, str] | None,
        cookies: list[dict[str, Any]] | None,
    ) -> dict[str, Any]:
        target_origin = _safe_origin(url)
        extra_headers = {str(k): self.vault.inject(str(v), origin=target_origin) for k, v in (headers or {}).items()}
        ctx_kw: dict[str, Any] = {
            "proxy": self.proxy_cfg,
            "ignore_https_errors": True,
            "user_agent": USER_AGENT,
            "viewport": dict(DEFAULT_VIEWPORT),
        }
        if extra_headers:
            ctx_kw["extra_http_headers"] = extra_headers
        ctx = self._browser.new_context(**ctx_kw)
        try:
            if cookies:
                injected = [
                    {**c, "value": self.vault.inject(str(c.get("value") or ""), origin=_cookie_origin(c, target_origin))}
                    for c in cookies
                ]
                ctx.add_cookies(injected)
            page = ctx.new_page()
            resp = page.goto(url, wait_until="domcontentloaded", timeout=self.nav_timeout_ms)
            status = int(getattr(resp, "status", 0) or 0) if resp is not None else 0
            try:
                body = resp.text() if resp is not None else page.content()
            except Exception:
                body = page.content()
            return {"label": label, "status": status, "final_url": self.redactor.scrub(page.url),
                    "body": self.redactor.scrub(body)[:50_000]}
        finally:
            ctx.close()
