"""Live model discovery from LLM provider APIs (zero static model lists, zero litellm import).

Only the `agent` container executes `discover_models()` because it is the sole container with
internet egress (`01-system.md` §2). Keys are passed in HTTP headers only (never URL query strings)
and redacted from every error message.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlsplit

import httpx

from .catalog import PROVIDERS, ModelInfo
from .config import Config, check_api_base, redact_keys
from .types import LLMError

_TIMEOUT = 15.0
_MAX_BODY_BYTES = 2 * 1024 * 1024
_MAX_ERROR_BYTES = 64 * 1024
_ANTHROPIC_VERSION = "2023-06-01"
_NON_CHAT_PREFIXES = (
    "whisper",
    "tts-",
    "dall-e",
    "text-embedding",
    "embedding",
    "omni-moderation",
    "text-moderation",
    "sora",
    "babbage",
    "davinci",
    "gpt-image",
    "gpt-audio",
    "gpt-realtime",
    "computer-use",
    "playai-tts",
)
_NVIDIA_NON_CHAT_TOKENS = (
    "embed",
    "rerank",
    "guard",
    "pii",
    "clip",
    "detector",
    "translate",
    "riva",
    "parakeet",
    "starcoder",
    "calibration",
    "decider",
    "decision",
)
_BLOCKED_NETS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("fe80::/10"),
)
_NUMERIC_LABEL = re.compile(r"^(?:0x[0-9a-f]+|\d+)$", re.I)
_PROVIDER_URLS: dict[str, str] = {
    "openai": "https://api.openai.com/v1/models",
    "anthropic": "https://api.anthropic.com/v1/models?limit=100",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/models?pageSize=200",
    "openrouter": "https://openrouter.ai/api/v1/models",
    "groq": "https://api.groq.com/openai/v1/models",
    "mistral": "https://api.mistral.ai/v1/models",
    "deepseek": "https://api.deepseek.com/models",
    "xai": "https://api.x.ai/v1/models",
    "together_ai": "https://api.together.xyz/v1/models",
    "nvidia_nim": "https://integrate.api.nvidia.com/v1/models",
}


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip in net for net in _BLOCKED_NETS) or ip.is_link_local or ip.is_unspecified or ip.is_multicast


def _is_noncanonical_numeric_host(host: str) -> bool:
    bare = host.rstrip(".")
    if not bare or ":" in bare:
        return False
    labels = bare.split(".")
    if not all(_NUMERIC_LABEL.match(lbl) for lbl in labels):
        return False
    try:
        ipaddress.IPv4Address(bare)
    except ValueError:
        return True
    return False


def _check_safe_base(api_base: str) -> str:
    clean = check_api_base(api_base)
    host = (urlsplit(clean).hostname or "").lower().rstrip(".")
    if not host or host.startswith("metadata") or _is_noncanonical_numeric_host(host):
        raise LLMError("that API base address is not allowed")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise LLMError(f"could not resolve API base host '{host}'") from exc
        if not infos:
            raise LLMError(f"could not resolve API base host '{host}'") from None
        for info in infos:
            try:
                resolved = ipaddress.ip_address(info[4][0])
            except ValueError:
                continue
            if _is_blocked_ip(resolved):
                raise LLMError("link-local metadata addresses are not allowed as an API base") from None
        return clean
    if _is_blocked_ip(ip):
        raise LLMError("link-local metadata addresses are not allowed as an API base")
    return clean


def _is_chat_id(raw_id: str) -> bool:
    low = raw_id.lower()
    return not any(low.startswith(p) or f"/{p}" in low for p in _NON_CHAT_PREFIXES)


def _is_nvidia_chat_id(raw_id: str) -> bool:
    low = raw_id.lower()
    return not any(tok in low for tok in _NVIDIA_NON_CHAT_TOKENS)


def _infer_vision_from_name(raw_id: str) -> bool | None:
    low = raw_id.lower()
    if "-vl-" in low or low.endswith("-vl") or "vision" in low or "omni" in low:
        return True
    return None


def _as_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int) and val > 0:
        return val
    if isinstance(val, str) and val.isdigit() and int(val) > 0:
        return int(val)
    return None


def _per_million(val: Any) -> float | None:
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    return round(num * 1_000_000, 4) if num >= 0 else None


def _build_request(provider_id: str, api_key: str, api_base: str) -> tuple[str, dict[str, str]]:
    provider = PROVIDERS[provider_id]
    if provider.needs_key and not api_key:
        raise LLMError(f"{provider.label} requires an API key before loading models")
    headers: dict[str, str] = {"Accept": "application/json"}
    if provider_id == "anthropic":
        headers["x-api-key"] = api_key
        headers["anthropic-version"] = _ANTHROPIC_VERSION
        return _PROVIDER_URLS[provider_id], headers
    if provider_id == "gemini":
        headers["x-goog-api-key"] = api_key
        return _PROVIDER_URLS[provider_id], headers
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    if provider_id == "ollama_chat":
        base = _check_safe_base(api_base or provider.api_base)
        return f"{base}/api/tags", headers
    if provider_id == "openai_compatible":
        if not api_base:
            raise LLMError(f"{provider.label} requires an API base URL before loading models")
        base = _check_safe_base(api_base)
        suffix = "/models" if base.endswith("/v1") else "/v1/models"
        return f"{base}{suffix}", headers
    return _PROVIDER_URLS[provider_id], headers


def _parse_gemini(payload: Any) -> list[ModelInfo]:
    rows = payload.get("models") if isinstance(payload, dict) else []
    out: list[ModelInfo] = []
    for item in rows or []:
        if not isinstance(item, dict):
            continue
        methods = item.get("supportedGenerationMethods") or []
        if "generateContent" not in methods:
            continue
        raw = str(item.get("name", "")).removeprefix("models/").strip()
        if raw and _is_chat_id(raw):
            out.append(ModelInfo(f"gemini/{raw}", tools=True, context=_as_int(item.get("inputTokenLimit"))))
    return out


def _parse_ollama(payload: Any) -> list[ModelInfo]:
    rows = payload.get("models") if isinstance(payload, dict) else []
    out: list[ModelInfo] = []
    for item in rows or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("model") or "").strip()
        if name:
            out.append(ModelInfo(f"ollama_chat/{name}", tools=None))
    return out


def _parse_openrouter(payload: Any) -> list[ModelInfo]:
    rows = payload.get("data") if isinstance(payload, dict) else []
    out: list[ModelInfo] = []
    for item in rows or []:
        if not isinstance(item, dict):
            continue
        raw = str(item.get("id", "")).strip()
        if not raw:
            continue
        arch = item.get("architecture")
        vision: bool | None = None
        if isinstance(arch, dict):
            out_mods = arch.get("output_modalities")
            if isinstance(out_mods, list) and "text" not in out_mods:
                continue
            in_mods = arch.get("input_modalities")
            if isinstance(in_mods, list):
                vision = "image" in in_mods
        params = item.get("supported_parameters")
        tools = ("tools" in params) if isinstance(params, list) else None
        pricing = item.get("pricing") if isinstance(item.get("pricing"), dict) else {}
        out.append(ModelInfo(
            f"openrouter/{raw}",
            tools=tools,
            context=_as_int(item.get("context_length")),
            price_in=_per_million(pricing.get("prompt")),
            price_out=_per_million(pricing.get("completion")),
            vision=vision,
        ))
    return out


def _parse_openai_like(provider_id: str, payload: Any) -> list[ModelInfo]:
    rows = payload if isinstance(payload, list) else (payload.get("data") if isinstance(payload, dict) else [])
    out: list[ModelInfo] = []
    for item in rows or []:
        if not isinstance(item, dict):
            continue
        raw = str(item.get("id", "")).strip()
        if not raw or not _is_chat_id(raw):
            continue
        if provider_id == "nvidia_nim" and not _is_nvidia_chat_id(raw):
            continue
        if item.get("active") is False:
            continue
        mtype = item.get("type")
        if provider_id == "together_ai" and mtype not in (None, "chat", "language"):
            continue
        caps = item.get("capabilities") if isinstance(item.get("capabilities"), dict) else {}
        if caps.get("completion_chat") is False:
            continue
        tools: bool | None = caps["function_calling"] if isinstance(caps.get("function_calling"), bool) else (
            True if provider_id in ("anthropic", "openai", "groq", "deepseek", "xai", "nvidia_nim") else None
        )
        ctx = _as_int(item.get("context_window") or item.get("max_context_length") or item.get("context_length"))
        model_id = raw if raw.startswith(f"{provider_id}/") else f"{provider_id}/{raw}"
        out.append(ModelInfo(model_id, tools=tools, context=ctx, vision=_infer_vision_from_name(raw)))
    return out


def _error_detail(status_code: int, raw_body: bytes, reason_phrase: str, api_key: str) -> str:
    cfg = Config(keys={"K": api_key}) if api_key else Config()
    text = raw_body.decode("utf-8", errors="replace")
    msg = ""
    try:
        body = __import__("json").loads(text)
        err = body.get("error") if isinstance(body, dict) else None
        msg = err.get("message") if isinstance(err, dict) else (body.get("message") if isinstance(body, dict) else "")
    except ValueError:
        msg = ""
    raw = str(msg or text or reason_phrase or "request failed").strip()
    raw = re.sub(r"\s+", " ", raw)[:240]
    return redact_keys(cfg, f"HTTP {status_code}: {raw}")


def _read_capped(resp: httpx.Response, limit: int) -> bytes:
    cl = resp.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > limit:
        raise LLMError("provider response exceeded 2 MB limit")
    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_bytes():
        total += len(chunk)
        if total > limit:
            raise LLMError("provider response exceeded 2 MB limit")
        chunks.append(chunk)
    return b"".join(chunks)


def discover_models(
    provider_id: str,
    *,
    api_key: str = "",
    api_base: str = "",
    client: httpx.Client | None = None,
) -> list[ModelInfo]:
    """Fetch live available chat models directly from the provider's API."""
    import json

    if provider_id not in PROVIDERS:
        raise LLMError(f"unknown provider '{provider_id}'")
    url, headers = _build_request(provider_id, api_key.strip(), api_base.strip())
    cfg = Config(keys={"K": api_key.strip()}) if api_key.strip() else Config()

    def _run(http: httpx.Client) -> tuple[int, bytes, str]:
        try:
            with http.stream("GET", url, headers=headers, timeout=_TIMEOUT, follow_redirects=False) as resp:
                cap = _MAX_ERROR_BYTES if resp.status_code >= 400 else _MAX_BODY_BYTES
                if resp.status_code >= 400:
                    buf = bytearray()
                    for chunk in resp.iter_bytes():
                        buf.extend(chunk[: max(0, cap - len(buf))])
                        if len(buf) >= cap:
                            break
                    return resp.status_code, bytes(buf), resp.reason_phrase or ""
                return resp.status_code, _read_capped(resp, cap), resp.reason_phrase or ""
        except httpx.HTTPError as exc:
            raise LLMError(redact_keys(cfg, f"could not reach {PROVIDERS[provider_id].label}: {exc}")) from exc

    if client is not None:
        status_code, raw_body, reason_phrase = _run(client)
    else:
        with httpx.Client(follow_redirects=False) as http:
            status_code, raw_body, reason_phrase = _run(http)

    if status_code >= 400:
        raise LLMError(_error_detail(status_code, raw_body, reason_phrase, api_key.strip()))
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise LLMError(f"{PROVIDERS[provider_id].label} returned invalid JSON") from exc

    if provider_id == "gemini":
        found = _parse_gemini(payload)
    elif provider_id == "ollama_chat":
        found = _parse_ollama(payload)
    elif provider_id == "openrouter":
        found = _parse_openrouter(payload)
    else:
        found = _parse_openai_like(provider_id, payload)

    dedup = {m.id: m for m in found}
    return [dedup[k] for k in sorted(dedup)]
