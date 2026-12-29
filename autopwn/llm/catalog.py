"""Providers and live-discovered model catalog cache (zero static model lists).

AutoPwn never ships a static list of model IDs. Models are fetched live from each provider's API
by the `agent` container after the administrator configures an API key (or base URL for local
runtimes), and cached in Redis (`autopwn:llm:catalog:{provider_id}`) when Redis is configured,
with an atomic file fallback (`llm_catalog.json`, mode 0600) only when `redis is None`.
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)
_REDIS_PREFIX = "autopwn:llm:catalog:"


@dataclass(frozen=True)
class Provider:
    id: str                             # the first part of a model id: "anthropic/..."
    label: str
    key_name: str = ""                  # the key it uses unless the model says otherwise
    api_base: str = ""
    needs_key: bool = True
    needs_api_base: bool = False        # the administrator must give the address
    note: str = ""


PROVIDERS: dict[str, Provider] = {p.id: p for p in (
    Provider("anthropic", "Anthropic", "ANTHROPIC_API_KEY"),
    Provider("openai", "OpenAI", "OPENAI_API_KEY"),
    Provider("gemini", "Google Gemini", "GEMINI_API_KEY"),
    Provider("openrouter", "OpenRouter", "OPENROUTER_API_KEY", note="one key for many providers, some models are free"),
    Provider("groq", "Groq", "GROQ_API_KEY"),
    Provider("mistral", "Mistral", "MISTRAL_API_KEY"),
    Provider("deepseek", "DeepSeek", "DEEPSEEK_API_KEY"),
    Provider("xai", "xAI", "XAI_API_KEY"),
    Provider("together_ai", "Together AI", "TOGETHERAI_API_KEY"),
    Provider("nvidia_nim", "NVIDIA NIM", "NVIDIA_NIM_API_KEY", api_base="https://integrate.api.nvidia.com/v1",
             note="NVIDIA build.nvidia.com / NIM models"),
    Provider("ollama_chat", "Ollama", api_base="http://ollama:11434", needs_key=False, note="models on your own machine, no key"),
    Provider("openai_compatible", "OpenAI-compatible server", "OPENAI_COMPATIBLE_API_KEY", needs_key=False, needs_api_base=True,
             note="vLLM, LM Studio or any gateway"),
)}


@dataclass(frozen=True)
class ModelInfo:
    id: str
    tools: bool | None = None           # can it call tools? None: not reported by provider
    context: int | None = None          # tokens
    price_in: float | None = None       # US dollars per million tokens
    price_out: float | None = None
    vision: bool | None = None          # accepts images? None: not reported by provider


def provider_of(model_id: str) -> str:
    return model_id.split("/", 1)[0]


def _empty_entry(provider_id: str) -> dict[str, Any]:
    return {"provider": provider_id, "status": "empty", "fetched_at": None, "api_base": "", "error": "", "models": []}


def _normalize_entry(provider_id: str, entry: Any) -> dict[str, Any]:
    if not isinstance(entry, dict):
        return _empty_entry(provider_id)
    return {
        "provider": provider_id,
        "status": str(entry.get("status") or "empty"),
        "fetched_at": entry.get("fetched_at"),
        "api_base": str(entry.get("api_base") or ""),
        "error": str(entry.get("error") or ""),
        "models": list(entry.get("models") or []),
    }


def _decode_redis(raw: Any) -> str:
    return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)


class CatalogCache:
    """Redis-backed cache of live provider model lists; falls back to atomic JSON file when `redis is None`."""

    def __init__(self, path: Path | None = None, *, redis: Any | None = None):
        if redis is None and path is None:
            raise ValueError("CatalogCache requires redis or a file path")
        self.path = path
        self.redis = redis
        self._lock = threading.RLock()

    def _redis_key(self, provider_id: str) -> str:
        return f"{_REDIS_PREFIX}{provider_id}"

    def _read_all_file(self) -> dict[str, dict[str, Any]]:
        assert self.path is not None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            log.warning("llm_catalog.json could not be read (%s)", type(exc).__name__)
            return {}

    def _write_all_file(self, data: dict[str, dict[str, Any]]) -> None:
        assert self.path is not None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".llm-catalog-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            os.unlink(tmp)
            raise

    def _read_provider(self, provider_id: str) -> dict[str, Any] | None:
        if self.redis is not None:
            raw = self.redis.get(self._redis_key(provider_id))
            if raw is None:
                return None
            try:
                parsed = json.loads(_decode_redis(raw))
                return parsed if isinstance(parsed, dict) else None
            except (TypeError, ValueError) as exc:
                log.warning("redis catalog entry for %s could not be read (%s)", provider_id, type(exc).__name__)
                return None
        entry = self._read_all_file().get(provider_id)
        return entry if isinstance(entry, dict) else None

    def _write_provider(self, provider_id: str, entry: dict[str, Any]) -> None:
        if self.redis is not None:
            self.redis.set(self._redis_key(provider_id), json.dumps(entry, separators=(",", ":")))
            return
        data = self._read_all_file()
        data[provider_id] = entry
        self._write_all_file(data)

    def get(self, provider_id: str) -> dict[str, Any]:
        with self._lock:
            return _normalize_entry(provider_id, self._read_provider(provider_id))

    def all_status(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            if self.redis is None:
                return self._read_all_file()
            out: dict[str, dict[str, Any]] = {}
            for key in self.redis.scan_iter(match=f"{_REDIS_PREFIX}*"):
                key_str = _decode_redis(key)
                pid = key_str.removeprefix(_REDIS_PREFIX)
                entry = self._read_provider(pid)
                if entry is not None:
                    out[pid] = entry
            return out

    def find_model(self, model_id: str) -> ModelInfo | None:
        entry = self.get(provider_of(model_id))
        for m in entry["models"]:
            if isinstance(m, dict) and m.get("id") == model_id:
                return ModelInfo(
                    id=model_id,
                    tools=m.get("tools") if isinstance(m.get("tools"), bool) else None,
                    context=m.get("context") if isinstance(m.get("context"), int) else None,
                    price_in=m.get("price_in") if isinstance(m.get("price_in"), int | float) else None,
                    price_out=m.get("price_out") if isinstance(m.get("price_out"), int | float) else None,
                    vision=m.get("vision") if isinstance(m.get("vision"), bool) else None,
                )
        return None

    def mark_pending(self, provider_id: str, api_base: str = "") -> dict[str, Any]:
        with self._lock:
            prev = self._read_provider(provider_id) or {}
            entry = {
                "provider": provider_id,
                "status": "pending",
                "fetched_at": prev.get("fetched_at"),
                "api_base": api_base or str(prev.get("api_base") or ""),
                "error": "",
                "models": list(prev.get("models") or []),
            }
            self._write_provider(provider_id, entry)
            return entry

    def set_ready(self, provider_id: str, models: list[ModelInfo], api_base: str = "") -> dict[str, Any]:
        with self._lock:
            entry = {
                "provider": provider_id,
                "status": "ready",
                "fetched_at": time.time(),
                "api_base": api_base,
                "error": "",
                "models": [asdict(m) for m in models],
            }
            self._write_provider(provider_id, entry)
            return entry

    def set_error(self, provider_id: str, error: str, api_base: str = "") -> dict[str, Any]:
        with self._lock:
            entry = {
                "provider": provider_id,
                "status": "error",
                "fetched_at": time.time(),
                "api_base": api_base,
                "error": error[:300],
                "models": [],
            }
            self._write_provider(provider_id, entry)
            return entry

    def clear(self, provider_id: str) -> None:
        with self._lock:
            if self.redis is not None:
                self.redis.delete(self._redis_key(provider_id))
                return
            data = self._read_all_file()
            if provider_id in data:
                del data[provider_id]
                self._write_all_file(data)
