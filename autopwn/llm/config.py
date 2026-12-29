"""llm.json: the models the administrator approved, their keys, and the token budgets (G67, G70).

The API writes the file and the agent reads it. Both mount the folder, because writing replaces
the file. Keys are in it as plain text, protected by its mode (600) alone: nothing here prints,
logs or returns one.
"""
from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import tempfile
import threading
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .catalog import PROVIDERS, provider_of

log = logging.getLogger(__name__)
ROLES = ("agent", "agent_reason", "agent_fast", "explain", "summary")
MODEL_ID = re.compile(r"^[a-z][a-z0-9_]{1,39}/[A-Za-z0-9~][A-Za-z0-9._:/@+~-]{0,199}$")
KEY_NAME = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")


class ConfigError(ValueError):
    pass


@dataclass
class Model:
    approved: bool = False              # users see only approved models
    key_name: str = ""
    api_base: str = ""
    tools: bool | None = None           # set from live provider discovery or by the administrator
    vision: bool | None = None          # optional override for multimodal image input support
    context: int | None = None
    price_in: float | None = None
    price_out: float | None = None


@dataclass
class Config:
    models: dict[str, Model] = field(default_factory=dict)
    keys: dict[str, str] = field(default_factory=dict, repr=False)
    provider_bases: dict[str, str] = field(default_factory=dict)    # provider id -> custom api_base URL
    defaults: dict[str, str] = field(default_factory=dict)          # role -> model id
    fallbacks: list[str] = field(default_factory=list)              # tried in order when a model is busy or down
    user_budget: int = 200_000                                      # tokens per user and lab, 0 = no limit
    lab_budget: int = 0
    lab_budgets: dict[str, int] = field(default_factory=dict)       # for one lab, instead of lab_budget


def check_model_id(model_id: str) -> str:
    if not MODEL_ID.match(model_id) or ".." in model_id or "//" in model_id:
        raise ConfigError("a model id is provider/model, for example anthropic/claude-sonnet-5-5")
    if provider_of(model_id) not in PROVIDERS:
        raise ConfigError(f"unknown provider '{provider_of(model_id)}', use one of {', '.join(PROVIDERS)}")
    return model_id


def check_key_name(name: str) -> str:
    if not KEY_NAME.match(name):
        raise ConfigError("a key name looks like ANTHROPIC_API_KEY")
    return name


def check_key(value: str) -> str:
    value = value.strip()
    if not 8 <= len(value) <= 4096 or not value.isprintable() or " " in value:
        raise ConfigError("that does not look like an API key")
    return value


def check_api_base(url: str) -> str:
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or len(url) > 300:
        raise ConfigError("the address is an http or https URL without a user name, for example http://ollama:11434")
    return url.strip().rstrip("/")


LockFactory = Callable[[], AbstractContextManager[Any]]


class ConfigFile:
    """The file, always as it is now: it is read again when another process replaced it."""

    def __init__(self, path: Path, *, lock_fn: LockFactory | None = None):
        self.path = path
        self._lock = threading.RLock()
        self._lock_fn = lock_fn
        self._seen: tuple[int, int, int] | None = None
        self._config = Config()

    def read(self) -> Config:
        with self._lock:
            try:
                stat = self.path.stat()
                seen = (stat.st_ino, stat.st_size, stat.st_mtime_ns)
            except FileNotFoundError:
                self._seen, self._config = None, Config()
                return self._config
            if seen != self._seen:
                try:
                    self._config = _parse(json.loads(self.path.read_text(encoding="utf-8")))
                except (OSError, ValueError, TypeError) as e:
                    log.error("llm.json was not loaded (%s), the settings before it stay in use", type(e).__name__)
                self._seen = seen
            return self._config

    def change(self, edit: Callable[[Config], None], *, lock_fn: LockFactory | None = None) -> Config:
        """Read, edit and replace the file in one step."""
        effective_lock = lock_fn or self._lock_fn
        cm = effective_lock() if effective_lock is not None else contextlib.nullcontext()
        with self._lock, cm:
            config = _parse(json.loads(json.dumps(asdict(self.read()))))         # a copy: a failed edit changes nothing
            edit(config)
            self._write(config)
            self._seen = None
            return self.read()

    def _write(self, config: Config) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".llm-", dir=self.path.parent)   # mkstemp makes it 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(asdict(config), fh, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            os.unlink(temporary)
            raise


def _parse(values: dict) -> Config:
    model_fields = set(Model.__dataclass_fields__)
    cfg_fields = set(Config.__dataclass_fields__)
    clean_models = {
        k: Model(**{mk: mv for mk, mv in v.items() if mk in model_fields})
        for k, v in values.get("models", {}).items()
        if isinstance(v, dict)
    }
    clean = {k: v for k, v in values.items() if k in cfg_fields and k != "models"}
    return Config(**clean, models=clean_models)


def redact_keys(config: Config, text: str) -> str:
    """Providers sometimes repeat the key in an error message."""
    for value in sorted((v for v in config.keys.values() if v), key=len, reverse=True):
        text = text.replace(value, "[key]")
    text = re.sub(r"(?i)([?&](?:api[_-]?key|key|access[_-]?token|token)=)[^&#\s\"']+", r"\1[key]", text)
    text = re.sub(r"(?i)(bearer\s+)[^\s\"',;]+", r"\1[key]", text)
    text = re.sub(r"(?i)(x-api-key[\"']?\s*[:=]\s*[\"']?)[^\s\"',;]+", r"\1[key]", text)
    return re.sub(r"\b(?:sk|pk|key|gsk|xai|AIza|nvapi)[-_A-Za-z0-9*.]{8,}", "[key]", text)
