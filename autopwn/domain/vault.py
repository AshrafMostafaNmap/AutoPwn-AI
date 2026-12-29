"""Secrets vault: a captured secret becomes a «secret:kind.n» placeholder for the model. The
real value stays encrypted here and is put back only when a request is sent.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from cryptography.fernet import Fernet

PLACEHOLDER = re.compile(r"«secret:([a-zA-Z0-9._-]+)»")
_TOKEN_KEY_DOMAIN = b"autopwn-vault-token-id-v1"
MAX_ENTRIES = 512
_DEFAULT_PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443}
_CTRL_OR_WS = re.compile(r"[\x00-\x20\x7f]")


def _parse_host_header(host: str) -> tuple[str, int | None]:
    raw = host.strip()
    if "\\" in raw or "@" in raw or _CTRL_OR_WS.search(raw):
        raise ValueError("invalid host header for origin")
    parts = urlsplit(f"//{raw}")
    if parts.username is not None or parts.password is not None or parts.path or parts.query or parts.fragment:
        raise ValueError("invalid host header for origin")
    hostname = parts.hostname or ""
    port = parts.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("origin port out of range")
    return hostname, port


def _normalize_host(raw_host: str) -> str:
    bare = raw_host.strip().rstrip(".")
    if not bare or "\\" in bare or "@" in bare or _CTRL_OR_WS.search(bare):
        raise ValueError("invalid origin host")
    if bare.startswith("[") and bare.endswith("]"):
        bare = bare[1:-1]
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        try:
            ascii_host = bare.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("invalid IDNA origin host") from exc
        if not ascii_host or _CTRL_OR_WS.search(ascii_host) or "\\" in ascii_host:
            raise ValueError("invalid origin host") from None
        return ascii_host
    if isinstance(ip, ipaddress.IPv6Address):
        return f"[{ip.compressed}]"
    return str(ip)


def canonical_origin(url: str, host: str = "") -> str:
    """Return RFC 6454 canonical origin (lowercase scheme/IDNA host, no default port, IPv6 bracketed).

    Rejects userinfo and backslashes with ValueError. If `host` carries an explicit non-default port
    and `url` lacks an explicit port, the port from `host` is honored.
    """
    if not url and not host:
        return ""
    if "\\" in url or "\\" in host or _CTRL_OR_WS.search(url):
        raise ValueError("invalid character in origin URL or host")
    parts = urlsplit(url)
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("userinfo is not allowed in origin")
    scheme = (parts.scheme or "http").lower()
    if not scheme or not re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme):
        raise ValueError("invalid origin scheme")
    url_port = parts.port
    if url_port is not None and not 1 <= url_port <= 65535:
        raise ValueError("origin port out of range")
    host_name, host_port = _parse_host_header(host) if host.strip() else ("", None)
    raw_hostname = host_name or parts.hostname or ""
    if not raw_hostname:
        return ""
    norm_host = _normalize_host(raw_hostname)
    port = url_port if url_port is not None else host_port
    if port is None or port == _DEFAULT_PORTS.get(scheme):
        return f"{scheme}://{norm_host}"
    return f"{scheme}://{norm_host}:{port}"


def _safe_origin(origin: str) -> str:
    return canonical_origin(origin) if origin else ""


def _origins_match(expected: str, provided: str) -> bool:
    if not provided:
        return False
    try:
        return canonical_origin(expected) == canonical_origin(provided)
    except ValueError:
        return False


@dataclass(frozen=True)
class _Entry:
    kind: str
    hint: str
    blob: bytes
    origin: str = ""


@dataclass
class Vault:
    """One vault per agent session. The key is passed in; without one it lives only in memory."""
    key: bytes = field(default_factory=Fernet.generate_key, repr=False)
    _entries: dict[str, _Entry] = field(default_factory=dict, repr=False)
    _ids: dict[str, str] = field(default_factory=dict, repr=False)          # value -> id
    _version: int = field(default=0, repr=False)

    @property
    def version(self) -> int:
        return self._version

    def __post_init__(self) -> None:
        self._fernet = Fernet(self.key)
        self._tok_key = hmac.new(self.key, _TOKEN_KEY_DOMAIN, hashlib.sha256).digest()

    def _token_id(self, kind: str, value: str) -> str:
        digest = hmac.new(
            self._tok_key, f"{kind}\0{value}".encode(), hashlib.sha256,
        ).hexdigest()[:12]
        return f"{kind}.{digest}"

    def _evict_if_full(self) -> None:
        while len(self._entries) >= MAX_ENTRIES:
            oldest = next(iter(self._entries))
            entry = self._entries.pop(oldest)
            try:
                val = self._fernet.decrypt(entry.blob).decode("utf-8")
                self._ids.pop(val, None)
            except Exception:
                self._ids = {v: t for v, t in self._ids.items() if t != oldest}

    def tokenize(self, value: str, *, kind: str = "secret", hint: str = "", origin: str = "") -> str:
        """Store a value and return its placeholder. The same value always gets the same one."""
        value = self.inject(value)              # text scrubbed twice must not nest placeholders
        if not value:
            return value
        norm_origin = _safe_origin(origin)
        token = self._ids.get(value)
        if token is None:
            self._evict_if_full()
            base = self._token_id(kind, value)
            token = base
            suffix = 1
            while token in self._entries:
                token = f"{base}-{suffix}"
                suffix += 1
            self._entries[token] = _Entry(kind, hint, self._fernet.encrypt(value.encode()), origin=norm_origin)
            self._ids[value] = token
            self._version += 1
        elif norm_origin and not self._entries[token].origin:
            cur = self._entries[token]
            self._entries[token] = _Entry(cur.kind, cur.hint, cur.blob, origin=norm_origin)
            self._version += 1
        return f"«secret:{token}»"

    def _plain_tokens(self) -> list[tuple[str, str]]:
        """Known (plaintext, token_id) pairs ordered longest-first."""
        return sorted(self._ids.items(), key=lambda pair: len(pair[0]), reverse=True)

    def redact(self, text: str) -> str:
        """Replace every known value, longest first so a secret inside a longer one is safe."""
        for value, token in self._plain_tokens():
            text = text.replace(value, f"«secret:{token}»")
        return text

    def inject(self, text: str, *, origin: str | None = None) -> str:
        """Put the real values back. Only for sending a request: never for the model or a log.
        When the entry carries an origin and `origin` is provided, exact canonical origin must match."""
        def real(m: re.Match[str]) -> str:
            entry = self._entries.get(m.group(1))
            if not entry:
                return m.group(0)
            if origin is not None and entry.origin and not _origins_match(entry.origin, origin):
                return m.group(0)
            return self._fernet.decrypt(entry.blob).decode()
        return PLACEHOLDER.sub(real, text)

    def inject_args(self, args: Any, *, origin: str | None = None) -> Any:
        if isinstance(args, str):
            return self.inject(args, origin=origin)
        if isinstance(args, dict):
            return {k: self.inject_args(v, origin=origin) for k, v in args.items()}
        return [self.inject_args(v, origin=origin) for v in args] if isinstance(args, list) else args

    def manifest(self) -> list[dict[str, str]]:
        return [{"placeholder": f"«secret:{t}»", "kind": e.kind, "hint": e.hint} for t, e in self._entries.items()]

    def dump(self) -> list[dict[str, str]]:
        """Serialize encrypted entries for cross-process persistence (no plaintext leaves the vault)."""
        return [
            {"id": t, "kind": e.kind, "hint": e.hint, "blob": e.blob.decode("ascii"),
             **({"origin": e.origin} if e.origin else {})}
            for t, e in self._entries.items()
        ]

    @classmethod
    def from_dump(cls, key: bytes, rows: list[dict[str, str]]) -> Vault:
        """Reconstruct a Vault from serialized encrypted entries using the matching Fernet key."""
        vault = cls(key=key)
        for row in rows:
            token = str(row["id"])
            blob = str(row["blob"]).encode("ascii")
            value = vault._fernet.decrypt(blob).decode("utf-8")
            raw_origin = str(row.get("origin", ""))
            vault._entries[token] = _Entry(
                str(row.get("kind", "secret")), str(row.get("hint", "")), blob, raw_origin,
            )
            vault._ids[value] = token
        return vault

    def merge_from(self, other: Vault) -> None:
        """Import any entries from another Vault whose plaintext is not already stored here."""
        for token, entry in other._entries.items():
            value = other._fernet.decrypt(entry.blob).decode("utf-8")
            norm_origin = entry.origin
            if value in self._ids:
                if norm_origin and not self._entries[self._ids[value]].origin:
                    cur = self._entries[self._ids[value]]
                    self._entries[self._ids[value]] = _Entry(cur.kind, cur.hint, cur.blob, origin=norm_origin)
                    self._version += 1
                continue
            self._evict_if_full()
            if token not in self._entries:
                self._entries[token] = _Entry(entry.kind, entry.hint, self._fernet.encrypt(value.encode("utf-8")), origin=norm_origin)
                self._ids[value] = token
                self._version += 1
            else:
                self.tokenize(value, kind=entry.kind, hint=entry.hint, origin=norm_origin)

    def __len__(self) -> int:
        return len(self._entries)
