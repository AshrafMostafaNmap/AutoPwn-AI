"""Find secrets by their shape and move them to the vault before text reaches a model."""
from __future__ import annotations

import base64
import html
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from .vault import Vault

_MIN_ENCODED_LEN = 6
_MIN_SHIFTED_B64_LEN = 8
_PCT_HEX = re.compile(r"%[0-9A-F]{2}")
_CHAR_ESCAPES: dict[str, str] = {
    "/": r"(?:/|\\/|\\u002[fF])",
    "<": r"(?:<|\\u003[cC]|&lt;|&#60;|&#[xX]3[cC];)",
    ">": r"(?:>|\\u003[eE]|&gt;|&#62;|&#[xX]3[eE];)",
    "&": r"(?:&|\\u0026|&amp;|&#38;|&#[xX]26;)",
    "'": r"(?:'|\\u0027|&#x27;|&#39;|&apos;)",
    '"': r'(?:"|\\"|\\u0022|&quot;|&#34;|&#[xX]22;)',
    "=": r"(?:=|\\u003[dD])",
    "+": r"(?:\+|\\u002[bB])",
    "\\": r"(?:\\\\|\\u005[cC])",
}

# (kind, pattern); the group called "secret" is what gets replaced.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("auth", re.compile(r"(?i)authorization[\"']?\s*:\s*[\"']?(?:bearer|basic|digest|token|apikey|api-key|negotiate|[a-z0-9_-]{2,20})\s+(?P<secret>[^\s\"'][^\r\n\"']{2,})")),
    ("cookie", re.compile(r"(?i)set-cookie[\"']?\s*:\s*[\"']?[^=;\r\n]+=(?P<secret>[^;\r\n\"']{3,})")),
    ("cookie", re.compile(r"(?i)(?<![\w-])cookie[\"']?\s*:\s*[\"']?(?P<secret>[^\r\n\"']{3,})")),
    ("jwt", re.compile(r"\b(?P<secret>eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,})")),
    ("key", re.compile(r"\b(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("key", re.compile(r"(?P<secret>-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----)", re.S)),
    ("secret", re.compile(r"(?i)[?&](?:api[_-]?key|access[_-]?token|auth|token|secret|password|passwd|pwd|code|session[_-]?id)=(?P<secret>[^&#\s]{3,})")),
    ("secret", re.compile(r"(?i)(?<!«)(?:api[_-]?key|secret|token|password|passwd|pwd|session[_-]?id)[\"']?\s*[=:]\s*[\"']?(?P<secret>[^\s&;\"',}]{6,})")),
]


def _lower_pct(text: str) -> str:
    return _PCT_HEX.sub(lambda m: m.group(0).lower(), text)


def _b64_variants(raw: bytes) -> set[str]:
    out: set[str] = set()
    for encoder in (base64.b64encode, base64.urlsafe_b64encode):
        exact = encoder(raw).decode("ascii")
        out.add(exact)
        stripped = exact.rstrip("=")
        if len(stripped) >= _MIN_SHIFTED_B64_LEN:
            out.add(stripped)
        for pad in (0, 1, 2):
            enc = encoder(b"\x00" * pad + raw).decode("ascii")
            start = (4 * pad + 2) // 3
            rem = (pad + len(raw)) % 3
            end = len(enc) if rem == 0 else (len(enc) - 3 if rem == 1 else len(enc) - 2)
            core = enc[start:end]
            if len(core) >= _MIN_SHIFTED_B64_LEN:
                out.add(core)
    return out


def _escape_pattern(value: str) -> re.Pattern[str] | None:
    if len(value) < _MIN_ENCODED_LEN or not any(ch in _CHAR_ESCAPES for ch in value):
        return None
    return re.compile("".join(_CHAR_ESCAPES.get(ch, re.escape(ch)) for ch in value))


def _encoded_variants(value: str) -> set[str]:
    if len(value) < _MIN_ENCODED_LEN:
        return set()
    variants: set[str] = set()
    u1 = quote(value, safe="")
    u2 = quote(u1, safe="")
    for cand in (u1, _lower_pct(u1), u2, _lower_pct(u2)):
        if cand != value:
            variants.add(cand)
    variants.update(_b64_variants(value.encode("utf-8")))
    dumped = json.dumps(value)[1:-1]
    if dumped != value:
        variants.add(dumped)
    esc = html.escape(value, quote=True)
    if esc != value:
        variants.add(esc)
        variants.add(esc.replace("&#x27;", "&#39;"))
        variants.add(esc.replace("&#x27;", "&apos;"))
    variants.discard(value)
    return {v for v in variants if len(v) >= _MIN_ENCODED_LEN}


@dataclass
class Redactor:
    vault: Vault

    def _scrub_text(self, text: str, *, origin: str = "") -> str:
        for kind, pattern in _PATTERNS:
            def placeholder(m: re.Match[str], kind: str = kind) -> str:
                secret = m["secret"]
                if secret.startswith("«secret:") and secret.endswith("»"):
                    return m[0]
                start, end = (i - m.start() for i in m.span("secret"))
                return m[0][:start] + self.vault.tokenize(secret, kind=kind, origin=origin) + m[0][end:]
            text = pattern.sub(placeholder, text)
        tokens = self.vault._plain_tokens()
        replacements: list[tuple[str, str]] = []
        for value, token in tokens:
            entry = self.vault._entries.get(token)
            kind = entry.kind if entry is not None else token.split(".", 1)[0]
            if kind == "cookie" and len(value) < 4:
                continue
            ph = f"«secret:{token}»"
            replacements.append((value, ph))
            for variant in _encoded_variants(value):
                replacements.append((variant, ph))
        for needle, ph in sorted(replacements, key=lambda pair: len(pair[0]), reverse=True):
            text = text.replace(needle, ph)
        for value, token in tokens:
            if (esc_re := _escape_pattern(value)) is not None:
                text = esc_re.sub(f"«secret:{token}»", text)
        return text

    def scrub(self, obj: Any, *, origin: str = "") -> Any:
        """Scrub all known vaulted secrets regardless of origin, plus pattern-matched secrets."""
        if isinstance(obj, str):
            return self._scrub_text(obj, origin=origin)
        if isinstance(obj, dict):
            return {self.scrub(k, origin=origin): self.scrub(v, origin=origin) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.scrub(v, origin=origin) for v in obj]
        if isinstance(obj, tuple):
            return tuple(self.scrub(v, origin=origin) for v in obj)
        if isinstance(obj, set):
            return {self.scrub(v, origin=origin) for v in obj}
        if isinstance(obj, frozenset):
            return frozenset(self.scrub(v, origin=origin) for v in obj)
        return obj

    def scrub_obj(self, obj: Any, *, origin: str = "") -> Any:
        return self.scrub(obj, origin=origin)
