"""Encrypted per-session Vault persistence shared across proxy, browser, and agent (T12.4, N5).

Each session's vault is encrypted at rest under `<data_dir>/vaults/<session_id>.enc` (mode 0600)
with a per-session Fernet key derived via HKDF-SHA256 from `Settings.vault_secret()` and the
session ID. Neither secret values nor manifest hints ever hit disk in plaintext.
"""
from __future__ import annotations

import base64
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..domain.vault import Vault
from .locks import distributed_lock, local_lock

_SESSION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_SALT = b"autopwn-session-vault-v1"
_LOCK_TTL_MS = 10_000


def _load_unlocked(path: Path, key: bytes) -> Vault:
    if not path.is_file():
        return Vault(key=key)
    try:
        payload = Fernet(key).decrypt(path.read_bytes())
        rows = json.loads(payload.decode("utf-8"))
        if not isinstance(rows, list):
            raise ValueError("corrupt vault payload")
        return Vault.from_dump(key, rows)
    except (InvalidToken, ValueError, KeyError, json.JSONDecodeError) as e:
        raise ValueError(f"cannot decrypt session vault: {e}") from None


def _validate_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not _SESSION_ID.match(session_id):
        raise ValueError("invalid session id for vault store")
    return session_id


def _fsync_dir(directory: Path) -> None:
    if os.name != "posix":
        return
    try:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _vault_signature(vault: Vault) -> dict[str, tuple[str, str, str]]:
    return {t: (e.kind, e.hint, e.origin) for t, e in vault._entries.items()}


def _file_stat_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
        return (st.st_ino, st.st_size, st.st_mtime_ns)
    except FileNotFoundError:
        return None


def derive_session_key(secret: str, session_id: str) -> bytes:
    """Derive a deterministic Fernet key scoped strictly to (server secret, session_id)."""
    _validate_session_id(session_id)
    if not secret:
        raise ValueError("signing secret is required")
    raw = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_SALT,
        info=session_id.encode("utf-8"),
    ).derive(secret.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)


class VaultStore:
    """Atomic, 0600-protected, per-session encrypted vault store on the shared data volume."""

    def __init__(self, data_dir: Path, secret: str, *, root_dir: Path | None = None, redis: Any | None = None):
        self.root = Path(root_dir) if root_dir is not None else (Path(data_dir) / "vaults")
        self._secret = secret
        self._redis = redis
        self._revisions: dict[str, tuple[int, int, int]] = {}

    @classmethod
    def from_settings(cls, settings: object, *, redis: Any | None = None) -> VaultStore:
        return cls(
            settings.data_dir,  # type: ignore[attr-defined]
            settings.vault_secret(),  # type: ignore[attr-defined]
            root_dir=settings.vaults_dir_path,  # type: ignore[attr-defined]
            redis=redis,
        )

    @classmethod
    def from_core(cls, core: Any) -> VaultStore:
        return cls.from_settings(core.settings, redis=getattr(core, "redis", None))

    def path_for(self, session_id: str) -> Path:
        sid = _validate_session_id(session_id)
        return self.root / f"{sid}.enc"

    def _lock_key(self, session_id: str) -> str:
        sid = _validate_session_id(session_id)
        return f"autopwn:lock:vault:{sid}"

    def load(self, session_id: str) -> Vault:
        key = derive_session_key(self._secret, session_id)
        path = self.path_for(session_id)
        if not path.is_file():
            self._revisions.pop(session_id, None)
            return Vault(key=key)
        with local_lock(self._lock_key(session_id)):
            with distributed_lock(self._redis, self._lock_key(session_id), ttl_ms=_LOCK_TTL_MS):
                vault = _load_unlocked(path, key)
                sig = _file_stat_sig(path)
                if sig is not None:
                    self._revisions[session_id] = sig
                return vault

    def save(self, session_id: str, vault: Vault) -> Vault:
        key = derive_session_key(self._secret, session_id)
        path = self.path_for(session_id)
        self.root.mkdir(parents=True, exist_ok=True)
        lock_key = self._lock_key(session_id)
        with local_lock(lock_key):
            with distributed_lock(self._redis, lock_key, ttl_ms=_LOCK_TTL_MS):
                merged = Vault(key=key)
                existing_sig: dict[str, tuple[str, str, str]] | None = None
                cur_stat = _file_stat_sig(path)
                if cur_stat is not None:
                    existing = _load_unlocked(path, key)
                    existing_sig = _vault_signature(existing)
                    merged.merge_from(existing)
                merged.merge_from(vault)
                if existing_sig is not None and _vault_signature(merged) == existing_sig:
                    if cur_stat is not None:
                        self._revisions[session_id] = cur_stat
                    return merged
                blob = Fernet(key).encrypt(json.dumps(merged.dump(), separators=(",", ":")).encode("utf-8"))
                self._atomic_write(path, session_id, blob)
                new_stat = _file_stat_sig(path)
                if new_stat is not None:
                    self._revisions[session_id] = new_stat
                return merged

    def delete(self, session_id: str) -> None:
        path = self.path_for(session_id)
        lock_key = self._lock_key(session_id)
        with local_lock(lock_key):
            with distributed_lock(self._redis, lock_key, ttl_ms=_LOCK_TTL_MS):
                path.unlink(missing_ok=True)
                self._revisions.pop(session_id, None)
                if self.root.is_dir():
                    _fsync_dir(self.root)

    def _atomic_write(self, path: Path, session_id: str, blob: bytes) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.root, prefix=f".{session_id}.", suffix=".tmp")
        try:
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "wb") as fh:
                fh.write(blob)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            _fsync_dir(self.root)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
