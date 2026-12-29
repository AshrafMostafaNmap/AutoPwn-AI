"""Evidence and recorded HTTP bodies: files named by their own SHA-256 (M6).

A name that no longer matches the content shows that the file was changed. The same content is
stored once.
"""
from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from ..domain import sha256_bytes

_SHA = re.compile(r"^[0-9a-f]{64}$")


class Tampered(Exception):
    """The file's content does not match its name."""


class FileStore:
    def __init__(self, root: Path):
        self.root = root

    def path(self, sha: str) -> Path:
        if not _SHA.match(sha):
            raise ValueError("not a SHA-256")
        return self.root / sha[:2] / sha

    def put(self, data: bytes) -> str:
        sha = sha256_bytes(data)
        path = self.path(sha)
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".part-")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.chmod(temporary, 0o440)
                os.replace(temporary, path)
            except BaseException:
                os.unlink(temporary)
                raise
        return sha

    def read(self, sha: str) -> bytes:
        """Raises Tampered when the content changed, FileNotFoundError when it is gone."""
        data = self.path(sha).read_bytes()
        if sha256_bytes(data) != sha:
            raise Tampered(sha)
        return data
