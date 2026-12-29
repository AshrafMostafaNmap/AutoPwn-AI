"""All settings, read from the environment once (AUTOPWN_*). There is no config file."""
from __future__ import annotations

import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

PREFIX = "AUTOPWN_"
MIN_SECRET = 32


def redacted(url: str) -> str:
    """A connection URL with its password replaced by ***, safe to log."""
    try:
        parts = urlsplit(url)
        password, port = parts.password, parts.port
    except ValueError:
        return "***"
    if password is None:
        return url
    host = parts.hostname or ""
    host = f"[{host}]" if ":" in host else host
    netloc = f"{parts.username or ''}:***@{host}" + (f":{port}" if port else "")
    return urlunsplit(parts._replace(netloc=netloc))


@dataclass(frozen=True)
class Settings:
    data_dir: Path = Path("/data")
    llm_dir: str = ""                                   # split volume override for llm.json; "" = data_dir
    vaults_dir: str = ""                                # split volume override for vaults/; "" = data_dir/vaults
    tls_dir: str = ""                                   # split volume override for tls.crt/key; "" = data_dir
    proxy_conf_dir: str = ""                            # split volume override for mitmproxy/; "" = data_dir/mitmproxy
    evidence_dir: str = ""                              # split volume override for evidence store; "" = data_dir
    database_url: str = field(default="", repr=False)   # "" = SQLite in data_dir (tests and development)
    redis_url: str = field(default="", repr=False)
    secret: str = field(default="", repr=False)         # signs tokens; "" = kept in data_dir/secret.key
    vault_key: str = field(default="", repr=False)      # encrypts session vaults; "" = falls back to signing_secret()
    host: str = "0.0.0.0"
    port: int = 8443
    tls_cert: str = ""                                  # "" = self-signed, made on first start
    tls_key: str = ""
    tls_sans: str = ""                                  # comma-separated extra IP/DNS SANs for self-signed TLS cert
    web_dir: str = ""                                   # built dashboard served at "/"; "" = API only
    access_ttl: int = 600
    refresh_ttl: int = 12 * 3600
    idle_timeout: int = 900
    lockout_attempts: int = 5
    lockout_minutes: int = 15
    login_per_minute: int = 20                          # per IP
    timeouts: str = ""                                  # "nuclei=3600,nmap=600"
    nmap_privileged: bool = False                       # nmap has CAP_NET_RAW (the worker image)
    gmp_socket: str = ""                                # gvmd's socket; "" = OpenVAS is not used
    gmp_user: str = "admin"
    gmp_password: str = field(default="", repr=False)
    proxy_url: str = ""                                 # http://proxy:8080; "" = direct single-hop in unit tests
    proxy_port: int = 8080                              # listen port for the mitmproxy addon container
    browser_ws_url: str = ""                            # ws://browser:3000; "" = browser server not configured
    browser_max_concurrent: int = 2                     # server-wide active browser session cap (G65)
    mcp_port: int = 8444                                # HTTPS port for the MCP Streamable HTTP server (Tier D)
    mcp_enabled: bool = True                            # launch MCP alongside agent worker in launcher
    cookie_secure: bool = True                          # Secure flag on refresh cookie (0 only for local HTTP dev)
    mcp_allowed_hosts: str = ""                         # comma-separated allowed Host headers for MCP DNS-rebinding check
    mcp_auth_per_minute: int = 30                       # failed PAT auth attempts per IP per minute

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if env is None else env
        values: dict[str, object] = {}
        for f in fields(cls):
            raw = env.get(PREFIX + f.name.upper(), "")
            if raw == "":
                continue
            if isinstance(f.default, bool):
                values[f.name] = raw.lower() in ("1", "true", "yes")
            elif isinstance(f.default, int):
                try:
                    values[f.name] = int(raw)
                except ValueError:
                    raise ValueError(f"{PREFIX}{f.name.upper()} must be a whole number") from None
            else:
                values[f.name] = Path(raw) if isinstance(f.default, Path) else raw
        return cls(**values)  # type: ignore[arg-type]

    @property
    def database(self) -> str | Path:
        return self.database_url or self.data_dir / "autopwn.db"

    @property
    def vulndb(self) -> Path:
        return self.data_dir / "vulndb.sqlite"

    @property
    def llm_config(self) -> Path:
        return (Path(self.llm_dir) if self.llm_dir else self.data_dir) / "llm.json"

    @property
    def vaults_dir_path(self) -> Path:
        return Path(self.vaults_dir) if self.vaults_dir else (self.data_dir / "vaults")

    @property
    def tls_dir_path(self) -> Path:
        return Path(self.tls_dir) if self.tls_dir else self.data_dir

    @property
    def proxy_conf_dir_path(self) -> Path:
        return Path(self.proxy_conf_dir) if self.proxy_conf_dir else (self.data_dir / "mitmproxy")

    @property
    def evidence_dir_path(self) -> Path:
        return Path(self.evidence_dir) if self.evidence_dir else (self.data_dir / "evidence")

    @property
    def skills_dir(self) -> Path:
        return self.data_dir / "skills"

    def signing_secret(self) -> str:
        """The signing key: from the environment, or made once and kept readable by the owner only."""
        value = self.secret or self._secret_file()
        if len(value) < MIN_SECRET:
            raise ValueError(f"{PREFIX}SECRET must be at least {MIN_SECRET} characters")
        return value

    def vault_secret(self) -> str:
        """Dedicated vault encryption key when configured, else falls back to signing_secret()."""
        if self.vault_key:
            if len(self.vault_key) < MIN_SECRET:
                raise ValueError(f"{PREFIX}VAULT_KEY must be at least {MIN_SECRET} characters")
            return self.vault_key
        return self.signing_secret()

    def _secret_file(self) -> str:
        path = self.data_dir / "secret.key"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return path.read_text(encoding="utf-8").strip()
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            value = secrets.token_urlsafe(48)
            fh.write(value)
        return value
