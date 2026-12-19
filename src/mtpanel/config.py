"""Panel configuration: ``/etc/mtpanel/mtpanel.toml`` (design §1, §11.1).

The file holds only non-secret values. Secrets (bot tokens, SMTP password, API auth headers, SSH
keys) are AES-GCM encrypted in the DB (design §11.5). The admin IP allowlist lives *only* in this
file (design §11.1), never in the DB.
"""

from __future__ import annotations

import os
import re
import tomllib
import unicodedata
from ipaddress import IPv4Address, IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Annotated, Final, Literal, Self
from urllib.parse import urlsplit

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

DEFAULT_CONFIG_PATH = Path("/etc/mtpanel/mtpanel.toml")
CONFIG_ENV = "MTPANEL_CONFIG"

IPNetwork = IPv4Network | IPv6Network


def _to_network(value: object) -> object:
    """Accept a bare IP (``203.0.113.5``) as a single-host network."""
    if isinstance(value, str):
        return ip_network(value.strip(), strict=False)
    return value


Network = Annotated[IPNetwork, BeforeValidator(_to_network)]


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Paths(_Section):
    state_dir: Path = Path("/var/lib/mtpanel")
    run_dir: Path = Path("/run/mtpanel")
    web_socket: Path = Path("/run/mtpanel-web/web.sock")
    ingest_dir: Path = Path("/var/lib/mtpanel-ingest")
    upload_dir: Path = Path("/var/lib/mtpanel-upload")

    @property
    def db_path(self) -> Path:
        return self.state_dir / "mtpanel.db"

    @property
    def backups_dir(self) -> Path:
        return self.state_dir / "backups"

    @property
    def releases_dir(self) -> Path:
        return self.state_dir / "releases"

    @property
    def proofs_dir(self) -> Path:
        return self.state_dir / "proofs"

    @property
    def worker_lock(self) -> Path:
        return self.run_dir / "worker.lock"


class Access(_Section):
    """Who may reach the admin UI at all (design §11.1)."""

    allowed_admin_ips: list[Network] = Field(default_factory=list)
    # Number of trusted reverse-proxy hops. Caddy rewrites X-Forwarded-For to the TCP peer,
    # so exactly one value is expected; anything else is rejected (400).
    xff_values_expected: int = 1


AWG_SUBNETS_MAX = 16
_PRIVATE_RANGES = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
)


def _check_private_subnet(net: IPv4Network) -> None:
    """A tunnel subnet: RFC 1918 only, prefix /8../32."""
    if net.prefixlen < 8:
        raise ValueError(f"{net}: prefix must be /8 or longer")
    if not any(net.subnet_of(private) for private in _PRIVATE_RANGES):
        raise ValueError(f"{net}: only private RFC 1918 ranges are allowed")


class Net(_Section):
    awg_subnet: IPv4Network = IPv4Network("10.66.0.0/24")
    # Extra tunnel subnets: the control host is a client of each node's own tunnel, so node
    # addresses need not share one hub subnet. ``awg_subnet`` is always part of the allowed set.
    awg_subnets: list[IPv4Network] = Field(default_factory=list)
    hub_awg_ip: IPv4Address = IPv4Address("10.66.0.1")
    probe_awg_ip: IPv4Address = IPv4Address("10.66.0.200")
    ingest_port: int = Field(default=8081, ge=1, le=65535)

    @field_validator("awg_subnets")
    @classmethod
    def _extra_subnets(cls, value: list[IPv4Network]) -> list[IPv4Network]:
        if len(value) > AWG_SUBNETS_MAX:
            raise ValueError(f"at most {AWG_SUBNETS_MAX} entries are allowed")
        for net in value:
            _check_private_subnet(net)
        return value

    @property
    def allowed_subnets(self) -> tuple[IPv4Network, ...]:
        """``awg_subnet`` plus ``awg_subnets``, de-duplicated, in order."""
        return tuple(dict.fromkeys((self.awg_subnet, *self.awg_subnets)))

    @model_validator(mode="after")
    def _hub_in_subnet(self) -> Self:
        for name in ("hub_awg_ip", "probe_awg_ip"):
            if getattr(self, name) not in self.awg_subnet:
                raise ValueError(f"{name} must be inside awg_subnet {self.awg_subnet}")
        return self


class SessionPolicy(_Section):
    idle_timeout_s: int = 8 * 3600
    absolute_timeout_s: int = 72 * 3600
    min_password_len: int = 12
    ip_fail_limit: int = 5
    ip_fail_window_s: int = 15 * 60
    ip_block_s: int = 15 * 60
    account_fail_limit: int = 20
    account_fail_window_s: int = 3600
    account_block_s: int = 3600
    login_rate_per_min: int = 30


class Telegram(_Section):
    """Admin bot. The bot token itself is stored encrypted in the DB."""

    #: Bootstrap list of admin Telegram ids. The panel can override it (``telegram.admin_user_ids``
    #: setting, edited on the "Каналы уведомлений" screen); the effective list is the DB value when
    #: set, else this one.
    admin_user_ids: list[int] = Field(default_factory=list)
    admin_chat_id: int | None = None
    #: Optional https URL of the web trial form; the user side of the bot points unknown e-mail
    #: addresses to it (the bot never creates users itself before the cutover).
    trial_url: str | None = None

    @field_validator("trial_url")
    @classmethod
    def _trial_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        parts = urlsplit(text)
        if (
            not text
            or len(text) > 200
            or parts.scheme != "https"
            or not parts.hostname
            or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text)
            or parts.username is not None
            or parts.password is not None
        ):
            raise ValueError("trial_url must be a plain https URL (at most 200 characters)")
        return text


_PLAIN_ADDRESS_RE: Final = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
)


def _has_control(value: str) -> bool:
    """CR, LF, any other control character or a Unicode line/paragraph separator."""
    return any(unicodedata.category(ch) in {"Cc", "Zl", "Zp"} for ch in value)


class Smtp(_Section):
    """Outgoing mail. The SMTP password is stored encrypted in the DB."""

    host: str | None = None
    port: int = 587
    starttls: bool = True
    user: str | None = None
    from_addr: str | None = None
    #: Optional ``Reply-To`` of every message: one plain ``local@domain`` address.
    reply_to: str | None = None
    #: Optional display name of ``From`` (1..64 characters, no control characters).
    from_name: str | None = None
    admin_to: list[str] = Field(default_factory=list)

    @field_validator("reply_to")
    @classmethod
    def _reply_to(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if _has_control(value):
            raise ValueError("reply_to must not contain line breaks or control characters")
        if _PLAIN_ADDRESS_RE.fullmatch(value) is None or ".." in value:
            raise ValueError("reply_to must be one plain e-mail address (local@domain)")
        return value

    @field_validator("from_name")
    @classmethod
    def _from_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if _has_control(value):
            raise ValueError("from_name must not contain line breaks or control characters")
        if not 1 <= len(value) <= 64 or value != value.strip():
            raise ValueError("from_name must be 1 to 64 characters without surrounding spaces")
        return value


class Backup(_Section):
    age_recipients: list[str] = Field(default_factory=list)  # age public keys
    gcs_bucket: str | None = None
    keep_local_days: int = 14  # owner decision: 14 days locally
    hourly_keep: int = 48


class Trial(_Section):
    """Free trial access through the panel (T16): the narrow listener, limits and lifecycle.

    ``enabled`` is off by default: the operator turns it on in the cutover night, after the old
    ``telemt-trial`` service is stopped. The trial API is a separate process (``mtpanel trial
    serve``) that answers only on ``listen`` and only to the TCP peers in ``allowed_sources``
    (``X-Forwarded-For`` is ignored).
    """

    enabled: bool = False
    #: ``host:port`` of the narrow listener (this host's address on the tunnel to the front).
    listen: str = "10.99.0.1:7712"
    #: Who may talk to the listener: CIDRs matched against the TCP peer (the front's tunnel IP).
    allowed_sources: list[Network] = Field(default_factory=lambda: [ip_network("10.99.0.222/32")])
    length_hours: int = Field(default=24, ge=1, le=24 * 31)
    code_ttl_s: int = Field(default=900, ge=60, le=86400)
    code_attempts: int = Field(default=5, ge=1, le=20)
    resend_cooldown_s: int = Field(default=60, ge=0, le=3600)
    codes_per_email_hour: int = Field(default=3, ge=1, le=100)
    codes_global_hour: int = Field(default=30, ge=1, le=10000)
    trials_per_day: int = Field(default=50, ge=1, le=10000)
    #: Days after the expiry when an unpaid trial user is deleted together with the e-mail.
    delete_after_days: int = Field(default=7, ge=1, le=3650)
    #: One disposable (temporary mailbox) domain per line, ``#`` starts a comment.
    disposable_domains_file: Path = Path("/etc/mtpanel/disposable_domains.txt")
    #: ``code`` of the system plan trial users get (created on first use if missing).
    plan_code: str = Field(default="trial", pattern=r"^[A-Za-z0-9_.-]{1,64}$")

    @field_validator("listen")
    @classmethod
    def _listen(cls, value: str) -> str:
        host, sep, port = value.strip().rpartition(":")
        if not sep or not host or not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ValueError("listen must be host:port")
        if any(ch.isspace() for ch in host) or host.startswith("[") != host.endswith("]"):
            raise ValueError("listen must be host:port")
        return f"{host}:{int(port)}"

    @field_validator("allowed_sources")
    @classmethod
    def _sources(cls, value: list[IPNetwork]) -> list[IPNetwork]:
        for net in value:
            if net.prefixlen == 0:
                raise ValueError(f"allowed_sources must not contain a default route: {net}")
        return value

    @property
    def listen_host(self) -> str:
        return self.listen.rpartition(":")[0].strip("[]")

    @property
    def listen_port(self) -> int:
        return int(self.listen.rpartition(":")[2])


#: A path prefix: one to four ``/segment`` parts of unreserved characters, no dot-only segment.
_PATH_PREFIX_RE: Final = re.compile(r"(?:/(?!\.{1,2}(?:/|$))[A-Za-z0-9._~-]{1,64}){1,4}")


class Settings(_Section):
    env: Literal["prod", "staging", "dev"] = "prod"
    base_url: str = "https://panel.example.com"
    paths: Paths = Field(default_factory=Paths)
    access: Access = Field(default_factory=Access)
    net: Net = Field(default_factory=Net)
    sessions: SessionPolicy = Field(default_factory=SessionPolicy)
    telegram: Telegram = Field(default_factory=Telegram)
    smtp: Smtp = Field(default_factory=Smtp)
    backup: Backup = Field(default_factory=Backup)
    trial: Trial = Field(default_factory=Trial)

    @model_validator(mode="after")
    def _prod_rules(self) -> Self:
        if self.env == "prod":
            if not self.base_url.startswith("https://"):
                raise ValueError("base_url must be https:// when env = 'prod'")
            if not self.access.allowed_admin_ips:
                raise ValueError("access.allowed_admin_ips must not be empty when env = 'prod'")
        parts = urlsplit(self.base_url)
        if parts.query or parts.fragment or parts.username or parts.password:
            raise ValueError("base_url must not have a query, a fragment or credentials")
        prefix = parts.path.rstrip("/")
        if prefix and not _PATH_PREFIX_RE.fullmatch(prefix):
            raise ValueError(
                "base_url path (the prefix) must be 1-4 segments of letters, digits and . _ ~ -"
            )
        for net in self.access.allowed_admin_ips:
            if net.prefixlen == 0:
                raise ValueError(f"allowed_admin_ips must not contain a default route: {net}")
            if self.env == "prod" and net.num_addresses > 256:
                raise ValueError(f"allowed_admin_ips entry too broad for prod: {net}")
        return self

    @property
    def base_origin(self) -> str:
        return self.base_url.rstrip("/")

    @property
    def path_prefix(self) -> str:
        """The path part of ``base_url`` without a trailing slash (``""`` for a host of its own).

        ``https://manage.example/x7k2`` serves the panel under ``/x7k2`` (``mtpanel.web.prefix``).
        """
        return urlsplit(self.base_url).path.rstrip("/")

    @property
    def secure_cookies(self) -> bool:
        return self.base_url.startswith("https://")


def load_settings(path: Path | str | None = None) -> Settings:
    """Load settings from ``path`` / ``$MTPANEL_CONFIG`` / the default location."""
    cfg_path = Path(path) if path else Path(os.environ.get(CONFIG_ENV, DEFAULT_CONFIG_PATH))
    with cfg_path.open("rb") as fh:
        raw = tomllib.load(fh)
    return Settings.model_validate(raw)
