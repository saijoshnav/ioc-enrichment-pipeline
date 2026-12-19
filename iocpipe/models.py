"""Core data model and indicator normalization."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class IOCType(str, Enum):
    IPV4 = "ipv4"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


_HASH_RE = {
    IOCType.MD5: re.compile(r"^[a-fA-F0-9]{32}$"),
    IOCType.SHA1: re.compile(r"^[a-fA-F0-9]{40}$"),
    IOCType.SHA256: re.compile(r"^[a-fA-F0-9]{64}$"),
}
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_URL_RE = re.compile(r"^(?:https?|ftp)://", re.IGNORECASE)


def refang(value: str) -> str:
    """Undo common defanging: hxxp, [.], (.), [:], {dot}."""
    v = value.strip()
    v = re.sub(r"^hxxp", "http", v, flags=re.IGNORECASE)
    v = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}", ".", v, flags=re.IGNORECASE)
    v = v.replace("[:]", ":").replace("[://]", "://")
    return v


def classify(value: str) -> IOCType | None:
    """Return the IOC type of a refanged value, or None if unrecognized."""
    v = value.strip()
    if _URL_RE.match(v):
        return IOCType.URL
    for t, rx in _HASH_RE.items():
        if rx.match(v):
            return t
    try:
        ip = ipaddress.ip_address(v)
        return IOCType.IPV4 if ip.version == 4 else None
    except ValueError:
        pass
    if _DOMAIN_RE.match(v.lower()):
        return IOCType.DOMAIN
    return None


_TEST_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def is_routable_ip(value: str) -> bool:
    """False for private, loopback, reserved and other non-actionable addresses.

    RFC 5737 documentation ranges are dropped too, unless IOCPIPE_ALLOW_TEST_NETS=1
    (used by the test suite so fixtures never name a real host).
    """
    ip = ipaddress.ip_address(value)
    if os.getenv("IOCPIPE_ALLOW_TEST_NETS") == "1" and any(ip in n for n in _TEST_NETS):
        return True
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_link_local
        or ip.is_unspecified
    )


def normalize_url(url: str) -> str:
    """Lowercase the scheme and host (case-insensitive), keep path and query as-is."""
    m = re.match(r"^([a-z][a-z0-9+.-]*)://([^/?#]*)(.*)$", url, re.IGNORECASE)
    if not m:
        return url
    scheme, netloc, rest = m.groups()
    userinfo, _, hostport = netloc.rpartition("@")
    host = (userinfo + "@" if userinfo else "") + hostport.lower().rstrip(".")
    return f"{scheme.lower()}://{host}{rest}"


def normalize(value: str, ioc_type: IOCType) -> str:
    if ioc_type in (IOCType.DOMAIN, IOCType.MD5, IOCType.SHA1, IOCType.SHA256):
        return value.lower().rstrip(".")
    if ioc_type is IOCType.URL:
        return normalize_url(value)
    return value


@dataclass
class Sighting:
    source: str
    first_seen: datetime | None = None
    confidence: int = 50  # 0-100, as reported or assumed for the source
    tags: list[str] = field(default_factory=list)
    reference: str | None = None


@dataclass
class IOC:
    value: str
    type: IOCType
    sightings: list[Sighting] = field(default_factory=list)
    enrichment: dict = field(default_factory=dict)
    score: int = 0

    @property
    def sources(self) -> list[str]:
        return sorted({s.source for s in self.sightings})

    @property
    def tags(self) -> list[str]:
        return sorted({t.lower() for s in self.sightings for t in s.tags if t})

    @property
    def first_seen(self) -> datetime | None:
        dates = [s.first_seen for s in self.sightings if s.first_seen]
        return min(dates) if dates else None

    @classmethod
    def from_raw(cls, raw: str, sighting: Sighting) -> IOC | None:
        """Refang, classify and normalize a raw string. None if not a usable IOC."""
        v = refang(raw)
        if not v.lower().startswith(("http", "ftp")):
            v = v.rstrip(".")
        t = classify(v)
        if t is None:
            return None
        if t is IOCType.IPV4 and not is_routable_ip(v):
            return None
        return cls(value=normalize(v, t), type=t, sightings=[sighting])


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
