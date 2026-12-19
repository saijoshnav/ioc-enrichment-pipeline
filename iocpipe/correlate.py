"""Deduplicate across feeds, link related indicators and score them."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import urlparse

from .models import IOC, IOCType

# Tags that raise priority for a tech / cloud / AI-lab threat model
HIGH_PRIORITY_TAGS = {
    "apt",
    "c2",
    "botnet_cc",
    "cobaltstrike",
    "cobalt strike",
    "sliver",
    "brute ratel",
    "stealer",
    "infostealer",
    "lumma",
    "redline",
    "vidar",
    "raccoon",
    "ransomware",
    "supply-chain",
    "npm",
    "pypi",
    "credential",
    "phishing",
    "aitm",
    "evilginx",
}


def merge(iocs: list[IOC]) -> list[IOC]:
    """Collapse duplicates (same type+value) into one IOC holding every sighting."""
    merged: dict[tuple[IOCType, str], IOC] = {}
    for ioc in iocs:
        key = (ioc.type, ioc.value)
        if key in merged:
            merged[key].sightings.extend(ioc.sightings)
        else:
            merged[key] = IOC(
                value=ioc.value, type=ioc.type, sightings=list(ioc.sightings), enrichment=dict(ioc.enrichment)
            )
    return list(merged.values())


def link_related(iocs: list[IOC]) -> dict[str, list[str]]:
    """Map each domain to the URLs observed on it, so a URL hit pivots to its host."""
    by_host: dict[str, list[str]] = defaultdict(list)
    for ioc in iocs:
        if ioc.type is IOCType.URL:
            host = (urlparse(ioc.value).hostname or "").lower()
            if host:
                by_host[host].append(ioc.value)
    for ioc in iocs:
        if ioc.type in (IOCType.DOMAIN, IOCType.IPV4) and ioc.value in by_host:
            ioc.enrichment["related_urls"] = sorted(by_host[ioc.value])
    return by_host


def score(ioc: IOC, now: datetime | None = None) -> int:
    """0-100 priority score.

    - base: highest source confidence
    - corroboration: +10 per additional independent source (max +20)
    - relevance: +10 if any tag matches the threat model
    - enrichment: +15 if VirusTotal has 5+ malicious verdicts, -20 if 0 of 20+ engines
    - decay: -1 per day since first seen, max -30 (indicators go stale)
    """
    now = now or datetime.now(timezone.utc)
    s = max((x.confidence for x in ioc.sightings), default=0)
    s += min(10 * (len(ioc.sources) - 1), 20)
    if any(t in HIGH_PRIORITY_TAGS for t in ioc.tags):
        s += 10
    vt = ioc.enrichment.get("virustotal") or {}
    if vt:
        mal = vt.get("malicious", 0)
        total = sum(vt.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected"))
        if mal >= 5:
            s += 15
        elif mal == 0 and total >= 20:
            s -= 20
    if ioc.first_seen:
        s -= min(max((now - ioc.first_seen).days, 0), 30)
    return max(0, min(100, s))


def run(iocs: list[IOC], now: datetime | None = None) -> list[IOC]:
    merged = merge(iocs)
    link_related(merged)
    for ioc in merged:
        ioc.score = score(ioc, now)
    return sorted(merged, key=lambda i: (-i.score, i.type.value, i.value))
