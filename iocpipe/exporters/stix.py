"""STIX 2.1 bundle of Indicator objects, ready for a TAXII server, MISP or OpenCTI."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone

from ..models import IOC, IOCType

# Fixed namespace so the same IOC always gets the same STIX id across runs
_NS = uuid.UUID("6f2b8b8e-6b3a-4c39-9a51-7b0a3c2c6e10")


def _pattern(ioc: IOC) -> str:
    v = ioc.value.replace("\\", "\\\\").replace("'", "\\'")
    return {
        IOCType.IPV4: f"[ipv4-addr:value = '{v}']",
        IOCType.DOMAIN: f"[domain-name:value = '{v}']",
        IOCType.URL: f"[url:value = '{v}']",
        IOCType.MD5: f"[file:hashes.MD5 = '{v}']",
        IOCType.SHA1: f"[file:hashes.'SHA-1' = '{v}']",
        IOCType.SHA256: f"[file:hashes.'SHA-256' = '{v}']",
    }[ioc.type]


def _ts(dt: datetime | None) -> str:
    dt = dt or datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def indicator(ioc: IOC, now: datetime | None = None) -> dict:
    now_s = _ts(now)
    obj = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid5(_NS, f'{ioc.type.value}:{ioc.value}')}",
        "created": now_s,
        "modified": now_s,
        "name": f"{ioc.type.value}: {ioc.value}",
        "pattern": _pattern(ioc),
        "pattern_type": "stix",
        "valid_from": _ts(ioc.first_seen or now),
        "indicator_types": ["malicious-activity"],
        "confidence": ioc.score,
    }
    # STIX 2.1 forbids empty lists, and every external reference needs url, external_id or description
    if ioc.tags:
        obj["labels"] = ioc.tags
    refs, seen = [], set()
    for s in ioc.sightings:
        key = (s.source, s.reference)
        if key in seen:
            continue
        seen.add(key)
        ref = {"source_name": s.source}
        if s.reference and re.match(r"^https?://", s.reference, re.IGNORECASE):
            ref["url"] = s.reference
        elif s.reference:  # e.g. a local report file name: not a URI, so describe it instead
            ref["description"] = f"Reported by {s.source} (source: {s.reference})"
        else:
            ref["description"] = f"Reported by {s.source}"
        refs.append(ref)
    if refs:
        obj["external_references"] = refs
    if ioc.enrichment:
        obj["x_iocpipe_enrichment"] = ioc.enrichment
    return obj


def to_stix_bundle(iocs: list[IOC], now: datetime | None = None) -> str:
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": [indicator(i, now) for i in iocs],
    }
    return json.dumps(bundle, indent=2, default=str)
