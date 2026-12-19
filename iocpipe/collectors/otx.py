"""AlienVault OTX: indicators from subscribed pulses (requires OTX_API_KEY)."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from ..models import IOC, Sighting
from .base import Collector

API = "https://otx.alienvault.com/api/v1/pulses/subscribed"
_TYPES = {"IPv4", "domain", "hostname", "URL", "FileHash-MD5", "FileHash-SHA1", "FileHash-SHA256"}


class OTXCollector(Collector):
    name = "otx"

    def fetch(self) -> list[dict]:
        key = self.config.get("api_key") or os.getenv("OTX_API_KEY")
        if not key:
            raise RuntimeError("OTX_API_KEY is not set")
        since = (datetime.now(timezone.utc) - timedelta(days=int(self.config.get("days", 1)))).isoformat()
        pulses, url, params = [], API, {"modified_since": since, "limit": 50}
        while url:
            data = self._request("GET", url, headers={"X-OTX-API-KEY": key}, params=params).json()
            pulses.extend(data.get("results", []))
            url, params = data.get("next"), None
        return pulses

    def parse(self, pulses: list[dict]) -> list[IOC]:
        out: list[IOC] = []
        for p in pulses:
            pulse_tags = list(p.get("tags") or [])
            if p.get("adversary"):
                pulse_tags.append(p["adversary"])
            for ind in p.get("indicators", []):
                if ind.get("type") not in _TYPES:
                    continue
                created = ind.get("created")
                s = Sighting(
                    source=self.name,
                    first_seen=datetime.fromisoformat(created).replace(tzinfo=timezone.utc)
                    if created
                    else None,
                    confidence=60,
                    tags=pulse_tags,
                    reference=f"https://otx.alienvault.com/pulse/{p.get('id')}",
                )
                ioc = IOC.from_raw(ind.get("indicator", ""), s)
                if ioc:
                    out.append(ioc)
        return out

    def collect(self) -> list[IOC]:
        return self.parse(self.fetch())
