"""abuse.ch ThreatFox: IOCs tagged with malware family and confidence."""

from __future__ import annotations

import os
from datetime import datetime, timezone

from ..models import IOC, Sighting
from .base import Collector

API = "https://threatfox-api.abuse.ch/api/v1/"


class ThreatFoxCollector(Collector):
    name = "threatfox"

    def fetch(self) -> dict:
        key = self.config.get("api_key") or os.getenv("ABUSECH_AUTH_KEY", "")
        days = int(self.config.get("days", 1))
        return self._request(
            "POST", API, json={"query": "get_iocs", "days": days}, headers={"Auth-Key": key}
        ).json()

    def parse(self, data: dict) -> list[IOC]:
        out: list[IOC] = []
        rows = data.get("data") or []
        if not isinstance(rows, list):
            return out
        for row in rows:
            raw = row.get("ioc", "")
            # ThreatFox reports "ip:port"; keep the address
            if row.get("ioc_type") == "ip:port" and ":" in raw:
                raw = raw.rsplit(":", 1)[0]
            first = None
            if row.get("first_seen"):
                try:
                    first = datetime.strptime(
                        row["first_seen"].replace(" UTC", ""), "%Y-%m-%d %H:%M:%S"
                    ).replace(tzinfo=timezone.utc)
                except ValueError:
                    pass
            tags = list(row.get("tags") or [])
            for k in ("malware_printable", "threat_type"):
                if row.get(k):
                    tags.append(row[k])
            s = Sighting(
                source=self.name,
                first_seen=first,
                confidence=int(row.get("confidence_level") or 50),
                tags=tags,
                reference=f"https://threatfox.abuse.ch/ioc/{row['id']}/" if row.get("id") else None,
            )
            ioc = IOC.from_raw(raw, s)
            if ioc:
                out.append(ioc)
        return out

    def collect(self) -> list[IOC]:
        return self.parse(self.fetch())
