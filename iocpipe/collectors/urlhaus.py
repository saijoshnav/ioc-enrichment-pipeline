"""abuse.ch URLhaus: recent malware distribution URLs (requires a free Auth-Key)."""

from __future__ import annotations

import os
from datetime import datetime, timezone

from ..models import IOC, Sighting
from .base import Collector

API = "https://urlhaus-api.abuse.ch/v1/urls/recent/"


def _parse_date(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.strptime(s.replace(" UTC", ""), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class URLhausCollector(Collector):
    name = "urlhaus"

    def fetch(self) -> dict:
        key = self.config.get("api_key") or os.getenv("ABUSECH_AUTH_KEY", "")
        limit = int(self.config.get("limit", 500))
        return self._request("GET", f"{API}limit/{limit}/", headers={"Auth-Key": key}).json()

    def parse(self, data: dict) -> list[IOC]:
        out: list[IOC] = []
        for row in data.get("urls", []):
            tags = list(row.get("tags") or [])
            if row.get("threat"):
                tags.append(row["threat"])
            s = Sighting(
                source=self.name,
                first_seen=_parse_date(row.get("date_added")),
                confidence=80 if row.get("url_status") == "online" else 60,
                tags=tags,
                reference=row.get("urlhaus_reference"),
            )
            ioc = IOC.from_raw(row.get("url", ""), s)
            if ioc:
                out.append(ioc)
        return out

    def collect(self) -> list[IOC]:
        return self.parse(self.fetch())
