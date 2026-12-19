"""VirusTotal v3: detection stats, plus ASN/country for IPs and registrar for domains."""

from __future__ import annotations

import base64
import os

from ..models import IOC, IOCType
from .base import Enricher

API = "https://www.virustotal.com/api/v3"


class VirusTotalEnricher(Enricher):
    name = "virustotal"
    supports = {IOCType.IPV4, IOCType.DOMAIN, IOCType.URL, IOCType.MD5, IOCType.SHA1, IOCType.SHA256}
    min_interval = 15.0  # public API: 4 requests/minute

    def _path(self, ioc: IOC) -> str:
        if ioc.type is IOCType.IPV4:
            return f"ip_addresses/{ioc.value}"
        if ioc.type is IOCType.DOMAIN:
            return f"domains/{ioc.value}"
        if ioc.type is IOCType.URL:
            uid = base64.urlsafe_b64encode(ioc.value.encode()).decode().strip("=")
            return f"urls/{uid}"
        return f"files/{ioc.value}"

    def lookup(self, ioc: IOC) -> dict | None:
        key = self.config.get("api_key") or os.getenv("VT_API_KEY")
        if not key:
            raise RuntimeError("VT_API_KEY is not set")
        resp = self.session.get(f"{API}/{self._path(ioc)}", headers={"x-apikey": key}, timeout=30)
        if resp.status_code == 404:
            return {"found": False}
        resp.raise_for_status()
        return self.parse(resp.json())

    @staticmethod
    def parse(data: dict) -> dict:
        a = data.get("data", {}).get("attributes", {})
        stats = a.get("last_analysis_stats", {})
        out = {
            "found": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": a.get("reputation"),
        }
        for k in (
            "asn",
            "as_owner",
            "country",
            "registrar",
            "creation_date",
            "meaningful_name",
            "type_description",
            "popular_threat_classification",
        ):
            if k in a:
                out[k] = a[k]
        return out
