"""crt.sh certificate transparency: pivot from a domain to sibling hostnames and issuers.

Newly issued certs and many sibling subdomains on a fresh domain are common signals
of phishing or C2 infrastructure being stood up.
"""

from __future__ import annotations

from datetime import datetime, timezone

from ..models import IOC, IOCType
from .base import Enricher

API = "https://crt.sh/"


class CrtShEnricher(Enricher):
    name = "crtsh"
    supports = {IOCType.DOMAIN}
    min_interval = 2.0

    def lookup(self, ioc: IOC) -> dict | None:
        resp = self.session.get(API, params={"q": f"%.{ioc.value}", "output": "json"}, timeout=60)
        resp.raise_for_status()
        return self.parse(resp.json(), ioc.value)

    @staticmethod
    def parse(rows: list[dict], domain: str) -> dict:
        names: set[str] = set()
        issuers: set[str] = set()
        dates: list[str] = []
        for r in rows:
            for n in (r.get("name_value") or "").split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n and n != domain and n.endswith(domain):
                    names.add(n)
            if r.get("issuer_name"):
                issuers.add(r["issuer_name"])
            if r.get("not_before"):
                dates.append(r["not_before"])
        first = min(dates) if dates else None
        return {
            "cert_count": len(rows),
            "subdomains": sorted(names)[:100],
            "issuers": sorted(issuers),
            "first_cert": first,
            "first_cert_age_days": (
                datetime.now(timezone.utc).replace(tzinfo=None)
                - datetime.fromisoformat(first).replace(tzinfo=None)
            ).days
            if first
            else None,
        }
