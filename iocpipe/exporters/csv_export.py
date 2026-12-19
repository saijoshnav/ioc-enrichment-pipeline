from __future__ import annotations

import csv
import io

from ..models import IOC
from ._safe import csv_cell


def to_csv(iocs: list[IOC], now=None) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "score", "sources", "tags", "first_seen", "vt_malicious"])
    for i in iocs:
        vt = i.enrichment.get("virustotal") or {}
        w.writerow(
            csv_cell(c)
            for c in [
                i.type.value,
                i.value,
                i.score,
                ";".join(i.sources),
                ";".join(i.tags),
                i.first_seen.isoformat() if i.first_seen else "",
                vt.get("malicious", ""),
            ]
        )
    return buf.getvalue()
