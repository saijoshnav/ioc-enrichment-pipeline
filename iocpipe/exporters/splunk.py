"""Splunk lookup table. Use with e.g.:

| lookup iocpipe_lookup.csv indicator AS dest_ip OUTPUT score threat_tags
"""

from __future__ import annotations

import csv
import io

from ..models import IOC


def to_splunk_lookup(iocs: list[IOC], now=None) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["indicator", "indicator_type", "score", "threat_tags", "sources"])
    for i in iocs:
        w.writerow([i.value, i.type.value, i.score, "|".join(i.tags), "|".join(i.sources)])
    return buf.getvalue()
