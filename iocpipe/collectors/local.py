"""Local file collector: one indicator per line, or JSON from cti-report-parser."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import IOC, Sighting
from .base import Collector


class LocalFileCollector(Collector):
    name = "file"

    def collect(self) -> list[IOC]:
        path = Path(self.config["path"])
        text = path.read_text(encoding="utf-8")
        source = self.config.get("source_name", f"file:{path.name}")
        tags = list(self.config.get("tags", []))
        out: list[IOC] = []

        if path.suffix == ".json":
            # Accepts {"iocs": [{"value": ..., "tags": [...]}, ...]} (cti-report-parser output)
            data = json.loads(text)
            for item in data.get("iocs", []):
                s = Sighting(
                    source=source,
                    confidence=int(item.get("confidence", 50)),
                    tags=tags + list(item.get("tags", [])),
                    reference=data.get("source"),
                )
                ioc = IOC.from_raw(item["value"], s)
                if ioc:
                    out.append(ioc)
            return out

        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            ioc = IOC.from_raw(line, Sighting(source=source, tags=tags))
            if ioc:
                out.append(ioc)
        return out
