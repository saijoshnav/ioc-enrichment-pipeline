from .base import Cache, Enricher
from .crtsh import CrtShEnricher
from .virustotal import VirusTotalEnricher

REGISTRY: dict[str, type[Enricher]] = {
    "virustotal": VirusTotalEnricher,
    "crtsh": CrtShEnricher,
}

__all__ = ["Enricher", "Cache", "REGISTRY", "VirusTotalEnricher", "CrtShEnricher"]
