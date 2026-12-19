"""Feed collectors. Each returns a list of IOC objects with one sighting."""

from .base import Collector
from .local import LocalFileCollector
from .otx import OTXCollector
from .threatfox import ThreatFoxCollector
from .urlhaus import URLhausCollector

REGISTRY: dict[str, type[Collector]] = {
    "urlhaus": URLhausCollector,
    "threatfox": ThreatFoxCollector,
    "otx": OTXCollector,
    "file": LocalFileCollector,
}

__all__ = [
    "Collector",
    "REGISTRY",
    "URLhausCollector",
    "ThreatFoxCollector",
    "OTXCollector",
    "LocalFileCollector",
]
