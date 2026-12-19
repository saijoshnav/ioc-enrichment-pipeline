from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod

import requests

from ..models import IOC

log = logging.getLogger(__name__)


class Collector(ABC):
    """Base class: shared HTTP session with retries and backoff."""

    name: str = "base"
    timeout = 30

    def __init__(self, session: requests.Session | None = None, **config):
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", "iocpipe/0.1 (+github.com/saijoshnav)")
        self.config = config

    def _request(self, method: str, url: str, retries: int = 3, **kw) -> requests.Response:
        for attempt in range(1, retries + 1):
            try:
                resp = self.session.request(method, url, timeout=self.timeout, **kw)
                if resp.status_code == 429 or resp.status_code >= 500:
                    raise requests.HTTPError(f"HTTP {resp.status_code}", response=resp)
                resp.raise_for_status()
                return resp
            except requests.RequestException as exc:
                if attempt == retries:
                    raise
                wait = 2**attempt
                log.warning("%s: %s (attempt %d/%d), retrying in %ds", self.name, exc, attempt, retries, wait)
                time.sleep(wait)
        raise RuntimeError("unreachable")

    @abstractmethod
    def collect(self) -> list[IOC]: ...
