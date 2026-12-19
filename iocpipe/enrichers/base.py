from __future__ import annotations

import json
import logging
import sqlite3
import time
from abc import ABC, abstractmethod
from pathlib import Path

import requests

from ..models import IOC, IOCType

log = logging.getLogger(__name__)


class Cache:
    """Small SQLite cache so repeated runs don't burn API quota."""

    def __init__(self, path: str | Path = ".iocpipe-cache.sqlite", ttl_seconds: int = 86400):
        self.ttl = ttl_seconds
        self.db = sqlite3.connect(str(path))
        self.db.execute("CREATE TABLE IF NOT EXISTS cache (k TEXT PRIMARY KEY, v TEXT, ts REAL)")

    def get(self, key: str):
        row = self.db.execute("SELECT v, ts FROM cache WHERE k=?", (key,)).fetchone()
        if row and time.time() - row[1] < self.ttl:
            return json.loads(row[0])
        return None

    def set(self, key: str, value) -> None:
        self.db.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?)", (key, json.dumps(value), time.time()))
        self.db.commit()


class Enricher(ABC):
    name = "base"
    supports: set[IOCType] = set()
    min_interval = 0.0  # seconds between calls, for rate-limited free tiers

    def __init__(
        self,
        cache: Cache | None = None,
        session: requests.Session | None = None,
        max_lookups: int | None = None,
        **config,
    ):
        self.cache = cache
        self.session = session or requests.Session()
        self.max_lookups = max_lookups
        self.config = config
        self._last = 0.0
        self._count = 0

    def _throttle(self) -> None:
        wait = self.min_interval - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.time()

    @abstractmethod
    def lookup(self, ioc: IOC) -> dict | None: ...

    def enrich(self, iocs: list[IOC]) -> None:
        for ioc in iocs:
            if ioc.type not in self.supports:
                continue
            key = f"{self.name}:{ioc.type.value}:{ioc.value}"
            result = self.cache.get(key) if self.cache else None
            if result is None:
                if self.max_lookups is not None and self._count >= self.max_lookups:
                    continue
                self._throttle()
                self._count += 1
                try:
                    result = self.lookup(ioc)
                except requests.RequestException as exc:
                    log.warning("%s lookup failed for %s: %s", self.name, ioc.value, exc)
                    continue
                if self.cache is not None and result is not None:
                    self.cache.set(key, result)
            if result is not None:
                ioc.enrichment[self.name] = result
