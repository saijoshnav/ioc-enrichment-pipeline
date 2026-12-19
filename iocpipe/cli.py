"""Command-line entry point: collect -> correlate -> enrich -> rescore -> export."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from . import correlate
from .collectors import REGISTRY as COLLECTORS
from .enrichers import REGISTRY as ENRICHERS
from .enrichers import Cache
from .exporters import REGISTRY as EXPORTERS

log = logging.getLogger("iocpipe")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="iocpipe", description=__doc__)
    p.add_argument("--sources", default="urlhaus,threatfox", help=f"comma list from: {', '.join(COLLECTORS)}")
    p.add_argument(
        "--file",
        action="append",
        default=[],
        help="local IOC file (txt, one per line, or cti-report-parser JSON); repeatable",
    )
    p.add_argument("--enrich", default="", help=f"comma list from: {', '.join(ENRICHERS)}")
    p.add_argument(
        "--max-lookups", type=int, default=25, help="cap API lookups per enricher (top-scored IOCs first)"
    )
    p.add_argument("--min-score", type=int, default=0, help="drop IOCs scoring below this")
    p.add_argument("--format", default="stix", help=f"comma list from: {', '.join(EXPORTERS)}")
    p.add_argument("--out", default="out", help="output directory")
    p.add_argument("--cache", default=".iocpipe-cache.sqlite")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    raw = []
    for name in filter(None, args.sources.split(",")):
        if name == "file":
            continue
        if name not in COLLECTORS:
            log.error("unknown source %s", name)
            return 2
        try:
            got = COLLECTORS[name]().collect()
            log.info("%s: %d indicators", name, len(got))
            raw.extend(got)
        except Exception as exc:  # one dead feed shouldn't kill the run
            log.error("%s failed: %s", name, exc)
    for path in args.file:
        try:
            got = COLLECTORS["file"](path=path).collect()
        except (OSError, ValueError, KeyError) as exc:  # missing file, bad JSON, wrong JSON shape
            log.error("could not read %s: %s", path, exc)
            return 2
        log.info("file %s: %d indicators", path, len(got))
        raw.extend(got)

    iocs = correlate.run(raw)
    log.info("correlated %d raw -> %d unique", len(raw), len(iocs))

    enrichers = [e for e in args.enrich.split(",") if e]
    formats = [f for f in args.format.split(",") if f]
    unknown = [e for e in enrichers if e not in ENRICHERS] + [f for f in formats if f not in EXPORTERS]
    if unknown:
        log.error("unknown enricher or format: %s", ", ".join(unknown))
        return 2
    if enrichers:
        cache = Cache(args.cache)
        for name in enrichers:
            try:
                ENRICHERS[name](cache=cache, max_lookups=args.max_lookups).enrich(iocs)
            except RuntimeError as exc:  # e.g. missing API key: skip this enricher, keep the run
                log.error("%s enrichment skipped: %s", name, exc)
        iocs = correlate.run(iocs)  # rescore with enrichment

    iocs = [i for i in iocs if i.score >= args.min_score]

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for fmt in formats:
        fn, ext = EXPORTERS[fmt]
        path = out / f"iocs_{fmt}.{ext}"
        path.write_text(fn(iocs), encoding="utf-8")
        log.info("wrote %s (%d indicators)", path, len(iocs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
