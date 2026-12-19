import json
from datetime import datetime, timezone
from pathlib import Path

from iocpipe import correlate
from iocpipe.cli import main
from iocpipe.collectors import ThreatFoxCollector, URLhausCollector
from iocpipe.enrichers import Cache, CrtShEnricher, VirusTotalEnricher
from iocpipe.exporters import to_csv, to_splunk_lookup, to_stix_bundle, to_suricata_rules
from iocpipe.models import IOC, IOCType, Sighting

FIX = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)


def _feeds():
    return URLhausCollector().parse(
        json.loads((FIX / "urlhaus.json").read_text())
    ) + ThreatFoxCollector().parse(json.loads((FIX / "threatfox.json").read_text()))


def test_merge_and_corroboration_boost():
    a = IOC.from_raw("evil.example", Sighting("feed_a", confidence=60))
    b = IOC.from_raw("EVIL.example", Sighting("feed_b", confidence=50))
    out = correlate.run([a, b], now=NOW)
    assert len(out) == 1
    assert out[0].sources == ["feed_a", "feed_b"]
    assert out[0].score == 70  # 60 base + 10 corroboration


def test_related_urls_linked_to_domain():
    out = correlate.run(_feeds(), now=NOW)
    dom = next(i for i in out if i.value == "update-cdn-login.example-bad.com")
    assert dom.enrichment["related_urls"] == ["https://update-cdn-login.example-bad.com/payload.zip"]


def test_score_decay_and_vt():
    old = IOC.from_raw(
        "old.example", Sighting("f", confidence=80, first_seen=datetime(2026, 11, 1, tzinfo=timezone.utc))
    )
    assert correlate.score(old, NOW) == 50  # 80 - 30 max decay
    clean = IOC.from_raw("clean.example", Sighting("f", confidence=50))
    clean.enrichment["virustotal"] = {"malicious": 0, "harmless": 70, "undetected": 20}
    assert correlate.score(clean, NOW) == 30
    bad = IOC.from_raw("bad.example", Sighting("f", confidence=50, tags=["c2"]))
    bad.enrichment["virustotal"] = {"malicious": 12}
    assert correlate.score(bad, NOW) == 75


def test_stix_bundle_valid_and_deterministic_ids():
    iocs = correlate.run(_feeds(), now=NOW)
    b1, b2 = json.loads(to_stix_bundle(iocs, NOW)), json.loads(to_stix_bundle(iocs, NOW))
    assert b1["type"] == "bundle"
    ids1 = [o["id"] for o in b1["objects"]]
    assert ids1 == [o["id"] for o in b2["objects"]]
    patterns = {o["pattern"] for o in b1["objects"]}
    assert "[ipv4-addr:value = '203.0.113.45']" in patterns
    assert "[file:hashes.MD5 = '44d88612fea8a8f36de82e1278abb02f']" in patterns
    for o in b1["objects"]:
        assert o["spec_version"] == "2.1" and 0 <= o["confidence"] <= 100


def test_suricata_threshold_and_unique_sids():
    iocs = correlate.run(_feeds(), now=NOW)
    rules = to_suricata_rules(iocs, min_score=70)
    body = [ln for ln in rules.splitlines() if ln.startswith("alert")]
    assert any("203.0.113.45" in r for r in body)
    sids = [r.split("sid:")[1].split(";")[0] for r in body]
    assert len(sids) == len(set(sids))
    assert all(r.endswith("rev:1;)") for r in body)


def test_csv_and_splunk():
    iocs = correlate.run(_feeds(), now=NOW)
    assert to_csv(iocs).splitlines()[0].startswith("type,value,score")
    assert to_splunk_lookup(iocs).splitlines()[0] == "indicator,indicator_type,score,threat_tags,sources"


def test_virustotal_parse():
    data = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 7, "harmless": 50},
                "asn": 64500,
                "as_owner": "Example AS",
                "country": "NL",
            }
        }
    }
    r = VirusTotalEnricher.parse(data)
    assert r["malicious"] == 7 and r["asn"] == 64500


def test_crtsh_parse():
    rows = [
        {
            "name_value": "*.evil.example\nlogin.evil.example",
            "issuer_name": "C=US, O=Let's Encrypt",
            "not_before": "2026-12-10T00:00:00",
        },
        {
            "name_value": "evil.example\nother.com",
            "issuer_name": "C=US, O=Let's Encrypt",
            "not_before": "2026-12-12T00:00:00",
        },
    ]
    r = CrtShEnricher.parse(rows, "evil.example")
    assert r["subdomains"] == ["login.evil.example"]
    assert r["cert_count"] == 2 and r["first_cert"] == "2026-12-10T00:00:00"


def test_enricher_uses_cache_and_respects_cap(tmp_path):
    calls = []

    class Fake(VirusTotalEnricher):
        min_interval = 0

        def lookup(self, ioc):
            calls.append(ioc.value)
            return {"malicious": 1}

    cache = Cache(tmp_path / "c.sqlite")
    iocs = [IOC.from_raw(f"h{n}.example", Sighting("f")) for n in range(5)]
    Fake(cache=cache, max_lookups=3).enrich(iocs)
    assert len(calls) == 3
    Fake(cache=cache, max_lookups=0).enrich(iocs)  # cached ones still applied
    assert sum("virustotal" in i.enrichment for i in iocs) == 3


def test_cli_end_to_end_with_local_file(tmp_path):
    rc = main(
        [
            "--sources",
            "",
            "--file",
            str(FIX / "sample_iocs.txt"),
            "--format",
            "stix,csv,suricata,splunk",
            "--out",
            str(tmp_path),
        ]
    )
    assert rc == 0
    bundle = json.loads((tmp_path / "iocs_stix.json").read_text())
    assert len(bundle["objects"]) == 4
    assert {o["name"].split(":")[0] for o in bundle["objects"]} == {
        t.value for t in (IOCType.URL, IOCType.DOMAIN, IOCType.IPV4, IOCType.SHA256)
    }
