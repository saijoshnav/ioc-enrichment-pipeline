import json
from pathlib import Path

from iocpipe.collectors import LocalFileCollector, OTXCollector, ThreatFoxCollector, URLhausCollector
from iocpipe.models import IOCType

FIX = Path(__file__).parent / "fixtures"


def test_urlhaus_parse():
    iocs = URLhausCollector().parse(json.loads((FIX / "urlhaus.json").read_text()))
    assert len(iocs) == 2  # invalid row skipped
    first = iocs[0]
    assert first.type is IOCType.URL
    assert first.sightings[0].confidence == 80  # online
    assert "mirai" in first.tags and "malware_download" in first.tags


def test_threatfox_parse_strips_port_and_drops_private():
    iocs = ThreatFoxCollector().parse(json.loads((FIX / "threatfox.json").read_text()))
    values = {i.value for i in iocs}
    assert "203.0.113.45" in values
    assert "10.0.0.5" not in values
    assert "44d88612fea8a8f36de82e1278abb02f" in values
    cs = next(i for i in iocs if i.value == "203.0.113.45")
    assert cs.sightings[0].confidence == 90
    assert "cobalt strike" in cs.tags


def test_threatfox_handles_no_results():
    assert (
        ThreatFoxCollector().parse(
            {"query_status": "no_result", "data": "Your search did not yield any results"}
        )
        == []
    )


def test_otx_parse():
    pulses = [
        {
            "id": "abc",
            "tags": ["APT29"],
            "adversary": "Midnight Blizzard",
            "indicators": [
                {
                    "type": "domain",
                    "indicator": "graph-auth.example-bad.com",
                    "created": "2026-12-15T10:00:00",
                },
                {"type": "CVE", "indicator": "CVE-2026-0001", "created": "2026-12-15T10:00:00"},
            ],
        }
    ]
    iocs = OTXCollector().parse(pulses)
    assert len(iocs) == 1
    assert "midnight blizzard" in iocs[0].tags


def test_local_text_file_refangs():
    iocs = LocalFileCollector(path=str(FIX / "sample_iocs.txt")).collect()
    values = {i.value for i in iocs}
    assert "update-cdn-login.example-bad.com" in values
    assert "203.0.113.45" in values
    assert "192.168.1.10" not in values
    assert len(iocs) == 4


def test_local_json_file(tmp_path):
    p = tmp_path / "report.json"
    p.write_text(
        json.dumps(
            {
                "source": "https://vendor.example/report",
                "iocs": [{"value": "bad[.]example", "tags": ["APT-X"], "confidence": 70}],
            }
        )
    )
    iocs = LocalFileCollector(path=str(p)).collect()
    assert iocs[0].value == "bad.example"
    assert iocs[0].sightings[0].reference == "https://vendor.example/report"
