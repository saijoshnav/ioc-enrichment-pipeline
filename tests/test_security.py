"""Attacker-controlled feed data must not become formulas, rule syntax or broken STIX."""

import csv
import io
import json

from iocpipe import correlate
from iocpipe.exporters import to_csv, to_splunk_lookup, to_stix_bundle, to_suricata_rules
from iocpipe.exporters._safe import csv_cell
from iocpipe.models import IOC, Sighting

EVIL_TAGS = [
    '=HYPERLINK("http://x.example","click")',
    "+cmd|' /C calc'!A0",
    "-2+3",
    "@SUM(1)",
    'c2"; sid:1;\\',
]


def _iocs():
    return correlate.run([IOC.from_raw("203.0.113.5", Sighting("feed", confidence=95, tags=EVIL_TAGS))])


def test_csv_cell_neutralizes_formulas():
    assert csv_cell("=1+1") == "'=1+1"
    assert csv_cell("@x") == "'@x"
    assert csv_cell("normal") == "normal"
    assert csv_cell(42) == "42"


def test_csv_and_splunk_exports_have_no_formula_cells():
    for text in (to_csv(_iocs()), to_splunk_lookup(_iocs())):
        for row in list(csv.reader(io.StringIO(text)))[1:]:
            for cell in row:
                assert not cell.startswith(("=", "+", "-", "@")), cell


def test_suricata_msg_cannot_break_out():
    rules = [r for r in to_suricata_rules(_iocs(), min_score=0).splitlines() if r.startswith("alert")]
    assert rules
    for r in rules:
        msg = r.split('msg:"', 1)[1].split('";', 1)[0]
        assert '"' not in msg and ";" not in msg and "\\" not in msg
        assert r.count("sid:") == 1


def test_stix_pattern_escapes_quotes():
    ioc = IOC.from_raw("https://bad.example/a'b\\c", Sighting("f"))
    obj = json.loads(to_stix_bundle([ioc]))["objects"][0]
    assert obj["pattern"] == "[url:value = 'https://bad.example/a\\'b\\\\c']"
