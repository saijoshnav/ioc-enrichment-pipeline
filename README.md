# iocpipe: IOC Enrichment Pipeline

[![CI](https://github.com/saijoshnav/ioc-enrichment-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/saijoshnav/ioc-enrichment-pipeline/actions/workflows/ci.yml)

A Python pipeline that **collects** indicators of compromise from threat feeds, **correlates** them across sources, **enriches** them with VirusTotal and certificate transparency, **scores** them against a tech / cloud threat model, and **exports** them straight into the detection stack: STIX 2.1, Suricata rules and Splunk lookups.

```
 URLhaus ─┐                                                   ┌─▶ STIX 2.1 bundle  (MISP / OpenCTI / TAXII)
ThreatFox ┼─▶ refang ─▶ classify ─▶ merge + link ─▶ enrich ─▶ score ┼─▶ Suricata rules  (score ≥ 70 only)
     OTX ─┤   normalize  drop RFC1918   across feeds   VT, crt.sh  decay ├─▶ Splunk lookup CSV
 reports ─┘                                                   └─▶ CSV
```

## Why

Raw feeds are noisy. The same C2 address shows up in three feeds with three confidence levels, half the indicators are stale, and pushing all of it into a sensor buries analysts in alerts. iocpipe treats feeds as *input to analysis*, not as detections:

- **Corroboration:** an indicator reported by several independent sources scores higher than one reported once.
- **Relevance:** tags that matter for a cloud / developer / AI-lab threat model (C2 frameworks, infostealers, AiTM phishing, package-registry supply chain) raise priority.
- **Decay:** scores drop one point per day since first seen (capped at 30), because IP and domain indicators go stale fast.
- **Enrichment-aware:** five or more VirusTotal malicious verdicts raise the score; zero verdicts across 20+ engines lower it.
- **Threshold on export:** only indicators scoring 70+ become Suricata rules. Everything goes to STIX and the SIEM lookup, where analysts can pivot without paging anyone.

## Features

| Stage | What it does |
| --- | --- |
| Collect | abuse.ch URLhaus and ThreatFox, AlienVault OTX subscribed pulses, local files (one IOC per line, or JSON from [cti-report-parser](https://github.com/saijoshnav/cti-report-parser)) |
| Normalize | Refangs `hxxp`, `[.]`, `(.)`, `[dot]`; classifies IPv4 / domain / URL / MD5 / SHA-1 / SHA-256; drops private, loopback, reserved and documentation IPs |
| Correlate | Merges duplicates across feeds, keeps every sighting and reference, links URLs to their host domain for pivoting |
| Enrich | VirusTotal v3 (detections, ASN, country, registrar) and crt.sh (sibling subdomains, issuers, first certificate age); SQLite cache plus per-run lookup caps to stay inside free-tier quotas |
| Export | STIX 2.1 Indicators with deterministic IDs (re-runs update rather than duplicate), Suricata DNS / TLS SNI / IP rules, Splunk lookup, CSV |

## Quick start

```bash
pip install -e ".[dev]"
export ABUSECH_AUTH_KEY=...   # free at https://auth.abuse.ch/
export VT_API_KEY=...         # optional, free tier works
export OTX_API_KEY=...        # optional

# Last day of URLhaus + ThreatFox, enriched, exported to every format
iocpipe --sources urlhaus,threatfox --enrich virustotal,crtsh \
        --format stix,suricata,splunk,csv --out out/

# Indicators pulled from a vendor report
iocpipe --sources "" --file report_iocs.txt --format stix
```

Or with Docker:

```bash
docker build -t iocpipe .
docker run --rm -e ABUSECH_AUTH_KEY -e VT_API_KEY -v "$PWD/out:/app/out" iocpipe \
  --sources urlhaus,threatfox --enrich virustotal --format stix,suricata
```

### Example output

```text
alert ip $HOME_NET any -> 203.0.113.45 any (msg:"IOCPIPE c2 ipv4 203.0.113.45"; metadata: iocpipe_score 100, sources threatfox; classtype:trojan-activity; sid:9100001; rev:1;)
alert dns $HOME_NET any -> any any (msg:"IOCPIPE lumma domain update-cdn-login.example-bad.com DNS"; dns.query; dotprefix; content:".update-cdn-login.example-bad.com"; endswith; nocase; ...)
```

```spl
index=proxy | lookup iocpipe_lookup.csv indicator AS dest_host OUTPUT score threat_tags
| where score >= 60
```

## Scheduling

Run it hourly from cron, a Kubernetes CronJob or a GitHub Actions schedule, and point your SIEM's lookup and your Suricata `rule-files` at the output directory. Because STIX IDs are derived from the indicator value, a TAXII server or OpenCTI connector receives updates to existing objects rather than duplicates.

## Project layout

```
iocpipe/
  models.py        IOC / Sighting model, refang, classify, normalize
  collectors/      urlhaus, threatfox, otx, local file
  correlate.py     merge, link, score
  enrichers/       virustotal, crtsh, SQLite cache, rate limiting
  exporters/       stix, suricata, splunk, csv
  cli.py
tests/             offline tests against recorded feed fixtures
```

## Tests

```bash
pytest -q
ruff check .
```

Tests run offline against recorded feed responses. Fixtures only use RFC 5737 documentation IPs and `example` domains, so no real host is ever labeled malicious.

## Security

Feed data is attacker-influenced (anyone can submit to URLhaus or ThreatFox), so the exporters treat it as untrusted:

- **Spreadsheet formula injection:** CSV and Splunk cells starting with `=`, `+`, `-` or `@` are prefixed with `'` so Excel and Sheets show them as text.
- **Rule injection:** quotes, semicolons, backslashes and control characters are stripped from Suricata `msg` fields, and only validated IPs and domains reach rule bodies.
- **STIX patterns:** quotes and backslashes in values are escaped.
- **Secrets:** API keys are read only from environment variables, sent only in request headers, and never logged or written to output.
- **CI:** the workflow runs with read-only repository permissions, and Dependabot keeps dependencies and actions current.

## Roadmap

- Passive DNS enrichment (CIRCL, SecurityTrails)
- Sigma rule export for proxy and DNS log sources
- MISP push and TAXII 2.1 server output
- Indicator expiry (`valid_until`) driven by the decay model

## License

MIT
