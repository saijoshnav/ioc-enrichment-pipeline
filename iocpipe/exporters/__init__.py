from .csv_export import to_csv
from .splunk import to_splunk_lookup
from .stix import to_stix_bundle
from .suricata import to_suricata_rules

REGISTRY = {
    "stix": (to_stix_bundle, "json"),
    "csv": (to_csv, "csv"),
    "suricata": (to_suricata_rules, "rules"),
    "splunk": (to_splunk_lookup, "csv"),
}

__all__ = ["REGISTRY", "to_stix_bundle", "to_csv", "to_suricata_rules", "to_splunk_lookup"]
