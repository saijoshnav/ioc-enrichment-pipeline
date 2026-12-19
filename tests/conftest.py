import pytest


@pytest.fixture(autouse=True)
def _allow_documentation_ip_ranges(monkeypatch):
    # Fixtures use RFC 5737 / example.com-style values so no real host is ever labeled malicious.
    monkeypatch.setenv("IOCPIPE_ALLOW_TEST_NETS", "1")
