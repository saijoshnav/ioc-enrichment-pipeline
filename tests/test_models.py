import pytest

from iocpipe.models import IOC, IOCType, Sighting, classify, refang


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("hxxp://evil[.]com/a", "http://evil.com/a"),
        ("hXXps://a(.)b{.}c[dot]d", "https://a.b.c.d"),
        ("1.2.3[.]4", "1.2.3.4"),
        ("evil[.]com", "evil.com"),
    ],
)
def test_refang(raw, expected):
    assert refang(raw) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        ("8.8.8.8", IOCType.IPV4),
        ("Example.COM", IOCType.DOMAIN),
        ("https://example.com/x", IOCType.URL),
        ("d41d8cd98f00b204e9800998ecf8427e", IOCType.MD5),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", IOCType.SHA1),
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", IOCType.SHA256),
        ("not an ioc", None),
        ("file.exe", IOCType.DOMAIN),  # ambiguous on purpose: filenames look like domains
        ("2001:db8::1", None),
    ],
)
def test_classify(value, expected):
    assert classify(value) == expected


def test_from_raw_drops_private_ip():
    assert IOC.from_raw("192.168.1.1", Sighting("t")) is None
    assert IOC.from_raw("127.0.0.1", Sighting("t")) is None


def test_from_raw_normalizes_domain_and_hash():
    assert IOC.from_raw("EVIL[.]Com.", Sighting("t")).value == "evil.com"
    h = "D41D8CD98F00B204E9800998ECF8427E"
    assert IOC.from_raw(h, Sighting("t")).value == h.lower()


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("HXXPS://Evil-Login[.]Example-Bad[.]com/Auth?X=1", "https://evil-login.example-bad.com/Auth?X=1"),
        ("hxxp://User@BAD[.]example:8080/Path", "http://User@bad.example:8080/Path"),
        ("FTP://Files[.]Example-Bad[.]com/a.zip", "ftp://files.example-bad.com/a.zip"),
    ],
)
def test_url_scheme_and_host_lowercased_path_kept(raw, expected):
    assert IOC.from_raw(raw, Sighting("t")).value == expected


def test_same_url_different_case_merges():
    from iocpipe import correlate

    a = IOC.from_raw("HTTPS://BAD.example/x", Sighting("a"))
    b = IOC.from_raw("https://bad.example/x", Sighting("b"))
    assert len(correlate.run([a, b])) == 1
