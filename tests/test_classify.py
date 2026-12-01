import pytest

from enricher.classify import classify, is_classifiable


def test_ipv4():
    assert classify("203.0.113.50") == ("ip", "203.0.113.50")


def test_ipv6():
    kind, _ = classify("2001:db8::1")
    assert kind == "ip"


def test_domain_lowercased():
    assert classify("Example.TEST") == ("domain", "example.test")


def test_md5():
    assert classify("d921ba1dc0dd70dbe71b1bcd936b293f")[0] == "md5"


def test_sha1():
    assert classify("c181a6470a082768f8b83a01fda5a8e3bcc69963")[0] == "sha1"


def test_sha256():
    assert classify("40307270bbbb94edcc7002b7a2407f9b79815bcb962fbeb7e66136619f370d2a")[0] == "sha256"


def test_unknown():
    assert classify("not an indicator!!!")[0] == "unknown"


def test_empty_raises():
    with pytest.raises(ValueError):
        classify("   ")


def test_is_classifiable():
    assert is_classifiable("203.0.113.50") is True
    assert is_classifiable("!!!") is False
