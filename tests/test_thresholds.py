from enricher.thresholds import (
    severity_from_abuseipdb,
    severity_from_vt,
    worst,
)


def test_vt_boundaries():
    assert severity_from_vt(0) == "Low"
    assert severity_from_vt(1) == "Medium"
    assert severity_from_vt(4) == "Medium"
    assert severity_from_vt(5) == "High"
    assert severity_from_vt(50) == "High"


def test_abuseipdb_boundaries():
    assert severity_from_abuseipdb(0) == "Low"
    assert severity_from_abuseipdb(24) == "Low"
    assert severity_from_abuseipdb(25) == "Medium"
    assert severity_from_abuseipdb(74) == "Medium"
    assert severity_from_abuseipdb(75) == "High"
    assert severity_from_abuseipdb(100) == "High"


def test_worst():
    assert worst("Low", "Medium", "High") == "High"
    assert worst("Low", "Low") == "Low"
    assert worst() == "Low"
