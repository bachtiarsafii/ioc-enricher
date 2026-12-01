"""Mocked client tests — no network calls are made."""

from unittest.mock import MagicMock

from enricher.clients import AbuseIPDBClient, RateLimitError, VirusTotalClient


def _mock_session(status, payload, headers=None):
    resp = MagicMock()
    resp.status_code = status
    resp.headers = headers or {}
    resp.json.return_value = payload
    session = MagicMock()
    session.request.return_value = resp
    return session


def test_vt_ip_lookup():
    session = _mock_session(200, {"data": {"attributes": {"last_analysis_stats": {
        "malicious": 7, "suspicious": 1, "harmless": 80, "undetected": 6}}}})
    client = VirusTotalClient("fake-key", session=session)
    result = client.lookup_ip("203.0.113.50")
    assert result["malicious"] == 7
    assert result["suspicious"] == 1
    session.request.assert_called_once()
    url = session.request.call_args[0][1]
    assert "203.0.113.50" in url


def test_vt_404_returns_not_found():
    session = _mock_session(404, {})
    client = VirusTotalClient("fake-key", session=session)
    result = client.lookup_domain("example.test")
    assert result["not_found"] is True
    assert result["malicious"] == 0


def test_vt_429_retries_then_raises(monkeypatch):
    resp = MagicMock()
    resp.status_code = 429
    resp.headers = {"Retry-After": "0"}
    session = MagicMock()
    session.request.return_value = resp
    monkeypatch.setattr("enricher.clients._sleep", lambda s: None)
    client = VirusTotalClient("fake-key", session=session)
    try:
        client.lookup_ip("203.0.113.50")
    except RateLimitError:
        pass
    else:
        raise AssertionError("expected RateLimitError")
    # 1 initial call + 3 retries = 4 calls
    assert session.request.call_count == 4


def test_abuseipdb_lookup():
    session = _mock_session(200, {"data": {
        "abuseConfidenceScore": 87, "totalReports": 12,
        "countryCode": "ZZ", "isp": "Example ISP"}})
    client = AbuseIPDBClient("fake-key", session=session)
    result = client.lookup_ip("203.0.113.50")
    assert result["abuse_confidence"] == 87
    assert result["total_reports"] == 12


def test_missing_keys_raise():
    import pytest

    with pytest.raises(ValueError):
        VirusTotalClient("")
    with pytest.raises(ValueError):
        AbuseIPDBClient(None)
