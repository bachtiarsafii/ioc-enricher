import json

from enricher.render import render_json, render_markdown

ROWS = [
    {"indicator": "203.0.113.50", "kind": "ip", "source": "AbuseIPDB",
     "verdict": "High", "score": "40/100", "detail": "abuseConfidenceScore 40"},
    {"indicator": "example.test", "kind": "domain", "source": "VirusTotal",
     "verdict": "Medium", "score": "0/94", "detail": "0 malicious"},
]


def test_markdown_table():
    out = render_markdown(ROWS)
    assert "| Indicator | Type | Source | Verdict | Score | Detail |" in out
    assert "| 203.0.113.50 | ip | AbuseIPDB | High | 40/100 | abuseConfidenceScore 40 |" in out
    assert "| example.test | domain | VirusTotal | Medium | 0/94 | 0 malicious |" in out
    assert "SYNTHETIC" in out


def test_json_roundtrip():
    data = json.loads(render_json(ROWS))
    assert data["indicators"][0]["verdict"] == "High"
    assert data["indicators"][1]["indicator"] == "example.test"


def test_empty_rows():
    out = render_markdown([])
    assert "| Indicator |" in out
