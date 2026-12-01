"""Documented, tunable severity thresholds.

These are starting points for a lab, not vendor defaults. Tune them to
your environment: if your team treats 2 VirusTotal detections as
actionable, lower VT_HIGH to 2; if AbuseIPDB 40 is noise for you,
raise ABUSEIPDB_HIGH. Change the numbers below, re-run the tests,
and record the change in the ticket.

Severity levels: Low < Medium < High.
"""

# VirusTotal: count of engines flagging the indicator as malicious.
VT_HIGH = 5       # malicious >= 5  -> High
VT_MEDIUM = 1     # malicious 1-4   -> Medium
# malicious == 0 -> Low (suspicious-only counts are reported in the detail field)

# AbuseIPDB: abuseConfidenceScore (0-100).
ABUSEIPDB_HIGH = 75    # score >= 75 -> High
ABUSEIPDB_MEDIUM = 25  # score 25-74 -> Medium
# score < 25 -> Low


def severity_from_vt(malicious, suspicious=0):
    """Severity from VirusTotal last_analysis_stats counts."""
    malicious = int(malicious)
    if malicious >= VT_HIGH:
        return "High"
    if malicious >= VT_MEDIUM:
        return "Medium"
    return "Low"


def severity_from_abuseipdb(score):
    """Severity from an AbuseIPDB abuseConfidenceScore (0-100)."""
    score = int(score)
    if score >= ABUSEIPDB_HIGH:
        return "High"
    if score >= ABUSEIPDB_MEDIUM:
        return "Medium"
    return "Low"


SEVERITY_ORDER = {"Low": 0, "Medium": 1, "High": 2}


def worst(*severities):
    """Return the highest severity in the list (default Low if empty)."""
    if not severities:
        return "Low"
    return max(severities, key=lambda s: SEVERITY_ORDER.get(s, 0))
