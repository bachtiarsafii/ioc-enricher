"""VirusTotal v3 and AbuseIPDB v2 clients.

- Timeouts: 10 seconds per request.
- Rate-limit handling: on HTTP 429 the client honours the
  Retry-After header (seconds) when present, otherwise backs off
  exponentially (1s, 2s, 4s), up to 3 retries, then raises.
- A custom ``requests``-compatible session can be injected for tests;
  pass ``session=<mock>`` to the constructor.
- No API key is ever read from a file. Keys come from environment
  variables (VT_API_KEY, ABUSEIPDB_API_KEY) or --vt-key / --abuseipdb-key.
"""

import time

import requests

VT_BASE = "https://www.virustotal.com/api/v3"
ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"
TIMEOUT = 10
MAX_RETRIES = 3


class ApiError(Exception):
    """Raised when an enrichment API call fails after retries."""


class RateLimitError(ApiError):
    """Raised when the API keeps returning 429 after retries."""


def _sleep(seconds):
    time.sleep(seconds)


def _request_with_retry(session, method, url, **kwargs):
    """GET/POST with 429 handling. Returns the response or raises."""
    backoff = 1
    for attempt in range(MAX_RETRIES + 1):
        resp = session.request(method, url, timeout=TIMEOUT, **kwargs)
        if resp.status_code != 429:
            return resp
        if attempt == MAX_RETRIES:
            raise RateLimitError(f"rate limited by {url} after {MAX_RETRIES} retries")
        retry_after = resp.headers.get("Retry-After")
        try:
            wait = int(retry_after) if retry_after is not None else backoff
        except ValueError:
            wait = backoff
        _sleep(wait)
        backoff *= 2
    raise RateLimitError(f"rate limited by {url}")


class VirusTotalClient:
    def __init__(self, api_key, session=None):
        if not api_key:
            raise ValueError("VirusTotal API key is required (VT_API_KEY)")
        self.api_key = api_key
        self.session = session or requests.Session()

    def _headers(self):
        return {"x-apikey": self.api_key, "Accept": "application/json"}

    def _get(self, path):
        resp = _request_with_retry(self.session, "GET", VT_BASE + path, headers=self._headers())
        if resp.status_code == 404:
            return {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "not_found": True}
        if resp.status_code != 200:
            raise ApiError(f"VirusTotal returned HTTP {resp.status_code} for {path}")
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        return {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "not_found": False,
        }

    def lookup_ip(self, ip):
        return self._get(f"/ip_addresses/{ip}")

    def lookup_domain(self, domain):
        return self._get(f"/domains/{domain}")

    def lookup_hash(self, file_hash):
        return self._get(f"/files/{file_hash}")


class AbuseIPDBClient:
    def __init__(self, api_key, session=None):
        if not api_key:
            raise ValueError("AbuseIPDB API key is required (ABUSEIPDB_API_KEY)")
        self.api_key = api_key
        self.session = session or requests.Session()

    def _headers(self):
        return {"Key": self.api_key, "Accept": "application/json"}

    def lookup_ip(self, ip, max_age_days=90):
        resp = _request_with_retry(
            self.session,
            "GET",
            ABUSEIPDB_BASE + "/check",
            headers=self._headers(),
            params={"ipAddress": ip, "maxAgeInDays": max_age_days, "verbose": ""},
        )
        if resp.status_code != 200:
            raise ApiError(f"AbuseIPDB returned HTTP {resp.status_code} for {ip}")
        data = resp.json()["data"]
        return {
            "abuse_confidence": int(data.get("abuseConfidenceScore", 0)),
            "total_reports": int(data.get("totalReports", 0)),
            "country": data.get("countryCode") or "",
            "isp": data.get("isp") or "",
        }
