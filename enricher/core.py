"""Command-line interface for ioc-enricher.

Usage:
    python -m enricher.core 203.0.113.50 example.test
    python -m enricher.core --file iocs.txt --format json
    python -m enricher.core --offline 203.0.113.50 example.test
    python -m enricher.core --dry-run 203.0.113.50

API keys come from the environment (VT_API_KEY, ABUSEIPDB_API_KEY)
or from --vt-key / --abuseipdb-key. Never hardcode a key, never
commit a .env file. See .env.example.

Offline mode (--offline) uses built-in SYNTHETIC fixtures and makes
no network calls. It exists so the output format can be verified
without API keys. Offline results are labelled SYNTHETIC.
"""

import argparse
import os
import sys

from .classify import classify
from .clients import AbuseIPDBClient, VirusTotalClient
from .render import render_json, render_markdown
from .thresholds import severity_from_abuseipdb, severity_from_vt, worst

# SYNTHETIC offline fixtures. Keys are the exact indicator strings in
# examples/synthetic-iocs.txt. Values are made-up scores for format
# testing only — they are not real verdicts.
OFFLINE_FIXTURES = {
    "203.0.113.50": {
        "source": "AbuseIPDB (offline fixture, SYNTHETIC)",
        "verdict": "High",
        "score": "40/100",
        "detail": "abuseConfidenceScore 40 (synthetic)",
    },
    "198.51.100.23": {
        "source": "AbuseIPDB (offline fixture, SYNTHETIC)",
        "verdict": "Medium",
        "score": "42/100",
        "detail": "abuseConfidenceScore 42, 3 reports (synthetic)",
    },
    "example.test": {
        "source": "VirusTotal (offline fixture, SYNTHETIC)",
        "verdict": "Medium",
        "score": "0/94",
        "detail": "0 malicious, 0 suspicious of 94 engines (synthetic)",
    },
    "example.org": {
        "source": "VirusTotal (offline fixture, SYNTHETIC)",
        "verdict": "Medium",
        "score": "2/94",
        "detail": "2 malicious, 1 suspicious of 94 engines (synthetic)",
    },
    "d921ba1dc0dd70dbe71b1bcd936b293f": {
        "source": "VirusTotal (offline fixture, SYNTHETIC)",
        "verdict": "Low",
        "score": "0/72",
        "detail": "MD5 of the string 'synthetic-test'; 0 malicious of 72 engines (synthetic)",
    },
    "40307270bbbb94edcc7002b7a2407f9b79815bcb962fbeb7e66136619f370d2a": {
        "source": "VirusTotal (offline fixture, SYNTHETIC)",
        "verdict": "High",
        "score": "12/72",
        "detail": "SHA256 of the string 'synthetic-test'; 12 malicious of 72 engines (synthetic)",
    },
}


def _offline_row(indicator):
    kind, normalised = classify(indicator)
    fixture = OFFLINE_FIXTURES.get(normalised) or OFFLINE_FIXTURES.get(indicator)
    if fixture is None:
        return {
            "indicator": indicator,
            "kind": kind,
            "source": "offline fixture (SYNTHETIC)",
            "verdict": "Unknown",
            "score": "-",
            "detail": "no offline fixture for this indicator (synthetic)",
        }
    return {"indicator": indicator, "kind": kind, **fixture}


def _live_row(indicator, vt_client, abuse_client):
    kind, normalised = classify(indicator)
    if kind == "unknown":
        return {
            "indicator": indicator,
            "kind": kind,
            "source": "-",
            "verdict": "Unknown",
            "score": "-",
            "detail": "could not classify indicator",
        }
    if kind == "ip":
        # IPs are checked against both sources; the worse verdict wins.
        parts = []
        if abuse_client is not None:
            r = abuse_client.lookup_ip(normalised)
            parts.append((
                "AbuseIPDB",
                severity_from_abuseipdb(r["abuse_confidence"]),
                f"{r['abuse_confidence']}/100",
                f"{r['total_reports']} reports",
            ))
        if vt_client is not None:
            r = vt_client.lookup_ip(normalised)
            parts.append((
                "VirusTotal",
                severity_from_vt(r["malicious"], r["suspicious"]),
                f"{r['malicious']}/94",
                f"{r['malicious']} malicious, {r['suspicious']} suspicious",
            ))
        if not parts:
            return {"indicator": indicator, "kind": kind, "source": "-",
                    "verdict": "Unknown", "score": "-",
                    "detail": "no API client configured"}
        verdict = worst(*[p[1] for p in parts])
        return {
            "indicator": indicator,
            "kind": kind,
            "source": " + ".join(p[0] for p in parts),
            "verdict": verdict,
            "score": "; ".join(p[2] for p in parts),
            "detail": "; ".join(p[3] for p in parts),
        }
    # Domains and hashes go to VirusTotal only.
    if vt_client is None:
        return {"indicator": indicator, "kind": kind, "source": "VirusTotal",
                "verdict": "Unknown", "score": "-",
                "detail": "VT_API_KEY not set"}
    if kind == "domain":
        r = vt_client.lookup_domain(normalised)
    else:
        r = vt_client.lookup_hash(normalised)
    return {
        "indicator": indicator,
        "kind": kind,
        "source": "VirusTotal",
        "verdict": severity_from_vt(r["malicious"], r["suspicious"]),
        "score": f"{r['malicious']}/94",
        "detail": f"{r['malicious']} malicious, {r['suspicious']} suspicious"
                  + ("; not found" if r.get("not_found") else ""),
    }


def build_parser():
    p = argparse.ArgumentParser(
        prog="ioc-enricher",
        description="Enrich IPs, domains, and hashes via VirusTotal and AbuseIPDB.",
    )
    p.add_argument("iocs", nargs="*", help="Indicators to enrich (IP, domain, or hash).")
    p.add_argument("--file", dest="file", help="File with one indicator per line.")
    p.add_argument("--format", dest="fmt", choices=["markdown", "json"], default="markdown")
    p.add_argument("--vt-key", default=os.environ.get("VT_API_KEY"), help="VirusTotal API key (default: $VT_API_KEY).")
    p.add_argument("--abuseipdb-key", default=os.environ.get("ABUSEIPDB_API_KEY"), help="AbuseIPDB API key (default: $ABUSEIPDB_API_KEY).")
    p.add_argument("--offline", action="store_true", help="Use built-in SYNTHETIC fixtures; make no network calls.")
    p.add_argument("--dry-run", action="store_true", help="Print what would be queried, without calling any API.")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    indicators = list(args.iocs)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            indicators += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    if not indicators:
        print("error: no indicators given (pass IoCs or --file).", file=sys.stderr)
        return 2

    if args.dry_run:
        for ind in indicators:
            kind, _ = classify(ind)
            sources = []
            if kind == "ip":
                sources = ["AbuseIPDB", "VirusTotal"]
            elif kind in ("domain", "md5", "sha1", "sha256"):
                sources = ["VirusTotal"]
            print(f"would query {ind} ({kind}) via {', '.join(sources) or 'no source'}")
        return 0

    if args.offline:
        rows = [_offline_row(ind) for ind in indicators]
    else:
        vt_client = VirusTotalClient(args.vt_key) if args.vt_key else None
        abuse_client = AbuseIPDBClient(args.abuseipdb_key) if args.abuseipdb_key else None
        if vt_client is None and abuse_client is None:
            print("error: no API key set. Set VT_API_KEY / ABUSEIPDB_API_KEY, "
                  "pass --vt-key / --abuseipdb-key, or use --offline.", file=sys.stderr)
            return 2
        rows = [_live_row(ind, vt_client, abuse_client) for ind in indicators]

    if args.fmt == "json":
        print(render_json(rows), end="")
    else:
        print(render_markdown(rows), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
