"""Classify an indicator string as ip, domain, md5, sha1, sha256, or unknown.

Uses only the standard library. Classification is syntactic — it says
what kind of value a string looks like, not whether it is malicious.
"""

import ipaddress
import re

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def classify(value):
    """Return (kind, normalised_value).

    kind is one of: "ip", "domain", "md5", "sha1", "sha256", "unknown".
    Raises ValueError on empty input.
    """
    if value is None:
        raise ValueError("indicator must not be empty")
    value = str(value).strip()
    if not value:
        raise ValueError("indicator must not be empty")

    # IP (v4 or v6)
    try:
        ipaddress.ip_address(value)
        return ("ip", value)
    except ValueError:
        pass

    # Hashes: hex strings of the exact lengths
    if _HEX_RE.match(value):
        if len(value) == 32:
            return ("md5", value.lower())
        if len(value) == 40:
            return ("sha1", value.lower())
        if len(value) == 64:
            return ("sha256", value.lower())

    # Domain
    if _DOMAIN_RE.match(value):
        return ("domain", value.lower())

    return ("unknown", value)


def is_classifiable(value):
    """True if classify() returns anything other than 'unknown'."""
    try:
        kind, _ = classify(value)
    except ValueError:
        return False
    return kind != "unknown"
