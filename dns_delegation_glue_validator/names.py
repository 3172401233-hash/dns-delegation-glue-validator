"""DNS name and IP normalization helpers."""

from __future__ import annotations

import hashlib
import json
from ipaddress import ip_address
from typing import Any, Iterable, Optional


ROOT_NAME = "."


def canonical_name(name: str) -> str:
    """Return a lower-case, absolute DNS name with a trailing dot.

    The root is represented by ``"."``.  Inputs may be upper case or omit the
    final dot.  Invalid labels raise ``ValueError`` instead of being silently
    repaired.
    """
    if not isinstance(name, str):
        raise TypeError("DNS name must be a string")
    text = name.strip().lower()
    if text == "":
        return ROOT_NAME
    if text == ROOT_NAME:
        return ROOT_NAME
    if text.endswith("."):
        text = text[:-1]
    if text == "":
        return ROOT_NAME
    labels = text.split(".")
    if any(not label for label in labels):
        raise ValueError("empty DNS label in %r" % name)
    if any(len(label) > 63 for label in labels):
        raise ValueError("DNS label too long in %r" % name)
    if len(text) > 253:
        raise ValueError("DNS name too long in %r" % name)
    return text + "."


def display_name(name: str) -> str:
    canonical = canonical_name(name)
    return "" if canonical == ROOT_NAME else canonical[:-1]


def label_tuple(name: str) -> tuple:
    canonical = canonical_name(name)
    return () if canonical == ROOT_NAME else tuple(canonical[:-1].split("."))


def is_subdomain(name: str, zone: str) -> bool:
    """Return whether ``name`` is equal to or below ``zone``."""
    name_c = canonical_name(name)
    zone_c = canonical_name(zone)
    if zone_c == ROOT_NAME:
        return True
    return name_c == zone_c or name_c.endswith("." + zone_c)


def longest_matching_zone(name: str, zones: Iterable[str]) -> Optional[str]:
    """Return the longest configured zone containing ``name``."""
    target = canonical_name(name)
    best = None
    best_depth = -1
    for zone in zones:
        zone_c = canonical_name(zone)
        if is_subdomain(target, zone_c):
            depth = 0 if zone_c == ROOT_NAME else len(zone_c.split("."))
            if depth > best_depth:
                best = zone_c
                best_depth = depth
    return best


def normalize_ip(value: str) -> str:
    """Validate and canonicalize an IPv4/IPv6 address."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("IP address is required")
    return str(ip_address(value.strip()))


def ip_family(value: str) -> str:
    return "AAAA" if ":" in normalize_ip(value) else "A"


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=_json_default,
    )


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _json_default(value: Any) -> Any:
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=repr)
    if isinstance(value, bytes):
        return value.hex()
    raise TypeError("Object is not JSON serializable: %r" % type(value))
