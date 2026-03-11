from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


def normalize_ip(value: str) -> str | None:
    candidate = value.strip()
    if not candidate:
        return None
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if any(
        (
            parsed.is_private,
            parsed.is_loopback,
            parsed.is_reserved,
            parsed.is_link_local,
            parsed.is_multicast,
            parsed.is_unspecified,
        )
    ):
        return None
    return parsed.compressed


def normalize_domain(value: str) -> str | None:
    candidate = value.strip().lower().rstrip(".")
    if not candidate:
        return None
    if "://" in candidate:
        parsed = urlparse(candidate)
        candidate = parsed.hostname or ""
    if not candidate:
        return None
    if candidate.startswith("www."):
        candidate = candidate[4:]
    return candidate if DOMAIN_RE.match(candidate) else None


def normalize_indicator(value: str, preferred_type: str | None = None) -> tuple[str, str] | None:
    if preferred_type == "ip":
        normalized_ip = normalize_ip(value)
        return (normalized_ip, "ip") if normalized_ip else None
    if preferred_type == "domain":
        normalized_domain = normalize_domain(value)
        return (normalized_domain, "domain") if normalized_domain else None

    normalized_ip = normalize_ip(value)
    if normalized_ip:
        return normalized_ip, "ip"
    normalized_domain = normalize_domain(value)
    if normalized_domain:
        return normalized_domain, "domain"
    return None
