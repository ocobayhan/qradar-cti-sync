from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


def normalize_ip(value: str) -> list[str]:
    candidate = value.strip()
    if not candidate:
        return []
    
    # Strip port if present in IP (e.g., 1.2.3.4:80) - basic check
    if ":" in candidate and "/" not in candidate and candidate.count(":") == 1:
        candidate = candidate.split(":")[0]

    try:
        if "/" in candidate:
            net = ipaddress.ip_network(candidate, strict=False)
            if any(
                (
                    net.is_private,
                    net.is_loopback,
                    net.is_reserved,
                    net.is_link_local,
                    net.is_multicast,
                    net.is_unspecified,
                )
            ):
                return []
            
            # Avoid expanding large blocks to prevent memory explosion and SIEM overload.
            # Only expand /24 or smaller (max 256 IPs). Massive blocks should be handled via ALN sets or dropped.
            if net.prefixlen < 24:
                return []
                
            return [ip.compressed for ip in net.hosts()]
            
        parsed = ipaddress.ip_address(candidate)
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
            return []
        return [parsed.compressed]
    except ValueError:
        return []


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


def normalize_indicator(value: str, preferred_type: str | None = None) -> list[tuple[str, str]]:
    results = []
    
    if preferred_type == "ip" or preferred_type is None:
        ips = normalize_ip(value)
        results.extend([(ip, "ip") for ip in ips])
        if results and preferred_type == "ip":
            return results

    if preferred_type == "domain" or preferred_type is None:
        domain = normalize_domain(value)
        if domain:
            results.append((domain, "domain"))

    return results
