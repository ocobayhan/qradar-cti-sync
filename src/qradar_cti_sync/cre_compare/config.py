from __future__ import annotations

import os

_TRUTHY = {"1", "true", "yes", "on"}


def cre_enabled() -> bool:
    return os.environ.get("QRADAR_CTI_SYNC_CRE_ENABLED", "").strip().lower() in _TRUTHY


def cre_port() -> int:
    return int(os.environ.get("QRADAR_CTI_SYNC_CRE_PORT", "8081"))


def cre_max_collector_workers() -> int:
    return int(os.environ.get("QRADAR_CTI_SYNC_CRE_MAX_WORKERS", "5"))
