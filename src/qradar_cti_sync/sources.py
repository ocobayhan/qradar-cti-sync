from __future__ import annotations

import csv
import io
import ssl
from dataclasses import dataclass
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from qradar_cti_sync.models import IOCRecord, SourceConfig
from qradar_cti_sync.normalizers import normalize_indicator


Parser = Callable[[str, "SourceDefinition"], list[IOCRecord]]


@dataclass(frozen=True, slots=True)
class SourceDefinition:
    name: str
    url: str
    parser: Parser
    indicator_hint: str
    default_weight: int = 60
    default_interval_seconds: int = 3600


def _build_record(source: str, value: str, hint: str, confidence: int) -> IOCRecord | None:
    normalized = normalize_indicator(value, preferred_type=hint)
    if not normalized:
        return None
    normalized_value, indicator_type = normalized
    return IOCRecord(
        value=normalized_value,
        indicator_type=indicator_type,
        source=source,
        confidence=confidence,
        raw_value=value,
    )


def parse_plain_lines(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        record = _build_record(definition.name, line, definition.indicator_hint, definition.default_weight)
        if record:
            records.append(record)
    return records


def parse_csv_column(content: str, definition: SourceDefinition) -> list[IOCRecord]:
    records: list[IOCRecord] = []
    reader = csv.reader(io.StringIO(content))
    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        for value in row:
            value = value.strip()
            if "://" in value or "." in value:
                record = _build_record(
                    definition.name, value, definition.indicator_hint, definition.default_weight
                )
                if record:
                    records.append(record)
                    break
    return records


BUILTIN_SOURCES: dict[str, SourceDefinition] = {
    "abuse_ch_feodo_ip_blocklist": SourceDefinition(
        name="abuse_ch_feodo_ip_blocklist",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        parser=parse_csv_column,
        indicator_hint="ip",
        default_weight=75,
    ),
    "abuse_ch_sslbl_ip_blocklist": SourceDefinition(
        name="abuse_ch_sslbl_ip_blocklist",
        url="https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
        parser=parse_csv_column,
        indicator_hint="ip",
        default_weight=70,
    ),
    "abuse_ch_urlhaus_online": SourceDefinition(
        name="abuse_ch_urlhaus_online",
        url="https://urlhaus.abuse.ch/downloads/csv_online/",
        parser=parse_csv_column,
        indicator_hint="domain",
        default_weight=65,
    ),
    "openphish_feed": SourceDefinition(
        name="openphish_feed",
        url="https://openphish.com/feed.txt",
        parser=parse_plain_lines,
        indicator_hint="domain",
        default_weight=65,
        default_interval_seconds=1800,
    ),
}


class SourceClient:
    def __init__(self, timeout: int = 30, verify_tls: bool = True) -> None:
        self.timeout = timeout
        self.verify_tls = verify_tls

    def fetch(self, config: SourceConfig) -> list[IOCRecord]:
        definition = BUILTIN_SOURCES[config.name]
        request = Request(definition.url, headers={"User-Agent": "qradar-cti-sync/0.1.0"})
        context = ssl.create_default_context()
        if not self.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        try:
            with urlopen(request, timeout=self.timeout, context=context) as response:
                content = response.read().decode("utf-8", errors="replace")
        except (HTTPError, URLError) as exc:
            raise RuntimeError(f"Source fetch failed for {config.name}: {exc}") from exc
        records = definition.parser(content, definition)
        for record in records:
            record.confidence = max(record.confidence, config.weight)
        return records
