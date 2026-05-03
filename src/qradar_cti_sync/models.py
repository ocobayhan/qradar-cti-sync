from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class SourceConfig:
    name: str
    enabled: bool = True
    weight: int = 50
    min_confidence: int = 50
    interval_seconds: int = 3600


@dataclass(slots=True)
class QRadarConfig:
    base_url: str
    api_token: str
    api_version: str = "16.0"
    verify_tls: bool = True
    ip_reference_set: str = "CTI_IP_IOCS"
    domain_reference_set: str = "CTI_DOMAIN_IOCS"
    time_to_live: str = "7 days"
    timeout_type: str = "LAST_SEEN"


@dataclass(slots=True)
class AppConfig:
    qradar: QRadarConfig
    sources: list[SourceConfig]
    poll_interval_seconds: int = 3600
    output_dir: str = "state"
    min_confidence: int = 50
    ip_min_source_matches: int = 1
    domain_min_source_matches: int = 1
    publish_mode: str = "qradar"
    file_output_path: str = "state/published_iocs.txt"

    @property
    def output_path(self) -> Path:
        return Path(self.output_dir)

    def to_dict(self) -> dict[str, Any]:
        return {
            "qradar": asdict(self.qradar),
            "sources": [asdict(item) for item in self.sources],
            "poll_interval_seconds": self.poll_interval_seconds,
            "output_dir": self.output_dir,
            "min_confidence": self.min_confidence,
            "ip_min_source_matches": self.ip_min_source_matches,
            "domain_min_source_matches": self.domain_min_source_matches,
            "publish_mode": self.publish_mode,
            "file_output_path": self.file_output_path,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "AppConfig":
        qradar = QRadarConfig(**payload["qradar"])
        sources = [SourceConfig(**item) for item in payload["sources"]]
        return cls(
            qradar=qradar,
            sources=sources,
            poll_interval_seconds=payload.get("poll_interval_seconds", 3600),
            output_dir=payload.get("output_dir", "state"),
            min_confidence=payload.get("min_confidence", 50),
            ip_min_source_matches=payload.get("ip_min_source_matches", 1),
            domain_min_source_matches=payload.get("domain_min_source_matches", 1),
            publish_mode=payload.get("publish_mode", "qradar"),
            file_output_path=payload.get("file_output_path", "state/published_iocs.txt"),
        )


@dataclass(slots=True)
class IOCRecord:
    value: str
    indicator_type: str
    source: str
    confidence: int
    raw_value: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class AggregatedIOC:
    value: str
    indicator_type: str
    confidence: int
    sources: set[str] = field(default_factory=set)

    def add(self, record: IOCRecord) -> None:
        self.sources.add(record.source)
        self.confidence = max(self.confidence, record.confidence)
