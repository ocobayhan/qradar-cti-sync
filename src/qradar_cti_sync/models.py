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
class QRadarTargetConfig:
    name: str
    base_url: str
    api_token: str
    api_version: str = "16.0"
    verify_tls: bool = True


@dataclass(slots=True)
class PublishRule:
    name: str
    indicator_type: str
    reference_set: str
    target_name: str = "primary"
    enabled: bool = True
    min_confidence: int = 50
    min_source_matches: int = 1
    source_names: list[str] = field(default_factory=list)
    time_to_live: str = "7 days"
    timeout_type: str = "LAST_SEEN"


@dataclass(slots=True)
class AppConfig:
    qradar: QRadarConfig
    sources: list[SourceConfig]
    qradar_targets: list[QRadarTargetConfig] = field(default_factory=list)
    publish_rules: list[PublishRule] = field(default_factory=list)
    poll_interval_seconds: int = 600
    output_dir: str = "state"
    min_confidence: int = 50
    ip_min_source_matches: int = 1
    domain_min_source_matches: int = 1
    publish_mode: str = "qradar"
    file_output_path: str = "state/published_iocs.txt"
    reference_refresh_interval_seconds: int = 1800

    def __post_init__(self) -> None:
        if not self.qradar_targets:
            self.qradar_targets = [
                QRadarTargetConfig(
                    name="primary",
                    base_url=self.qradar.base_url,
                    api_token=self.qradar.api_token,
                    api_version=self.qradar.api_version,
                    verify_tls=self.qradar.verify_tls,
                )
            ]
        if not self.publish_rules:
            self.publish_rules = [
                PublishRule(
                    name="Default IP",
                    indicator_type="ip",
                    reference_set=self.qradar.ip_reference_set,
                    target_name=self.qradar_targets[0].name,
                    min_confidence=self.min_confidence,
                    min_source_matches=self.ip_min_source_matches,
                    time_to_live=self.qradar.time_to_live,
                    timeout_type=self.qradar.timeout_type,
                ),
                PublishRule(
                    name="Default Domain",
                    indicator_type="domain",
                    reference_set=self.qradar.domain_reference_set,
                    target_name=self.qradar_targets[0].name,
                    min_confidence=self.min_confidence,
                    min_source_matches=self.domain_min_source_matches,
                    time_to_live=self.qradar.time_to_live,
                    timeout_type=self.qradar.timeout_type,
                ),
            ]

    @property
    def output_path(self) -> Path:
        return Path(self.output_dir)

    def to_dict(self) -> dict[str, Any]:
        return {
            "qradar": asdict(self.qradar),
            "sources": [asdict(item) for item in self.sources],
            "qradar_targets": [asdict(item) for item in self.qradar_targets],
            "publish_rules": [asdict(item) for item in self.publish_rules],
            "poll_interval_seconds": self.poll_interval_seconds,
            "output_dir": self.output_dir,
            "min_confidence": self.min_confidence,
            "ip_min_source_matches": self.ip_min_source_matches,
            "domain_min_source_matches": self.domain_min_source_matches,
            "publish_mode": self.publish_mode,
            "file_output_path": self.file_output_path,
            "reference_refresh_interval_seconds": self.reference_refresh_interval_seconds,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "AppConfig":
        qradar = QRadarConfig(**payload["qradar"])
        sources = [SourceConfig(**item) for item in payload["sources"]]
        qradar_targets = [
            QRadarTargetConfig(**item)
            for item in payload.get("qradar_targets", [])
        ] or [
            QRadarTargetConfig(
                name="primary",
                base_url=qradar.base_url,
                api_token=qradar.api_token,
                api_version=qradar.api_version,
                verify_tls=qradar.verify_tls,
            )
        ]
        publish_rules = [
            PublishRule(**item)
            for item in payload.get("publish_rules", [])
        ] or [
            PublishRule(
                name="Default IP",
                indicator_type="ip",
                reference_set=qradar.ip_reference_set,
                target_name="primary",
                min_confidence=payload.get("min_confidence", 50),
                min_source_matches=payload.get("ip_min_source_matches", 1),
                time_to_live=qradar.time_to_live,
                timeout_type=qradar.timeout_type,
            ),
            PublishRule(
                name="Default Domain",
                indicator_type="domain",
                reference_set=qradar.domain_reference_set,
                target_name="primary",
                min_confidence=payload.get("min_confidence", 50),
                min_source_matches=payload.get("domain_min_source_matches", 1),
                time_to_live=qradar.time_to_live,
                timeout_type=qradar.timeout_type,
            ),
        ]
        return cls(
            qradar=qradar,
            sources=sources,
            qradar_targets=qradar_targets,
            publish_rules=publish_rules,
            poll_interval_seconds=payload.get("poll_interval_seconds", 600),
            output_dir=payload.get("output_dir", "state"),
            min_confidence=payload.get("min_confidence", 50),
            ip_min_source_matches=payload.get("ip_min_source_matches", 1),
            domain_min_source_matches=payload.get("domain_min_source_matches", 1),
            publish_mode=payload.get("publish_mode", "qradar"),
            file_output_path=payload.get("file_output_path", "state/published_iocs.txt"),
            reference_refresh_interval_seconds=payload.get("reference_refresh_interval_seconds", 1800),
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
