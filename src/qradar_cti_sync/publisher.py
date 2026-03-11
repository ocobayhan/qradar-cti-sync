from __future__ import annotations

from pathlib import Path

from qradar_cti_sync.models import AppConfig
from qradar_cti_sync.qradar import QRadarClient


class Publisher:
    def publish(self, config: AppConfig, ip_values: list[str], domain_values: list[str]) -> tuple[int, int]:
        raise NotImplementedError


class QRadarPublisher(Publisher):
    def __init__(self, client: QRadarClient) -> None:
        self.client = client

    def publish(self, config: AppConfig, ip_values: list[str], domain_values: list[str]) -> tuple[int, int]:
        self.client.ensure_reference_set(
            config.qradar.ip_reference_set,
            element_type="IP",
            time_to_live=config.qradar.time_to_live,
            timeout_type=config.qradar.timeout_type,
        )
        self.client.ensure_reference_set(
            config.qradar.domain_reference_set,
            element_type="ALN",
            time_to_live=config.qradar.time_to_live,
            timeout_type=config.qradar.timeout_type,
        )
        published_ip_count = self.client.add_values(config.qradar.ip_reference_set, ip_values, "qradar-cti-sync")
        published_domain_count = self.client.add_values(
            config.qradar.domain_reference_set,
            domain_values,
            "qradar-cti-sync",
        )
        return published_ip_count, published_domain_count


class FilePublisher(Publisher):
    def publish(self, config: AppConfig, ip_values: list[str], domain_values: list[str]) -> tuple[int, int]:
        output_path = Path(config.file_output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        lines = ["[ip]"]
        lines.extend(ip_values)
        lines.append("")
        lines.append("[domain]")
        lines.extend(domain_values)
        lines.append("")
        output_path.write_text("\n".join(lines), encoding="utf-8")
        return len(ip_values), len(domain_values)
