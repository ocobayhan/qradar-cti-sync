from __future__ import annotations

from pathlib import Path

from sqlalchemy.orm import Session

from qradar_cti_sync import instance_registry
from qradar_cti_sync.models import AggregatedIOC, AppConfig
from qradar_cti_sync.qradar import QRadarClient


class Publisher:
    def publish(self, config: AppConfig, ip_values: list[str], domain_values: list[str]) -> tuple[int, int]:
        raise NotImplementedError

    def publish_rules(
        self,
        config: AppConfig,
        rule_matches: dict[str, dict[str, AggregatedIOC]],
    ) -> tuple[int, int]:
        ip_values = sorted(
            {
                value
                for rule in config.publish_rules
                if rule.enabled and rule.indicator_type == "ip"
                for value in rule_matches.get(rule.name, {})
            }
        )
        domain_values = sorted(
            {
                value
                for rule in config.publish_rules
                if rule.enabled and rule.indicator_type == "domain"
                for value in rule_matches.get(rule.name, {})
            }
        )
        return self.publish(config, ip_values, domain_values)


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

    def publish_rules(
        self,
        config: AppConfig,
        rule_matches: dict[str, dict[str, AggregatedIOC]],
    ) -> tuple[int, int]:
        # Single-client mode remains for CLI compatibility with the legacy qradar config.
        published_ip_count = 0
        published_domain_count = 0
        for rule in config.publish_rules:
            if not rule.enabled:
                continue
            values = sorted(rule_matches.get(rule.name, {}))
            if not values:
                continue
            element_type = "IP" if rule.indicator_type == "ip" else "ALN"
            self.client.ensure_reference_set(
                rule.reference_set,
                element_type=element_type,
                time_to_live=rule.time_to_live,
                timeout_type=rule.timeout_type,
            )
            count = self.client.add_values(rule.reference_set, values, "qradar-cti-sync")
            if rule.indicator_type == "ip":
                published_ip_count += count
            else:
                published_domain_count += count
        return published_ip_count, published_domain_count


class MultiQRadarPublisher(Publisher):
    def __init__(
        self,
        clients: dict[str, QRadarClient],
        missing_token_instances: dict[str, str] | None = None,
    ) -> None:
        self.clients = clients
        # instance_name -> api_token_env_var, for instances registered in
        # instance_registry but whose token env var isn't set. Distinct from
        # "not in self.clients because the name doesn't exist at all" --
        # publish_rules() skips a rule targeting one of these (an
        # operational gap, expected to be fixed and retried) instead of
        # raising, but still raises for a genuinely unknown target_name
        # (config drift), matching this class's existing behavior.
        self.missing_token_instances = missing_token_instances or {}
        # (rule_name, target_name) pairs skipped on the most recent
        # publish_rules() call because of a missing token -- read by the
        # caller afterward to surface a clear message, not just a log line.
        self.skipped_rules: list[tuple[str, str]] = []

    @classmethod
    def from_registry(cls, session: Session) -> "MultiQRadarPublisher":
        clients: dict[str, QRadarClient] = {}
        missing_token_instances: dict[str, str] = {}
        for instance in instance_registry.list_instances(session, enabled_only=True):
            token = instance_registry.resolve_token(instance)
            if not token:
                missing_token_instances[instance.name] = instance.api_token_env_var
                continue
            clients[instance.name] = QRadarClient(
                base_url=instance.base_url,
                api_token=token,
                api_version=instance.api_version,
                verify_tls=instance.verify_tls,
            )
        return cls(clients, missing_token_instances)

    def publish(self, config: AppConfig, ip_values: list[str], domain_values: list[str]) -> tuple[int, int]:
        if not self.clients:
            raise ValueError("No QRadar instance with a resolvable API token is registered")
        return QRadarPublisher(next(iter(self.clients.values()))).publish(config, ip_values, domain_values)

    def publish_rules(
        self,
        config: AppConfig,
        rule_matches: dict[str, dict[str, AggregatedIOC]],
    ) -> tuple[int, int]:
        self.skipped_rules = []
        published_ip_count = 0
        published_domain_count = 0
        for rule in config.publish_rules:
            if not rule.enabled:
                continue
            client = self.clients.get(rule.target_name)
            if client is None:
                if rule.target_name in self.missing_token_instances:
                    self.skipped_rules.append((rule.name, rule.target_name))
                    continue
                raise ValueError(f"Publish rule target not found: {rule.target_name}")
            values = sorted(rule_matches.get(rule.name, {}))
            if not values:
                continue
            element_type = "IP" if rule.indicator_type == "ip" else "ALN"
            client.ensure_reference_set(
                rule.reference_set,
                element_type=element_type,
                time_to_live=rule.time_to_live,
                timeout_type=rule.timeout_type,
            )
            count = client.add_values(rule.reference_set, values, "qradar-cti-sync")
            if rule.indicator_type == "ip":
                published_ip_count += count
            else:
                published_domain_count += count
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

    def publish_rules(
        self,
        config: AppConfig,
        rule_matches: dict[str, dict[str, AggregatedIOC]],
    ) -> tuple[int, int]:
        output_path = Path(config.file_output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        lines: list[str] = []
        published_ip_count = 0
        published_domain_count = 0
        for rule in config.publish_rules:
            if not rule.enabled:
                continue
            values = sorted(rule_matches.get(rule.name, {}))
            lines.append(f"[{rule.name} -> {rule.target_name}/{rule.reference_set}]")
            lines.extend(values)
            lines.append("")
            if rule.indicator_type == "ip":
                published_ip_count += len(values)
            else:
                published_domain_count += len(values)
        output_path.write_text("\n".join(lines), encoding="utf-8")
        return published_ip_count, published_domain_count
