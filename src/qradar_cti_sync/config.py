from __future__ import annotations

import json
from getpass import getpass
from pathlib import Path

from qradar_cti_sync.models import AppConfig, QRadarConfig, SourceConfig
from qradar_cti_sync.sources import BUILTIN_SOURCES


def save_config(config: AppConfig, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(config.to_dict(), indent=2), encoding="utf-8")


def load_config(path: Path) -> AppConfig:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return AppConfig.from_dict(payload)


def prompt_bool(prompt: str, default: bool) -> bool:
    suffix = "Y/n" if default else "y/N"
    answer = input(f"{prompt} [{suffix}]: ").strip().lower()
    if not answer:
        return default
    return answer in {"y", "yes", "e", "evet"}


def prompt_int(prompt: str, default: int) -> int:
    answer = input(f"{prompt} [{default}]: ").strip()
    return int(answer) if answer else default


def prompt_choice(prompt: str, choices: set[str], default: str) -> str:
    answer = input(f"{prompt} [{default}]: ").strip().lower()
    if not answer:
        return default
    if answer not in choices:
        raise ValueError(f"Unsupported choice: {answer}")
    return answer


def build_config_interactively() -> AppConfig:
    print("QRadar CTI Sync initialization")
    base_url = input("QRadar base URL (example: https://qradar.local): ").strip().rstrip("/")
    api_token = getpass("QRadar SEC token: ").strip()
    api_version = input("QRadar API version [16.0]: ").strip() or "16.0"
    verify_tls = prompt_bool("Verify TLS certificates", True)
    ip_reference_set = input("IP reference set name [CTI_IP_IOCS]: ").strip() or "CTI_IP_IOCS"
    domain_reference_set = (
        input("Domain reference set name [CTI_DOMAIN_IOCS]: ").strip() or "CTI_DOMAIN_IOCS"
    )
    time_to_live = input("Reference set TTL [7 days]: ").strip() or "7 days"
    poll_interval_seconds = prompt_int("Sync interval in seconds", 3600)
    min_confidence = prompt_int("Minimum confidence to publish", 50)
    ip_min_source_matches = prompt_int("Minimum source matches for IP indicators", 1)
    domain_min_source_matches = prompt_int("Minimum source matches for domain indicators", 1)
    output_dir = input("State directory [state]: ").strip() or "state"
    publish_mode = prompt_choice("Publish mode (qradar/file)", {"qradar", "file"}, "qradar")
    file_output_path = input("Local file output path [state/published_iocs.txt]: ").strip() or "state/published_iocs.txt"

    print("\nSelect sources by number, separated with commas:")
    source_names = list(BUILTIN_SOURCES)
    for index, name in enumerate(source_names, start=1):
        definition = BUILTIN_SOURCES[name]
        print(f"  {index}. {name} ({definition.indicator_hint})")
    selection = input("Sources [1,2,3,4]: ").strip() or "1,2,3,4"

    selected_sources: list[SourceConfig] = []
    for token in selection.split(","):
        candidate = token.strip()
        if not candidate:
            continue
        source_name = source_names[int(candidate) - 1]
        definition = BUILTIN_SOURCES[source_name]
        selected_sources.append(
            SourceConfig(
                name=source_name,
                weight=definition.default_weight,
                min_confidence=definition.default_weight,
                interval_seconds=definition.default_interval_seconds,
            )
        )

    return AppConfig(
        qradar=QRadarConfig(
            base_url=base_url,
            api_token=api_token,
            api_version=api_version,
            verify_tls=verify_tls,
            ip_reference_set=ip_reference_set,
            domain_reference_set=domain_reference_set,
            time_to_live=time_to_live,
        ),
        sources=selected_sources,
        poll_interval_seconds=poll_interval_seconds,
        output_dir=output_dir,
        min_confidence=min_confidence,
        ip_min_source_matches=ip_min_source_matches,
        domain_min_source_matches=domain_min_source_matches,
        publish_mode=publish_mode,
        file_output_path=file_output_path,
    )
