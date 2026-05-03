from __future__ import annotations

import argparse
import json
from pathlib import Path

from qradar_cti_sync.config import build_config_interactively, load_config, save_config
from qradar_cti_sync.publisher import FilePublisher, QRadarPublisher
from qradar_cti_sync.qradar import QRadarClient
from qradar_cti_sync.sources import SourceClient
from qradar_cti_sync.sync import run_scheduler, run_sync_cycle


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="qradar-cti-sync")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="Create config interactively")
    init_parser.add_argument(
        "--output",
        default="config/qradar_cti_sync.json",
        help="Path to write the generated config file",
    )

    run_parser = subparsers.add_parser("run", help="Run one sync cycle or start scheduler")
    run_parser.add_argument("--config", default="config/qradar_cti_sync.json", help="Config file path")
    run_parser.add_argument("--once", action="store_true", help="Run a single sync cycle and exit")
    run_parser.add_argument("--dry-run", action="store_true", help="Do not write indicators to QRadar")

    web_parser = subparsers.add_parser("web", help="Start the local web UI")
    web_parser.add_argument("--config", default="config/qradar_cti_sync.json", help="Config file path")
    web_parser.add_argument("--host", default="127.0.0.1", help="Bind address")
    web_parser.add_argument("--port", default=8080, type=int, help="Bind port")

    list_parser = subparsers.add_parser("list-sources", help="Show built-in sources")
    list_parser.add_argument("--json", action="store_true", help="Output source list as JSON")
    return parser


def command_init(output: str) -> int:
    config = build_config_interactively()
    destination = Path(output)
    save_config(config, destination)
    print(f"Config written to {destination}")
    return 0


def command_list_sources(as_json: bool) -> int:
    from qradar_cti_sync.sources import BUILTIN_SOURCES

    payload = [
        {
            "name": item.name,
            "url": item.url,
            "indicator_hint": item.indicator_hint,
            "default_weight": item.default_weight,
            "default_interval_seconds": item.default_interval_seconds,
        }
        for item in BUILTIN_SOURCES.values()
    ]
    if as_json:
        print(json.dumps(payload, indent=2))
        return 0
    for item in payload:
        print(f"{item['name']}: {item['indicator_hint']} -> {item['url']}")
    return 0


def command_run(config_path: str, once: bool, dry_run: bool) -> int:
    config = load_config(Path(config_path))
    source_client = SourceClient(verify_tls=config.qradar.verify_tls)
    publisher = None
    if config.publish_mode == "qradar":
        qradar_client = QRadarClient(
            base_url=config.qradar.base_url,
            api_token=config.qradar.api_token,
            api_version=config.qradar.api_version,
            verify_tls=config.qradar.verify_tls,
        )
        publisher = QRadarPublisher(qradar_client)
    elif config.publish_mode == "file":
        publisher = FilePublisher()
    else:
        raise ValueError(f"Unsupported publish mode: {config.publish_mode}")
    if once:
        result = run_sync_cycle(config, source_client, publisher, dry_run=dry_run)
        print(json.dumps(result, indent=2))
        return 0
    if publisher is None:
        raise ValueError("Publisher could not be created")
    run_scheduler(config, source_client, publisher, dry_run=dry_run)
    return 0


def command_web(config_path: str, host: str, port: int) -> int:
    from qradar_cti_sync.web import run_web_server

    run_web_server(Path(config_path), host, port)
    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "init":
        return command_init(args.output)
    if args.command == "run":
        return command_run(args.config, args.once, args.dry_run)
    if args.command == "web":
        return command_web(args.config, args.host, args.port)
    if args.command == "list-sources":
        return command_list_sources(args.json)
    parser.error(f"Unknown command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
