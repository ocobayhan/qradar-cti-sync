from __future__ import annotations

import argparse
import json
from pathlib import Path

from qradar_cti_sync.config import build_config_interactively, load_config, save_config
from qradar_cti_sync.publisher import FilePublisher, MultiQRadarPublisher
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

    migrate_parser = subparsers.add_parser(
        "migrate-targets",
        help="One-time move of legacy qradar_targets (plaintext tokens) into the shared instance registry",
    )
    migrate_parser.add_argument("--config", default="config/qradar_cti_sync.json", help="Config file path")

    # cre_compare.cli's own top-level imports are dependency-free (no
    # sqlalchemy/fastapi) specifically so this stays safe to import in a
    # base install without the "cre" extras -- see that module's docstring.
    from qradar_cti_sync.cre_compare.cli import add_cre_subcommands

    cre_parser = subparsers.add_parser("cre", help="Multi-instance QRadar CRE rule comparator (requires: pip install 'qradar-cti-sync[cre]')")
    cre_subparsers = cre_parser.add_subparsers(dest="cre_command", required=True)
    add_cre_subcommands(cre_subparsers)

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
        from qradar_cti_sync.db import default_session_factory

        with default_session_factory()() as session:
            publisher = MultiQRadarPublisher.from_registry(session)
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


def command_migrate_targets(config_path: str) -> int:
    from qradar_cti_sync.db import default_session_factory
    from qradar_cti_sync.instance_registry import migrate_legacy_targets

    with default_session_factory()() as session:
        created = migrate_legacy_targets(session, Path(config_path))
    if not created:
        print("Nothing to migrate (no legacy qradar_targets found, or already migrated).")
        return 0
    print(f"Migrated {len(created)} legacy QRadar target(s) into the instance registry.")
    print("Set these environment variables with the real API tokens before publishing:")
    for name, env_var in created:
        print(f"  {name}: {env_var}")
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
    if args.command == "migrate-targets":
        return command_migrate_targets(args.config)
    if args.command == "cre":
        from qradar_cti_sync.cre_compare.cli import dispatch_cre_command

        try:
            return dispatch_cre_command(args)
        except ImportError as exc:
            # sqlalchemy is a base dependency now (qradar_cti_sync.db /
            # instance_registry), so add-instance/list-instances/collect
            # always import cleanly. Only 'serve' can still land here --
            # its nested lazy import of cre_compare.app needs fastapi/
            # uvicorn, which stay behind the [cre] extra.
            print(f"The 'cre' command needs extra dependencies ({exc}). Install with: pip install 'qradar-cti-sync[cre]'")
            return 1
    parser.error(f"Unknown command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
