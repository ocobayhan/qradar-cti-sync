from __future__ import annotations

import argparse

# NOTE: this module's top-level imports must stay free of fastapi/uvicorn
# specifically -- qradar_cti_sync.cli imports add_cre_subcommands()
# unconditionally just to build the "cre" subcommand's --help text, so this
# module has to be importable even in a base install without the [cre]
# extras. sqlalchemy is no longer part of that constraint (it's a base
# dependency now, via qradar_cti_sync.db/instance_registry) -- only
# cre_compare.app (fastapi/uvicorn) still needs a lazy, inside-the-function
# import, which _command_serve below does, mirroring how
# qradar_cti_sync.cli.command_web() lazily imports web.py.


def add_cre_subcommands(subparsers: argparse._SubParsersAction) -> None:
    add_instance_parser = subparsers.add_parser("add-instance", help="Register (or update) a QRadar instance")
    add_instance_parser.add_argument("--name", required=True)
    add_instance_parser.add_argument("--base-url", required=True)
    add_instance_parser.add_argument(
        "--token",
        default=None,
        help="API token, encrypted at rest immediately (shell history/process-list caveats apply, same as any "
        "CLI secret flag). Omit to set it later from the Gelişmiş tab's Token field instead.",
    )
    add_instance_parser.add_argument("--api-version", default="16.0")
    add_instance_parser.add_argument("--no-verify-tls", action="store_true")
    add_instance_parser.add_argument("--sync-interval-minutes", type=int, default=60)

    subparsers.add_parser("list-instances", help="List registered QRadar instances")

    collect_parser = subparsers.add_parser("collect", help="Run one collection pass")
    collect_parser.add_argument("--instance", help="Only collect this instance (by name); default: all enabled")

    serve_parser = subparsers.add_parser("serve", help="Run the CRE Comparator API standalone (dev)")
    serve_parser.add_argument("--host", default="0.0.0.0")
    serve_parser.add_argument("--port", type=int, default=None, help="Default: QRADAR_CTI_SYNC_CRE_PORT or 8081")


def dispatch_cre_command(args: argparse.Namespace) -> int:
    if args.cre_command == "add-instance":
        return _command_add_instance(args)
    if args.cre_command == "list-instances":
        return _command_list_instances()
    if args.cre_command == "collect":
        return _command_collect(args)
    if args.cre_command == "serve":
        return _command_serve(args)
    print(f"Unknown cre command: {args.cre_command}")
    return 2


def _command_add_instance(args: argparse.Namespace) -> int:
    from qradar_cti_sync.db import default_session_factory
    from qradar_cti_sync.instance_registry import add_or_update_instance, get_instance_by_name, set_instance_token

    factory = default_session_factory()
    with factory() as session:
        action = "Updated" if get_instance_by_name(session, args.name) is not None else "Added"
        instance = add_or_update_instance(
            session,
            name=args.name,
            base_url=args.base_url,
            api_version=args.api_version,
            verify_tls=not args.no_verify_tls,
            sync_interval_minutes=args.sync_interval_minutes,
        )
        if args.token:
            set_instance_token(session, instance, args.token)
        session.commit()
    print(f"{action} instance '{args.name}'" + (" with token" if args.token else " (no token set -- add one from the Gelişmiş tab)"))
    return 0


def _command_list_instances() -> int:
    from qradar_cti_sync.db import default_session_factory
    from qradar_cti_sync.instance_registry import list_instances

    factory = default_session_factory()
    with factory() as session:
        instances = list_instances(session)
        if not instances:
            print("No instances registered. Use 'cre add-instance' to add one.")
            return 0
        for inst in instances:
            status = "enabled" if inst.enabled else "disabled"
            token_status = "set" if inst.encrypted_token else "not set"
            last = inst.last_collected_at.isoformat() if inst.last_collected_at else "never"
            error = f" (last error: {inst.last_error})" if inst.last_error else ""
            print(
                f"{inst.name} [{status}] {inst.base_url} token={token_status} "
                f"last_collected={last}{error}"
            )
    return 0


def _command_collect(args: argparse.Namespace) -> int:
    from qradar_cti_sync.cre_compare.collector import collect_all, collect_instance
    from qradar_cti_sync.db import default_session_factory
    from qradar_cti_sync.instance_registry import get_instance_by_name

    factory = default_session_factory()
    if args.instance:
        with factory() as session:
            instance = get_instance_by_name(session, args.instance)
            if instance is None:
                print(f"No instance named '{args.instance}'")
                return 1
            instance_id = instance.id
        results = [collect_instance(factory, instance_id)]
    else:
        results = collect_all(factory)

    if not results:
        print("No enabled instances to collect. Use 'cre add-instance' first.")
        return 0

    exit_code = 0
    for result in results:
        if result.error:
            print(f"{result.instance_name}: FAILED - {result.error}")
            exit_code = 1
            continue
        section_errors = [
            e for e in (result.rules.error, result.building_blocks.error, result.reference_sets.error) if e
        ]
        print(
            f"{result.instance_name}: "
            f"rules {result.rules.fetched} fetched/{result.rules.changed} changed, "
            f"building_blocks {result.building_blocks.fetched}/{result.building_blocks.changed} changed, "
            f"reference_sets {result.reference_sets.fetched}/{result.reference_sets.changed} changed"
        )
        for err in section_errors:
            print(f"  section error: {err}")
        if section_errors:
            exit_code = 1
    return exit_code


def _command_serve(args: argparse.Namespace) -> int:
    from qradar_cti_sync.cre_compare.app import run_cre_server
    from qradar_cti_sync.cre_compare.config import cre_port

    port = args.port or cre_port()
    run_cre_server(host=args.host, port=port)
    return 0
