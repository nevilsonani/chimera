"""Operator CLI: ``chimera <command>``.

A thin command surface over the same container the API uses, for the operations
a human runs out of band: create the schema, seed the demo org/targets, serve
the API, run a worker, run the self-benchmark, and drive a demo scan to
completion from the terminal.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from chimera.core.config import get_settings
from chimera.core.logging import configure_logging, get_logger

log = get_logger(__name__)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="chimera", description="Chimera operator CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="create database schema")
    sub.add_parser("seed", help="seed demo organisation, targets, and an API key")
    sub.add_parser("benchmark", help="run the scanner self-evaluation benchmark")
    p_serve = sub.add_parser("serve", help="run the API server")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--reload", action="store_true")
    sub.add_parser("worker", help="run a background worker")
    p_demo = sub.add_parser("demo-scan", help="run a demo scan end to end against a demo target")
    p_demo.add_argument("--variant", choices=["vulnerable", "hardened"], default="vulnerable")
    p_demo.add_argument("--mode", choices=["smoke", "standard", "deep"], default="standard")
    p_config = sub.add_parser("check-config", help="validate runtime configuration")

    args = parser.parse_args(argv)
    settings = get_settings()
    configure_logging(settings)

    if args.command == "serve":
        return _serve(args, settings)
    return asyncio.run(_dispatch_async(args, settings))


async def _dispatch_async(args, settings) -> int:
    if args.command == "init-db":
        return await _init_db(settings)
    if args.command == "seed":
        return await _seed(settings)
    if args.command == "benchmark":
        return await _benchmark(settings)
    if args.command == "worker":
        return await _worker(settings)
    if args.command == "demo-scan":
        return await _demo_scan(settings, args.variant, args.mode)
    if args.command == "check-config":
        problems = settings.validate_for_runtime()
        if problems:
            print("configuration problems:")
            for p in problems:
                print(f"  - {p}")
            return 1
        print("configuration OK")
        return 0
    return 1


async def _init_db(settings) -> int:
    from chimera.infrastructure.crypto.encryption import build_cipher
    from chimera.infrastructure.db.base import Database

    db = Database(settings)
    await db.create_all()
    await db.dispose()
    print("schema created")
    return 0


async def _seed(settings) -> int:
    from chimera.seed.demo_seed import seed_demo

    result = await seed_demo(settings)
    print(json.dumps(result, indent=2))
    return 0


async def _benchmark(settings) -> int:
    from chimera.application.container import Container
    from chimera.application.eval.benchmark import BenchmarkRunner

    container = Container.build(settings)
    try:
        result = await BenchmarkRunner(container.adjudicator).run()
        print(json.dumps(result.summary, indent=2))
        passed = result.report.precision >= 0.9 and result.report.recall >= 0.9
        print("\nBENCHMARK", "PASS" if passed else "NEEDS ATTENTION")
        return 0 if passed else 2
    finally:
        await container.aclose()


async def _worker(settings) -> int:
    from chimera.workers.runner import _main

    await _main()
    return 0


async def _demo_scan(settings, variant: str, mode: str) -> int:
    from chimera.seed.demo_seed import run_demo_scan

    result = await run_demo_scan(settings, variant=variant, mode=mode)
    print(json.dumps(result, indent=2, default=str))
    return 0


def _serve(args, settings) -> int:
    import uvicorn

    uvicorn.run(
        "chimera.api.app:app",
        host=args.host or settings.host,
        port=args.port or settings.port,
        reload=args.reload,
        log_config=None,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
