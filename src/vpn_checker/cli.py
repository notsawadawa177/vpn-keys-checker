from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path
from typing import Any

import yaml

from .checker import check_nodes
from .collector import collect_nodes
from .exporter import export_all
from .xray_manager import ensure_xray_binary


def _load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vpn_checker",
        description="Collect, verify with Xray-core, and generate Happ VPN subscriptions.",
    )
    p.add_argument(
        "--root",
        type=Path,
        default=Path.cwd(),
        help="Project root directory (default: current working directory)",
    )
    p.add_argument(
        "--max-general",
        type=int,
        default=None,
        help="Override max_candidates_general for faster test runs",
    )
    p.add_argument(
        "--max-whitelist",
        type=int,
        default=None,
        help="Override max_candidates_whitelist for faster test runs",
    )
    p.add_argument(
        "--batch-size",
        type=int,
        default=None,
        help="Override xray_batch_size",
    )
    p.add_argument(
        "--skip-services",
        action="store_true",
        help="Only check base HTTPS connectivity and real Exit IP/country",
    )
    p.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable debug logging",
    )
    return p


async def run_pipeline(args: argparse.Namespace) -> int:
    root: Path = args.root.resolve()
    config_dir = root / "config"
    out_dir = root / "output"
    bin_dir = root / "bin"
    cache_path = root / "cache" / "alive_cache.json"

    sources_cfg = _load_yaml(config_dir / "sources.yaml")
    settings_cfg = _load_yaml(config_dir / "settings.yaml")

    if args.max_general is not None:
        settings_cfg.setdefault("checker", {})["max_candidates_general"] = args.max_general
    if args.max_whitelist is not None:
        settings_cfg.setdefault("checker", {})["max_candidates_whitelist"] = args.max_whitelist
    if args.batch_size is not None:
        settings_cfg.setdefault("checker", {})["xray_batch_size"] = args.batch_size

    xray_bin = ensure_xray_binary(bin_dir)
    nodes, source_stats = await collect_nodes(sources_cfg, settings_cfg, cache_path)
    if not nodes:
        logging.error("No valid proxy nodes collected from any source!")
        return 1

    results = await check_nodes(
        nodes=nodes,
        xray_bin=xray_bin,
        settings_cfg=settings_cfg,
        skip_services=args.skip_services,
    )

    stats = export_all(
        results=results,
        all_collected_nodes=nodes,
        source_stats=source_stats,
        settings_cfg=settings_cfg,
        out_dir=out_dir,
        cache_path=cache_path,
    )

    logging.info("=== SUMMARY ===")
    logging.info(
        "Collected=%d | Tested=%d | Alive=%d | Universal=%d | YT=%d | AI=%d | WL=%d | all.txt=%d",
        stats["collected_unique"],
        stats["tested_xray"],
        stats["alive_total"],
        stats["categories"]["universal"],
        stats["categories"]["youtube"],
        stats["categories"]["ai"],
        stats["categories"]["whitelist_verified"],
        stats["categories"]["all_mix"],
    )
    top_countries = list(stats["countries_all"].items())[:15]
    logging.info("Top countries: %s", ", ".join(f"{k}:{v}" for k, v in top_countries))
    return 0


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    raise SystemExit(asyncio.run(run_pipeline(args)))


if __name__ == "__main__":
    main()
