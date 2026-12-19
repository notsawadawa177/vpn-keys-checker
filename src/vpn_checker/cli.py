from __future__ import annotations

import argparse
import asyncio
import logging
from pathlib import Path
from typing import Any

import yaml

from .checker import check_nodes
from .collector import collect_nodes, load_ru_verified_pool, load_streak_map
from .exporter import export_all, export_ru_pool
from .xray_manager import ensure_xray_binary


def _load_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise SystemExit(f"Failed to load YAML config {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise SystemExit(f"YAML config {path} must have a mapping at root")
    return data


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
        "--stage",
        choices=("full", "ru", "github"),
        default="full",
        help=(
            "Execution stage: 'ru' = Russia Stage-1 128KB anti-TSPU precheck; "
            "'github' = Stage-2 service/country checks (uses cache/ru_verified.json if fresh); "
            "'full' = standalone single-stage run"
        ),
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
    ru_pool_path = root / "cache" / "ru_verified.json"

    sources_cfg = _load_yaml(config_dir / "sources.yaml")
    settings_cfg = _load_yaml(config_dir / "settings.yaml")

    if args.max_general is not None and args.max_general > 0:
        settings_cfg.setdefault("checker", {})["max_candidates_general"] = args.max_general
    if args.max_whitelist is not None and args.max_whitelist > 0:
        settings_cfg.setdefault("checker", {})["max_candidates_whitelist"] = args.max_whitelist
    if args.batch_size is not None and args.batch_size > 0:
        settings_cfg.setdefault("checker", {})["xray_batch_size"] = args.batch_size

    xray_bin = ensure_xray_binary(bin_dir)

    # --- STAGE 1: RUSSIA ANTI-TSPU PRE-CHECK (runs on SourceCraft / GitVerse / RU node) ---
    if args.stage == "ru":
        nodes, _ = await collect_nodes(sources_cfg, settings_cfg, cache_path)
        if not nodes:
            logging.error("No valid proxy nodes collected from sources!")
            return 1
        results = await check_nodes(
            nodes=nodes,
            xray_bin=xray_bin,
            settings_cfg=settings_cfg,
            skip_services=True,
            ru_check_mode=True,
        )
        payload = export_ru_pool(results=results, out_dir=out_dir)
        logging.info(
            "=== RU STAGE SUMMARY === Collected=%d | Tested=%d | RU_Alive=%d",
            len(nodes),
            payload["tested_xray"],
            payload["ru_alive"],
        )
        return 0

    # --- STAGE 2 (GITHUB) OR FULL STANDALONE RUN ---
    ru_pool_used = False
    ru_pool_status = "Прямой сбор из РФ-источников (full)"
    nodes = []
    source_stats: dict[str, int] = {}
    chk_cfg = settings_cfg.get("checker", {})
    ru_min_alive = int(chk_cfg.get("ru_pool_min_alive", 25))

    if args.stage == "github":
        proto_cfg = settings_cfg.get("protocols", {})
        wl_cfg = settings_cfg.get("whitelist_heuristics", {})
        ru_ttl = float(chk_cfg.get("ru_pool_ttl_hours", 14))
        ru_min_nodes = int(chk_cfg.get("ru_pool_min_nodes", 30))
        raw_vless_tr = proto_cfg.get("allowed_vless_transports")
        nodes, ru_pool_status = load_ru_verified_pool(
            ru_pool_path=ru_pool_path,
            ttl_hours=ru_ttl,
            min_nodes=ru_min_nodes,
            allowed_protocols=set(proto_cfg.get("allowed", ["vless", "hysteria2"])),
            require_tls_or_reality=bool(proto_cfg.get("require_tls_or_reality", True)),
            wl_suffixes=tuple(wl_cfg.get("sni_suffixes", [])),
            wl_excludes=tuple(wl_cfg.get("exclude_sni", [])),
            blocked_sni=tuple(proto_cfg.get("blocked_sni", [])),
            require_reality_for_vless=bool(proto_cfg.get("require_reality_for_vless", False)),
            allowed_vless_transports=set(raw_vless_tr) if raw_vless_tr else None,
        )
        if nodes:
            ru_pool_used = True
            source_stats = {"ru_verified_pool": len(nodes)}
            # Attach historical stability streaks from alive_cache.json onto ru-pool nodes
            ttl_h = float(chk_cfg.get("cache_ttl_hours", 48))
            streak_map = load_streak_map(cache_path, ttl_h)
            if streak_map:
                for n in nodes:
                    n.alive_streak = streak_map.get(n.fingerprint, 0)
        else:
            logging.warning("RU pool failover activated: %s", ru_pool_status)

    if not nodes:
        nodes, source_stats = await collect_nodes(sources_cfg, settings_cfg, cache_path)

    if not nodes:
        logging.error("No valid proxy nodes collected from any source!")
        return 1

    results = await check_nodes(
        nodes=nodes,
        xray_bin=xray_bin,
        settings_cfg=settings_cfg,
        skip_services=args.skip_services,
        ru_check_mode=False,
    )

    # Condition 3 of failover: if ru-pool yielded too few surviving nodes, top up from curated RU sources
    if args.stage == "github" and ru_pool_used:
        alive_from_ru = sum(1 for r in results if r.alive)
        if alive_from_ru < ru_min_alive:
            logging.warning(
                "Only %d alive nodes survived from ru-pool (< %d); topping up from curated RU sources...",
                alive_from_ru,
                ru_min_alive,
            )
            fallback_nodes, fb_stats = await collect_nodes(sources_cfg, settings_cfg, cache_path)
            tested_fps = {n.fingerprint for n in nodes}
            extra_nodes = [n for n in fallback_nodes if n.fingerprint not in tested_fps]
            if extra_nodes:
                extra_results = await check_nodes(
                    nodes=extra_nodes,
                    xray_bin=xray_bin,
                    settings_cfg=settings_cfg,
                    skip_services=args.skip_services,
                    ru_check_mode=False,
                )
                nodes.extend(extra_nodes)
                results.extend(extra_results)
                source_stats.update(fb_stats)
                ru_pool_status = (
                    f"Гибрид (из ru-pool выжило {alive_from_ru} < {ru_min_alive} → добор из РФ-источников)"
                )

    configured_sources = [
        str(s["name"])
        for bucket in ("general", "whitelist")
        for s in (sources_cfg.get(bucket) or [])
        if isinstance(s, dict) and s.get("name")
    ]

    stats = export_all(
        results=results,
        all_collected_nodes=nodes,
        source_stats=source_stats,
        settings_cfg=settings_cfg,
        out_dir=out_dir,
        cache_path=cache_path,
        ru_pool_used=ru_pool_used,
        ru_pool_status=ru_pool_status,
        configured_sources=configured_sources,
        history_path=root / "cache" / "source_history.json",
    )

    logging.info("=== SUMMARY (ru_pool=%s) ===", ru_pool_used)
    logging.info(
        "Collected=%d | Tested=%d | Alive=%d | Universal=%d | Games=%d | YT=%d | AI=%d | WL=%d | all.txt=%d",
        stats["collected_unique"],
        stats["tested_xray"],
        stats["alive_total"],
        stats["categories"]["universal"],
        stats["categories"]["games"],
        stats["categories"]["youtube"],
        stats["categories"]["ai"],
        stats["categories"]["whitelist_verified"],
        stats["categories"]["all_mix"],
    )
    top_countries = list(stats["countries_all"].items())[:15]
    logging.info("Top countries: %s", ", ".join(f"{k}:{v}" for k, v in top_countries))
    # Allow aiohttp SSL transports to close cleanly before the event loop exits
    await asyncio.sleep(0.25)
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
