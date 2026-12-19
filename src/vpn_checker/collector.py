from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from pathlib import Path
from typing import Any

from urllib.parse import urlsplit

import aiohttp

from .models import ProxyNode
from .parser import extract_uris, parse_uri

logger = logging.getLogger(__name__)

MAX_SOURCE_BYTES = 16 * 1024 * 1024  # 16 MB guard against oversized source responses

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


def _redact_url(url: str) -> str:
    try:
        p = urlsplit(url)
        return f"{p.scheme}://{p.netloc}{p.path}"
    except Exception:
        return "<invalid-url>"


async def _fetch_text(
    session: aiohttp.ClientSession,
    url: str,
    timeout_sec: float = 15.0,
) -> str:
    if not url:
        logger.warning("Skipping empty source URL")
        return ""
    safe_url = _redact_url(url)
    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=timeout_sec),
            headers={"User-Agent": USER_AGENT},
            max_redirects=5,
        ) as resp:
            if resp.status != 200:
                logger.warning("HTTP %s fetching %s", resp.status, safe_url)
                return ""
            chunks = bytearray()
            async for chunk in resp.content.iter_chunked(65536):
                chunks.extend(chunk)
                if len(chunks) > MAX_SOURCE_BYTES:
                    logger.warning("Source %s exceeded %d bytes; truncating", safe_url, MAX_SOURCE_BYTES)
                    break
            return chunks.decode("utf-8", errors="ignore")
    except Exception as exc:
        logger.warning("Failed fetching %s: %s", safe_url, exc)
        return ""


async def _fetch_telegram_channel(
    session: aiohttp.ClientSession,
    channel: str,
    pages: int,
    sem: asyncio.Semaphore,
    delay_sec: float,
    timeout_sec: float,
) -> list[str]:
    uris: list[str] = []
    before_id: str | None = None
    visited_before: set[str] = set()
    channel_clean = channel.lstrip("@").strip()
    if not channel_clean:
        return uris
    before_re = re.compile(rf'href="/s/{re.escape(channel_clean)}\?before=(\d+)"')

    for page_idx in range(max(1, pages)):
        url = f"https://t.me/s/{channel_clean}"
        if before_id:
            url += f"?before={before_id}"

        async with sem:
            html_text = await _fetch_text(session, url, timeout_sec=timeout_sec)

        if delay_sec > 0 and page_idx + 1 < pages:
            await asyncio.sleep(delay_sec)

        if not html_text:
            break

        page_uris = extract_uris(html_text)
        uris.extend(page_uris)

        if page_idx + 1 < pages:
            m = before_re.search(html_text)
            if m and m.group(1) not in visited_before:
                before_id = m.group(1)
                visited_before.add(before_id)
            else:
                break

    return uris


def load_ru_verified_pool(
    ru_pool_path: Path,
    ttl_hours: float,
    min_nodes: int,
    allowed_protocols: set[str],
    require_tls_or_reality: bool,
    wl_suffixes: tuple[str, ...],
    wl_excludes: tuple[str, ...],
    blocked_sni: tuple[str, ...] = (),
    require_reality_for_vless: bool = False,
    allowed_vless_transports: set[str] | None = None,
) -> tuple[list[ProxyNode], str]:
    """Load Russia-verified proxy nodes produced by Stage 1 (SourceCraft / GitVerse RU runner).

    Returns (nodes, status_message). Empty list triggers automatic fallback to curated RU sources.
    """
    if not ru_pool_path.exists():
        return [], "РЕЗЕРВ (файл ru-pool отсутствует → прямой сбор из РФ-источников)"
    try:
        data = json.loads(ru_pool_path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("Failed reading RU pool %s: %s", ru_pool_path, exc)
        return [], f"РЕЗЕРВ (ошибка чтения ru-pool: {type(exc).__name__} → прямой сбор)"

    if not isinstance(data, dict):
        return [], "РЕЗЕРВ (некорректный формат ru-pool → прямой сбор)"

    try:
        updated_at = float(data.get("updated_at") or 0)
    except (ValueError, TypeError):
        return [], "РЕЗЕРВ (некорректная метка времени ru-pool → прямой сбор)"
    delta_hours = (time.time() - updated_at) / 3600.0
    if delta_hours < -1.0:
        logger.warning("RU verified pool %s has future timestamp (%.1fh)", ru_pool_path, delta_hours)
        return [], f"РЕЗЕРВ (некорректная будущая дата в ru-pool → прямой сбор)"
    age_hours = max(0.0, delta_hours)
    if age_hours > ttl_hours:
        logger.warning(
            "RU verified pool %s is stale (%.1fh old > TTL %.1fh), switching to fallback",
            ru_pool_path,
            age_hours,
            ttl_hours,
        )
        return [], f"РЕЗЕРВ (ru-pool устарел: {age_hours:.1f}ч > {ttl_hours:.0f}ч → прямой сбор)"

    raw_nodes = data.get("nodes")
    if not isinstance(raw_nodes, list):
        return [], "РЕЗЕРВ (ru-pool без списка nodes → прямой сбор)"

    nodes: list[ProxyNode] = []
    seen: set[str] = set()
    for entry in raw_nodes:
        if not isinstance(entry, dict):
            continue
        raw_uri = entry.get("raw_uri")
        if not isinstance(raw_uri, str) or not raw_uri:
            continue
        is_wl_src = bool(entry.get("is_whitelist_source", False))
        try:
            node = parse_uri(
                raw_uri,
                allowed_protocols=allowed_protocols,
                require_tls_or_reality=require_tls_or_reality,
                wl_suffixes=wl_suffixes,
                wl_excludes=wl_excludes,
                # Enforce toxic SNI filter on general nodes, but keep curated WL relays intact
                blocked_sni=() if is_wl_src else blocked_sni,
                require_reality_for_vless=require_reality_for_vless,
                allowed_vless_transports=allowed_vless_transports,
            )
        except Exception as exc:
            logger.debug("Skipping malformed ru-pool entry: %s", exc)
            continue
        if not node or node.fingerprint in seen:
            continue
        seen.add(node.fingerprint)
        node.is_whitelist_source = is_wl_src
        try:
            node.source_priority = int(entry.get("source_priority", 1) or 1)
        except (ValueError, TypeError):
            node.source_priority = 1
        try:
            node.ru_latency_ms = int(entry.get("ru_latency_ms", 99999) or 99999)
        except (ValueError, TypeError):
            node.ru_latency_ms = 99999
        srcs = entry.get("sources")
        if isinstance(srcs, list):
            node.sources.update(str(s) for s in srcs if s)
        else:
            node.sources.add("ru_pool")
        nodes.append(node)

    if len(nodes) < min_nodes:
        logger.warning(
            "RU verified pool has too few nodes (%d < %d), switching to fallback",
            len(nodes),
            min_nodes,
        )
        return [], f"РЕЗЕРВ (в ru-pool мало нод: {len(nodes)} < {min_nodes} → прямой сбор)"

    status = f"Активен (возраст {age_hours:.1f}ч, {len(nodes)} нод, 128КБ анти-ТСПУ)"
    logger.info("Loaded %d Russia-verified nodes from %s (age=%.1fh)", len(nodes), ru_pool_path, age_hours)
    return nodes, status


def load_streak_map(cache_path: Path, ttl_hours: float = 48.0) -> dict[str, int]:
    """Read {fingerprint: alive_streak} from alive_cache.json to prioritize long-lived nodes."""
    if not cache_path.exists():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
        return {}
    cutoff = time.time() - ttl_hours * 3600
    streaks: dict[str, int] = {}
    for entry in data["nodes"]:
        if not isinstance(entry, dict):
            continue
        try:
            if float(entry.get("last_seen_alive") or 0) < cutoff:
                continue
            fp = str(entry.get("fingerprint") or "").strip()
            if fp:
                streaks[fp] = int(entry.get("streak", 1) or 1)
        except (ValueError, TypeError):
            continue
    return streaks


def load_cached_nodes(
    cache_path: Path,
    ttl_hours: float,
    allowed_protocols: set[str],
    require_tls_or_reality: bool,
    wl_suffixes: tuple[str, ...],
    wl_excludes: tuple[str, ...],
    blocked_sni: tuple[str, ...] = (),
    require_reality_for_vless: bool = False,
    allowed_vless_transports: set[str] | None = None,
) -> dict[str, ProxyNode]:
    """Load recently alive nodes from cache so temporary source outages don't lose them."""
    if not cache_path.exists():
        return {}

    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("Failed reading cache %s: %s", cache_path, exc)
        return {}

    now = time.time()
    cutoff = now - ttl_hours * 3600
    nodes: dict[str, ProxyNode] = {}

    raw_nodes = data.get("nodes") if isinstance(data, dict) else None
    if not isinstance(raw_nodes, list):
        return {}
    for entry in raw_nodes:
        if not isinstance(entry, dict):
            continue
        try:
            ts = float(entry.get("last_seen_alive") or 0)
        except (ValueError, TypeError):
            continue
        if ts < cutoff:
            continue
        raw_uri = entry.get("raw_uri")
        if not isinstance(raw_uri, str) or not raw_uri:
            continue
        is_wl_src = bool(entry.get("is_whitelist_source", False))
        try:
            node = parse_uri(
                raw_uri,
                allowed_protocols=allowed_protocols,
                require_tls_or_reality=require_tls_or_reality,
                wl_suffixes=wl_suffixes,
                wl_excludes=wl_excludes,
                # Match collect_nodes: keep curated WL relays intact while blocking toxic SNIs on general
                blocked_sni=() if is_wl_src else blocked_sni,
                require_reality_for_vless=require_reality_for_vless,
                allowed_vless_transports=allowed_vless_transports,
            )
        except Exception:
            continue
        if not node:
            continue
        node.from_cache = True
        node.last_seen_alive = ts
        try:
            node.alive_streak = int(entry.get("streak", 1) or 1)
            node.source_priority = int(entry.get("source_priority", 2) or 2)
        except (ValueError, TypeError):
            node.alive_streak = 1
            node.source_priority = 2
        node.is_whitelist_source = is_wl_src
        srcs = entry.get("sources")
        if isinstance(srcs, list):
            node.sources.update(str(s) for s in srcs if s)
        else:
            node.sources.add("cache")
        nodes[node.fingerprint] = node

    logger.info("Loaded %d fresh cached nodes (TTL=%sh)", len(nodes), ttl_hours)
    return nodes


async def collect_nodes(
    sources_cfg: dict[str, Any],
    settings_cfg: dict[str, Any],
    cache_path: Path,
) -> tuple[list[ProxyNode], dict[str, int]]:
    """Collect, parse, filter, and deduplicate proxy nodes from all configured sources."""
    proto_cfg = settings_cfg.get("protocols", {})
    allowed_protocols = set(proto_cfg.get("allowed", ["vless", "hysteria2"]))
    require_tls = bool(proto_cfg.get("require_tls_or_reality", True))
    require_reality_vless = bool(proto_cfg.get("require_reality_for_vless", False))
    raw_vless_tr = proto_cfg.get("allowed_vless_transports")
    allowed_vless_tr = set(raw_vless_tr) if raw_vless_tr else None

    wl_cfg = settings_cfg.get("whitelist_heuristics", {})
    wl_suffixes = tuple(wl_cfg.get("sni_suffixes", []))
    wl_excludes = tuple(wl_cfg.get("exclude_sni", []))
    blocked_sni = tuple(proto_cfg.get("blocked_sni", []))

    tg_cfg = settings_cfg.get("telegram", {})
    tg_sem = asyncio.Semaphore(int(tg_cfg.get("concurrency", 3)))
    tg_delay = float(tg_cfg.get("delay_sec", 0.4))
    tg_timeout = float(tg_cfg.get("timeout_sec", 12.0))

    cache_ttl = float(settings_cfg.get("checker", {}).get("cache_ttl_hours", 48))
    nodes_by_fp = load_cached_nodes(
        cache_path=cache_path,
        ttl_hours=cache_ttl,
        allowed_protocols=allowed_protocols,
        require_tls_or_reality=require_tls,
        wl_suffixes=wl_suffixes,
        wl_excludes=wl_excludes,
        blocked_sni=blocked_sni,
        require_reality_for_vless=require_reality_vless,
        allowed_vless_transports=allowed_vless_tr,
    )

    source_stats: dict[str, int] = {}

    all_entries: list[tuple[str, dict[str, Any]]] = []
    for item in sources_cfg.get("general", []) or []:
        all_entries.append(("general", item))
    for item in sources_cfg.get("whitelist", []) or []:
        all_entries.append(("whitelist", item))

    connector = aiohttp.TCPConnector(limit=25, ssl=True)
    async with aiohttp.ClientSession(connector=connector) as session:

        async def _process_source(bucket: str, src: dict[str, Any]) -> tuple[str, str, int, list[str]]:
            name = str(src.get("name", "unnamed"))
            stype = str(src.get("type", "github_raw"))
            priority = int(src.get("priority", 1 if bucket == "whitelist" else 2))
            if stype == "github_raw":
                url = str(src.get("url", "")).strip()
                text = await _fetch_text(session, url, timeout_sec=18.0)
                return bucket, name, priority, extract_uris(text)
            if stype == "telegram":
                channel = str(src.get("channel", "")).strip()
                pages = int(src.get("pages", 1))
                uris = await _fetch_telegram_channel(
                    session, channel, pages, tg_sem, tg_delay, tg_timeout
                )
                return bucket, name, priority, uris
            logger.warning("Unknown source type %r for %s", stype, name)
            return bucket, name, priority, []

        results = await asyncio.gather(
            *(_process_source(bucket, src) for bucket, src in all_entries),
            return_exceptions=True,
        )

    total_raw = 0
    for res in results:
        if isinstance(res, Exception):
            logger.warning("Source fetch error: %s", res)
            continue
        bucket, name, priority, uris = res
        total_raw += len(uris)
        accepted = 0
        for uri in uris:
            is_wl_src = bucket == "whitelist"
            try:
                node = parse_uri(
                    uri,
                    allowed_protocols=allowed_protocols,
                    require_tls_or_reality=require_tls,
                    wl_suffixes=wl_suffixes,
                    wl_excludes=wl_excludes,
                    # Keep curated whitelist sources intact; filter toxic SNIs from general pool
                    blocked_sni=() if is_wl_src else blocked_sni,
                    require_reality_for_vless=require_reality_vless,
                    allowed_vless_transports=allowed_vless_tr,
                )
            except Exception as exc:
                logger.debug("Skipping malformed URI from %s: %s", name, exc)
                continue
            if not node:
                continue
            accepted += 1
            existing = nodes_by_fp.get(node.fingerprint)
            if existing:
                existing.sources.add(name)
                existing.source_priority = min(existing.source_priority, priority)
                if is_wl_src:
                    existing.is_whitelist_source = True
            else:
                node.sources.add(name)
                node.source_priority = priority
                node.is_whitelist_source = is_wl_src
                nodes_by_fp[node.fingerprint] = node

        source_stats[name] = accepted
        logger.info("Source %-28s [%s/p%d]: %d raw -> %d valid", name, bucket, priority, len(uris), accepted)

    nodes = list(nodes_by_fp.values())
    # Prioritize: RU-verified priority=1 -> cached alive -> higher streak -> whitelist -> better DPI -> multi-source
    nodes.sort(
        key=lambda n: (
            n.source_priority,
            0 if n.from_cache else 1,
            -min(n.alive_streak, 10),
            0 if n.is_whitelist else 1,
            n.dpi_rank,
            -min(len(n.sources), 4),
            n.fingerprint,
        )
    )
    logger.info(
        "Collected %d raw URIs -> %d unique valid nodes (WL candidates: %d)",
        total_raw,
        len(nodes),
        sum(1 for n in nodes if n.is_whitelist),
    )
    return nodes, source_stats
