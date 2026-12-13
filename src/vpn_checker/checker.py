from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp_socks import ProxyConnector

from .models import CheckResult, ProxyNode
from .xray_manager import XrayBatchRunner

logger = logging.getLogger(__name__)

BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
}


async def _tcp_probe(host: str, port: int, timeout_sec: float, sem: asyncio.Semaphore) -> bool:
    async with sem:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout_sec,
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except Exception:
            return False


async def prefilter_tcp(
    nodes: list[ProxyNode],
    timeout_sec: float = 2.0,
    concurrency: int = 300,
) -> list[ProxyNode]:
    """Quickly eliminate unreachable TCP host:port nodes before Xray probing.

    UDP protocols (Hysteria2) bypass TCP probing and are kept intact.
    """
    sem = asyncio.Semaphore(concurrency)
    udp_nodes = [n for n in nodes if n.is_udp]
    tcp_nodes = [n for n in nodes if not n.is_udp]

    # Deduplicate (host, port) probes so identical endpoints are checked once
    endpoints = list({(n.host, n.port) for n in tcp_nodes})
    tasks = [_tcp_probe(h, p, timeout_sec, sem) for h, p in endpoints]
    results = await asyncio.gather(*tasks)
    reachable = {ep for ep, ok in zip(endpoints, results) if ok}

    alive_tcp = [n for n in tcp_nodes if (n.host, n.port) in reachable]
    logger.info(
        "TCP prefilter: %d/%d TCP reachable (+ %d UDP/Hy2 kept)",
        len(alive_tcp),
        len(tcp_nodes),
        len(udp_nodes),
    )
    return alive_tcp + udp_nodes


def _make_proxy_session(port: int, timeout_sec: float) -> aiohttp.ClientSession:
    connector = ProxyConnector.from_url(
        f"socks5://127.0.0.1:{port}",
        rdns=True,
        ssl=False,
    )
    return aiohttp.ClientSession(
        connector=connector,
        timeout=aiohttp.ClientTimeout(total=timeout_sec, connect=min(timeout_sec, 3.5)),
        headers=BROWSER_HEADERS,
        # Google Gemini sends >8KB Content-Security-Policy headers
        max_line_size=65536,
        max_field_size=65536,
    )


async def _probe_ru_payload(
    port: int,
    timeout_sec: float,
    min_bytes: int = 65536,
) -> tuple[bool, int, str, str, str]:
    """Russia Stage-1 probe: verify tunnel transfers >= 64KB to defeat TSPU 16KB throttling."""
    t0 = time.perf_counter()
    # Endpoints that reliably serve >= 64KB over HTTPS through any working tunnel
    test_urls = (
        f"https://speed.cloudflare.com/__down?bytes={min_bytes}",
        "https://raw.githubusercontent.com/XTLS/Xray-core/main/README.md",
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    )
    try:
        async with _make_proxy_session(port, max(timeout_sec, 6.0)) as session:
            for url in test_urls:
                try:
                    t_req = time.perf_counter()
                    async with session.get(url) as resp:
                        if resp.status != 200:
                            continue
                        received = 0
                        async for chunk in resp.content.iter_chunked(16384):
                            received += len(chunk)
                            if received >= min_bytes:
                                latency_ms = int((time.perf_counter() - t_req) * 1000)
                                return True, latency_ms, "", "XX", ""
                except Exception:
                    continue
            return False, 99999, "", "XX", "ru_payload_failed"
    except Exception as exc:
        return False, 99999, "", "XX", type(exc).__name__


async def _probe_base(port: int, timeout_sec: float) -> tuple[bool, int, str, str, str]:
    """Verify real HTTPS traffic through proxy and obtain latency + real exit IP/country."""
    t0 = time.perf_counter()
    try:
        async with _make_proxy_session(port, timeout_sec) as session:
            # Primary: Cloudflare trace returns both real exit IP and ISO country in ~200 bytes
            try:
                async with session.get("https://www.cloudflare.com/cdn-cgi/trace") as resp:
                    if resp.status == 200:
                        text = await resp.text(errors="ignore")
                        latency_ms = int((time.perf_counter() - t0) * 1000)
                        kv = {}
                        for line in text.splitlines():
                            if "=" in line:
                                k, v = line.split("=", 1)
                                kv[k.strip()] = v.strip()
                        ip = kv.get("ip", "")
                        loc = kv.get("loc", "XX").upper()
                        if ip:
                            return True, latency_ms, ip, loc, ""
            except Exception:
                pass

            # Fallback: gstatic generate_204 + optional ipinfo/ip-api lookup
            t1 = time.perf_counter()
            async with session.get("https://www.gstatic.com/generate_204") as resp:
                if resp.status in (200, 204):
                    latency_ms = int((time.perf_counter() - t1) * 1000)
                    ip, loc = "", "XX"
                    try:
                        async with session.get(
                            "http://ip-api.com/json/?fields=status,countryCode,query",
                            timeout=aiohttp.ClientTimeout(total=3.0),
                        ) as geo_resp:
                            if geo_resp.status == 200:
                                geo = await geo_resp.json(content_type=None)
                                if geo.get("status") == "success":
                                    ip = str(geo.get("query", ""))
                                    loc = str(geo.get("countryCode", "XX")).upper()
                    except Exception:
                        pass
                    if loc == "XX":
                        try:
                            async with session.get(
                                "https://ipinfo.io/country",
                                timeout=aiohttp.ClientTimeout(total=3.0),
                            ) as geo2:
                                if geo2.status == 200:
                                    cc2 = (await geo2.text(errors="ignore")).strip().upper()
                                    if len(cc2) == 2 and cc2.isalpha():
                                        loc = cc2
                        except Exception:
                            pass
                    return True, latency_ms, ip, loc, ""
                return False, 99999, "", "XX", f"http_{resp.status}"
    except Exception as exc:
        return False, 99999, "", "XX", type(exc).__name__


async def _check_youtube(session: aiohttp.ClientSession) -> tuple[bool, str, float]:
    """Check YouTube reachability, absence of bot-check wall, and minimal download speed."""
    try:
        t0 = time.perf_counter()
        async with session.get("https://www.youtube.com/watch?v=dQw4w9WgXcQ") as resp:
            if resp.status != 200:
                return False, f"http_{resp.status}", 0.0
            final_url = str(resp.url).lower()
            if "sorry/index" in final_url or "consent.google" in final_url and False:
                return False, "google_captcha", 0.0

            # Read up to ~80 KB to inspect bot markers and estimate throughput
            chunks = bytearray()
            target_bytes = 80 * 1024
            async for chunk in resp.content.iter_chunked(16384):
                chunks.extend(chunk)
                if len(chunks) >= target_bytes:
                    break
            elapsed = max(time.perf_counter() - t0, 0.01)
            kbps = (len(chunks) / 1024.0) / elapsed
            body = chunks.decode("utf-8", errors="ignore").lower()

            bot_markers = (
                "sign in to confirm you’re not a bot",
                "sign in to confirm you're not a bot",
                "unusual traffic from your computer network",
                "our systems have detected unusual traffic",
            )
            if any(m in body for m in bot_markers):
                return False, "bot_check", kbps
            if "ytinitialplayerresponse" in body or "youtube" in body:
                return True, "ok", round(kbps, 1)
            return False, "unexpected_body", round(kbps, 1)
    except Exception as exc:
        return False, type(exc).__name__, 0.0


async def _check_gemini(
    session: aiohttp.ClientSession,
    country: str,
    ai_blocked: set[str],
) -> tuple[bool, str]:
    if country in ai_blocked or country == "XX":
        return False, f"geo_{country}"
    try:
        # Check web endpoint without auto-redirects to avoid EU consent/app redirect loops
        # and to cleanly detect Google IP CAPTCHA (sorry/index) or region blocks.
        async with session.get("https://gemini.google.com/", allow_redirects=False) as resp:
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "").lower()
                if "sorry/index" in loc:
                    return False, "google_captcha"
                if "unsupported" in loc or "/faq" in loc:
                    return False, "geo_redirect"
                if any(
                    ok_host in loc
                    for ok_host in ("gemini.google.com", "accounts.google.com", "consent.google.com")
                ):
                    return True, "ok_redirect"
                return False, "unexpected_redirect"

            if resp.status != 200:
                return False, f"http_{resp.status}"

            body = (await resp.content.read(32768)).decode("utf-8", errors="ignore").lower()
            blocked_markers = (
                "gemini isn't currently supported in your country",
                "gemini is not currently supported in your country",
                "not available in your country",
                "unsupported region",
                "unusual traffic from your computer network",
            )
            if any(m in body for m in blocked_markers):
                return False, "geo_blocked"
            return True, "ok"
    except Exception as exc:
        return False, type(exc).__name__


async def _check_chatgpt(
    session: aiohttp.ClientSession,
    country: str,
    ai_blocked: set[str],
) -> tuple[bool, str]:
    if country in ai_blocked:
        return False, f"geo_{country}"
    try:
        # 1. OpenAI API endpoint reliably distinguishes clean IP (401 JSON) vs geoblock/CF ban (403)
        async with session.get("https://api.openai.com/v1/models") as resp:
            body = (await resp.content.read(8192)).decode("utf-8", errors="ignore").lower()
            if "unsupported_country_region_territory" in body:
                return False, "geo_blocked"
            if resp.status == 403 and ("cloudflare" in body or "access denied" in body or "cf-" in body):
                return False, "cf_403"
            if resp.status not in (200, 401):
                return False, f"api_http_{resp.status}"

        # 2. Web frontend sanity check (ensure chatgpt.com isn't hard-blocked with 403)
        async with session.get("https://chatgpt.com/cdn-cgi/trace") as resp2:
            if resp2.status == 403:
                return False, "web_403"
        return True, "ok"
    except Exception as exc:
        return False, type(exc).__name__


async def _check_instagram(session: aiohttp.ClientSession) -> tuple[bool, str]:
    try:
        async with session.get("https://www.instagram.com/", allow_redirects=True) as resp:
            if resp.status in (403, 429):
                return False, f"http_{resp.status}"
            if resp.status >= 500:
                return False, f"http_{resp.status}"
            body = (await resp.content.read(24576)).decode("utf-8", errors="ignore").lower()
            if "please wait a few minutes before you try again" in body:
                return False, "rate_limited"
            if "instagram" in body or resp.status in (200, 301, 302):
                return True, "ok"
            return False, "unexpected"
    except Exception as exc:
        return False, type(exc).__name__


async def _check_discord(session: aiohttp.ClientSession, country: str) -> tuple[bool, str]:
    if country == "RU":
        return False, "geo_RU"
    try:
        async with session.get("https://discord.com/api/v10/gateway") as resp:
            if resp.status != 200:
                return False, f"http_{resp.status}"
            body = (await resp.content.read(4096)).decode("utf-8", errors="ignore")
            if "gateway.discord.gg" in body:
                return True, "ok"
            return False, "bad_gateway_json"
    except Exception as exc:
        return False, type(exc).__name__


async def _check_twitch(session: aiohttp.ClientSession) -> tuple[bool, str]:
    try:
        async with session.get("https://www.twitch.tv/", allow_redirects=True) as resp:
            if resp.status in (403, 418, 429) or resp.status >= 500:
                return False, f"http_{resp.status}"
            body = (await resp.content.read(24576)).decode("utf-8", errors="ignore").lower()
            if "your browser is not currently supported" in body:
                return False, "ip_blocked"
            if "twitch" in body or resp.status == 200:
                return True, "ok"
            return False, "unexpected"
    except Exception as exc:
        return False, type(exc).__name__


async def _probe_services_for_node(
    result: CheckResult,
    port: int,
    timeout_sec: float,
    ai_blocked: set[str],
    sem: asyncio.Semaphore,
) -> None:
    async with sem:
        try:
            async with _make_proxy_session(port, timeout_sec) as session:
                yt_task = asyncio.create_task(_check_youtube(session))
                gem_task = asyncio.create_task(_check_gemini(session, result.country, ai_blocked))
                gpt_task = asyncio.create_task(_check_chatgpt(session, result.country, ai_blocked))
                ig_task = asyncio.create_task(_check_instagram(session))
                dc_task = asyncio.create_task(_check_discord(session, result.country))
                tw_task = asyncio.create_task(_check_twitch(session))

                yt_ok, yt_note, yt_kbps = await yt_task
                gem_ok, gem_note = await gem_task
                gpt_ok, gpt_note = await gpt_task
                ig_ok, ig_note = await ig_task
                dc_ok, dc_note = await dc_task
                tw_ok, tw_note = await tw_task

                result.youtube_kbps = yt_kbps
                result.services = {
                    "youtube": yt_ok,
                    "gemini": gem_ok,
                    "chatgpt": gpt_ok,
                    "instagram": ig_ok,
                    "discord": dc_ok,
                    "twitch": tw_ok,
                }
                result.service_notes = {
                    "youtube": yt_note,
                    "gemini": gem_note,
                    "chatgpt": gpt_note,
                    "instagram": ig_note,
                    "discord": dc_note,
                    "twitch": tw_note,
                }
        except Exception as exc:
            logger.debug("Service probe error on %s: %s", result.node.fingerprint, exc)


def _select_diverse_pool(pool: list[ProxyNode], limit: int) -> list[ProxyNode]:
    """Select up to `limit` nodes while guaranteeing non-VLESS protocols (Hy2/Trojan/VMess) get sampled."""
    if limit <= 0 or len(pool) <= limit:
        return pool
    # Reserve up to 15% of slots for non-vless protocols (Hysteria2, Trojan, VMess)
    secondary = [n for n in pool if n.protocol != "vless"]
    primary = [n for n in pool if n.protocol == "vless"]
    sec_quota = min(len(secondary), max(20, int(limit * 0.15)))
    prim_quota = limit - sec_quota
    chosen = primary[:prim_quota] + secondary[:sec_quota]
    if len(chosen) < limit:
        used = {n.fingerprint for n in chosen}
        for n in pool:
            if n.fingerprint not in used:
                chosen.append(n)
                if len(chosen) >= limit:
                    break
    return chosen


async def check_nodes(
    nodes: list[ProxyNode],
    xray_bin: Path,
    settings_cfg: dict[str, Any],
    skip_services: bool = False,
    ru_check_mode: bool = False,
) -> list[CheckResult]:
    """Run full multi-stage verification: TCP prefilter -> Xray batches -> service checks."""
    chk_cfg = settings_cfg.get("checker", {})
    ai_blocked = set(settings_cfg.get("ai_blocked_countries", ["RU", "BY", "CN", "HK", "IR"]))
    ru_payload_bytes = int(chk_cfg.get("ru_payload_bytes", 65536))

    # Cap candidates while keeping whitelist and general pools balanced & protocol-diverse
    max_gen = int(chk_cfg.get("max_candidates_general", 2000))
    max_wl = int(chk_cfg.get("max_candidates_whitelist", 1200))
    wl_pool = _select_diverse_pool([n for n in nodes if n.is_whitelist], max_wl)
    gen_pool = _select_diverse_pool([n for n in nodes if not n.is_whitelist], max_gen)
    candidates = wl_pool + gen_pool

    logger.info(
        "Candidates selected for checking: %d total (%d WL + %d general) [mode=%s]",
        len(candidates),
        len(wl_pool),
        len(gen_pool),
        "RU-64KB" if ru_check_mode else "FULL",
    )

    # Stage 1: fast TCP prefilter
    tcp_alive = await prefilter_tcp(
        candidates,
        timeout_sec=float(chk_cfg.get("tcp_timeout_sec", 2.0)),
        concurrency=int(chk_cfg.get("tcp_concurrency", 300)),
    )

    batch_size = int(chk_cfg.get("xray_batch_size", 180))
    base_port = int(chk_cfg.get("xray_base_port", 20000))
    startup_wait = float(chk_cfg.get("xray_startup_wait_sec", 2.5))
    base_timeout = float(chk_cfg.get("base_timeout_sec", 4.5))
    svc_timeout = float(chk_cfg.get("service_timeout_sec", 6.5))
    svc_concurrency = int(chk_cfg.get("service_concurrency", 120))
    max_latency = int(chk_cfg.get("max_latency_ms", 4500))
    if ru_check_mode:
        max_latency = max(max_latency, 7000)

    all_results: list[CheckResult] = []
    total_batches = (len(tcp_alive) + batch_size - 1) // batch_size

    for b_idx in range(total_batches):
        batch = tcp_alive[b_idx * batch_size : (b_idx + 1) * batch_size]
        logger.info("Batch %d/%d: testing %d nodes via Xray-core...", b_idx + 1, total_batches, len(batch))

        async with XrayBatchRunner(
            xray_bin=xray_bin,
            nodes=batch,
            base_port=base_port,
            startup_wait=startup_wait,
        ) as mapping:
            if not mapping:
                continue

            # Stage 2: RU 64KB anti-TSPU check OR base HTTPS + Exit IP check
            if ru_check_mode:
                base_tasks = [
                    _probe_ru_payload(port, max(base_timeout, 6.5), ru_payload_bytes)
                    for _, port in mapping
                ]
            else:
                base_tasks = [_probe_base(port, base_timeout) for _, port in mapping]
            base_outcomes = await asyncio.gather(*base_tasks)

            batch_alive: list[tuple[CheckResult, int]] = []
            for (node, port), (ok, latency, ip, country, err) in zip(mapping, base_outcomes):
                is_ok = ok and latency <= max_latency
                res = CheckResult(
                    node=node,
                    alive=is_ok,
                    latency_ms=latency if is_ok else 99999,
                    exit_ip=ip,
                    country=country,
                    error=err if not is_ok else "",
                )
                all_results.append(res)
                if is_ok:
                    batch_alive.append((res, port))

            logger.info(
                "Batch %d/%d: %d/%d passed %s check",
                b_idx + 1,
                total_batches,
                len(batch_alive),
                len(mapping),
                "RU 64KB" if ru_check_mode else "base HTTPS",
            )

            # Stage 3: service checks on alive nodes while Xray batch is still up
            if batch_alive and not skip_services and not ru_check_mode:
                sem = asyncio.Semaphore(svc_concurrency)
                await asyncio.gather(
                    *(
                        _probe_services_for_node(res, port, svc_timeout, ai_blocked, sem)
                        for res, port in batch_alive
                    )
                )

    alive_total = sum(1 for r in all_results if r.alive)
    logger.info("Verification complete: %d alive out of %d tested via Xray", alive_total, len(all_results))
    return all_results
