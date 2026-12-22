from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import socket
import struct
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
        ssl=True,
    )
    return aiohttp.ClientSession(
        connector=connector,
        timeout=aiohttp.ClientTimeout(total=timeout_sec, connect=min(timeout_sec, 4.5)),
        headers=BROWSER_HEADERS,
        # Google Gemini sends >8KB Content-Security-Policy headers
        max_line_size=65536,
        max_field_size=65536,
    )


async def _verify_sustained_bytes(
    session: aiohttp.ClientSession,
    min_bytes: int,
    extra_urls: tuple[str, ...] = (),
) -> tuple[bool, int]:
    """Verify tunnel transfers at least `min_bytes` of raw HTTPS bytes without 16KB/1s stalling."""
    if min_bytes <= 0:
        return True, 0
    # Primary returns exact min_bytes without touching Google before YouTube/Gemini checks;
    # fallbacks are large static assets on independent CDNs with explicit resp.close().
    urls = (
        f"https://speed.cloudflare.com/__down?bytes={min_bytes}",
        "https://cdn.jsdelivr.net/npm/three@0.160.0/build/three.min.js",
        "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.js",
        *extra_urls,
    )
    dl_timeout = aiohttp.ClientTimeout(total=6.5, connect=3.5)
    req_headers = {
        "Accept-Encoding": "identity",
        "Range": f"bytes=0-{min_bytes - 1}",
    }
    for url in urls:
        try:
            t_req = time.perf_counter()
            async with session.get(
                url,
                headers=req_headers,
                timeout=dl_timeout,
            ) as resp:
                if resp.status not in (200, 206):
                    resp.close()
                    continue
                received = 0
                async for chunk in resp.content.iter_chunked(16384):
                    received += len(chunk)
                    if received >= min_bytes:
                        resp.close()
                        return True, int((time.perf_counter() - t_req) * 1000)
                resp.close()
        except Exception:
            continue
    return False, 99999


async def _probe_ru_payload(
    port: int,
    timeout_sec: float,
    min_bytes: int = 131072,
) -> tuple[bool, int, str, str, str]:
    """Russia Stage-1 probe: transfer >= 128KB + verify a fresh 2nd connection survives."""
    try:
        async with _make_proxy_session(port, max(timeout_sec, 7.5)) as session:
            ok_dl, dl_ms = await _verify_sustained_bytes(
                session,
                min_bytes,
                extra_urls=("https://www.youtube.com/watch?v=dQw4w9WgXcQ",),
            )
            if not ok_dl:
                return False, 99999, "", "XX", "ru_payload_failed"

        # Brief pause + brand-new connection catches 1-second drops & strict limitIp kicks
        await asyncio.sleep(0.15)
        async with _make_proxy_session(port, 4.0) as session2:
            for ping_url in (
                "https://www.gstatic.com/generate_204",
                "https://www.cloudflare.com/cdn-cgi/trace",
            ):
                try:
                    t_ping = time.perf_counter()
                    async with session2.get(ping_url) as p_resp:
                        if p_resp.status in (200, 204):
                            rtt_ms = int((time.perf_counter() - t_ping) * 1000)
                            return True, rtt_ms, "", "XX", ""
                except Exception:
                    continue
            return False, 99999, "", "XX", "ru_second_conn_failed"
    except Exception as exc:
        return False, 99999, "", "XX", type(exc).__name__


async def _probe_base(
    port: int,
    timeout_sec: float,
    min_bytes: int = 131072,
) -> tuple[bool, int, str, str, str]:
    """Verify real HTTPS traffic, Exit IP/country, and sustained >=128KB payload transfer."""
    t0 = time.perf_counter()
    try:
        async with _make_proxy_session(port, max(timeout_sec, 5.5)) as session:
            latency_ms = 99999
            ip, loc = "", "XX"
            base_ok = False

            # Primary: Cloudflare trace returns both real exit IP and ISO country in ~200 bytes
            # Keep a crisp 3.5s timeout so nodes with slow/blocked CF fail over quickly
            try:
                async with session.get(
                    "https://www.cloudflare.com/cdn-cgi/trace",
                    timeout=aiohttp.ClientTimeout(total=3.5, connect=2.5),
                ) as resp:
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
                            base_ok = True
            except Exception:
                pass

            # Fallback: gstatic generate_204 + optional ipinfo/ip-api lookup
            if not base_ok:
                t1 = time.perf_counter()
                async with session.get(
                    "https://www.gstatic.com/generate_204",
                    timeout=aiohttp.ClientTimeout(total=3.5, connect=2.5),
                ) as resp:
                    if resp.status not in (200, 204):
                        return False, 99999, "", "XX", f"http_{resp.status}"
                    latency_ms = int((time.perf_counter() - t1) * 1000)
                    base_ok = True
                    try:
                        async with session.get(
                            "https://ipwho.is/",
                            timeout=aiohttp.ClientTimeout(total=3.0),
                        ) as geo_resp:
                            if geo_resp.status == 200:
                                geo = await geo_resp.json(content_type=None)
                                if isinstance(geo, dict) and geo.get("success") is True:
                                    ip = str(geo.get("ip", ""))
                                    loc = str(geo.get("country_code", "XX")).upper()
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

            # Reject ping-only / 1-second-drop / severely throttled nodes before service checks
            if min_bytes > 0:
                ok_dl, _ = await _verify_sustained_bytes(session, min_bytes)
                if not ok_dl:
                    return False, 99999, ip, loc, "base_payload_stalled"

            return True, latency_ms, ip, loc, ""
    except Exception as exc:
        return False, 99999, "", "XX", type(exc).__name__


async def _check_youtube(session: aiohttp.ClientSession) -> tuple[bool, str, float]:
    """Check YouTube reachability, absence of bot-check wall, and body download throughput (KB/s)."""
    try:
        async with session.get(
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            headers={"Accept-Encoding": "identity"},
        ) as resp:
            if resp.status != 200:
                return False, f"http_{resp.status}", 0.0
            final_url = str(resp.url).lower()
            if "sorry/index" in final_url:
                return False, "google_captcha", 0.0

            # Measure pure body download throughput (excludes transatlantic handshake RTT)
            t_dl = time.perf_counter()
            chunks = bytearray()
            target_bytes = 160 * 1024
            async for chunk in resp.content.iter_chunked(16384):
                chunks.extend(chunk)
                if len(chunks) >= target_bytes:
                    break
            elapsed = max(time.perf_counter() - t_dl, 0.01)
            kbps = (len(chunks) / 1024.0) / elapsed
            body = chunks.decode("utf-8", errors="ignore").lower()

            bot_markers = (
                "sign in to confirm you’re not a bot",
                "sign in to confirm you're not a bot",
                "unusual traffic from your computer network",
                "our systems have detected unusual traffic",
            )
            if any(m in body for m in bot_markers):
                return False, "bot_check", round(kbps, 1)
            if "ytinitialplayerresponse" in body or "youtube" in body:
                # Extract GL from the already-fetched chunk as a bonus Google GeoIP cross-check
                yt_gl = _extract_google_gl_from_yt_html(chunks.decode("utf-8", errors="ignore"))
                note = f"ok_gl_{yt_gl}" if yt_gl else "ok"
                return True, note, round(kbps, 1)
            return False, "unexpected_body", round(kbps, 1)
    except Exception as exc:
        return False, type(exc).__name__, 0.0


# Standard Google GDPR consent cookie so EU IPs reach /app instead of consent.google.com
GEMINI_CONSENT_COOKIES = {
    "SOCS": "CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiAo_CmBg",
}


_GOOGLE_SW_GL_RE = re.compile(r'"yt\.sw\.adr"\s*,\s*null\s*,\s*\[\[\["[^"]*"\s*,\s*"([A-Z]{2})"')
_YOUTUBE_HTML_GL_RE = re.compile(r'"(?:INNERTUBE_CONTEXT_GL|GL)"\s*:\s*"([A-Z]{2})"')


def _extract_google_gl_from_sw(text: str) -> str:
    m = _GOOGLE_SW_GL_RE.search(text or "")
    return m.group(1).upper() if m else ""


def _extract_google_gl_from_yt_html(text: str) -> str:
    m = _YOUTUBE_HTML_GL_RE.search(text or "")
    return m.group(1).upper() if m else ""


async def _probe_google_gl(session: aiohttp.ClientSession) -> str:
    """Query Google's own live consumer GeoIP via YouTube's tiny (~3 KB) sw.js_data endpoint.

    Catches foreign VPS IPs (SE/NL/DE/US on Cloudflare) that Google's consumer accounts
    (Gemini, Antigravity, YouTube) actually classify as Russia/blocked.
    """
    try:
        async with session.get(
            "https://www.youtube.com/sw.js_data",
            headers={"Accept-Encoding": "identity"},
            timeout=aiohttp.ClientTimeout(total=4.0, connect=3.0),
        ) as resp:
            if resp.status != 200:
                return ""
            text = (await resp.content.read(8192)).decode("utf-8", errors="ignore")
            return _extract_google_gl_from_sw(text)
    except Exception:
        return ""


async def _check_gemini(
    session: aiohttp.ClientSession,
    country: str,
    ai_blocked: set[str],
) -> tuple[bool, str, str]:
    """Triple Gemini check: Google consumer GeoIP (sw.js_data) + API GeoIP + real /app web shell."""
    if country in ai_blocked or country == "XX":
        return False, f"geo_{country}", ""

    async def _chk_api_geo() -> tuple[bool, str]:
        # Google checks its own IP GeoIP database before validating the API key.
        # Blocked/RU-flagged EU VPS IPs return "User location is not supported for the API use".
        url = "https://generativelanguage.googleapis.com/v1beta/models?key=invalid_geo_probe_key"
        try:
            async with session.get(url) as resp:
                body = (await resp.content.read(2048)).decode("utf-8", errors="ignore").lower()
                if (
                    "location is not supported" in body
                    or "not supported for the api use" in body
                    or "unsupported region" in body
                ):
                    return False, "google_geo_blocked"
                if resp.status in (403, 429) or resp.status >= 500:
                    return False, f"api_http_{resp.status}"
                if "api key not valid" in body or "api_key_invalid" in body:
                    return True, "api_geo_ok"
                return False, f"api_unexpected_{resp.status}"
        except Exception as exc:
            return False, f"api_{type(exc).__name__}"

    async def _chk_web_app() -> tuple[bool, str]:
        url = "https://gemini.google.com/app"
        try:
            # Follow at most 1 same-host redirect (e.g. locale query), never blindly trust consent redirects
            for _ in range(2):
                async with session.get(
                    url,
                    allow_redirects=False,
                    cookies=GEMINI_CONSENT_COOKIES,
                ) as resp:
                    if resp.status in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("Location", "")
                        loc_l = loc.lower()
                        if "sorry/index" in loc_l:
                            return False, "google_captcha"
                        if "unsupported" in loc_l or "/faq" in loc_l:
                            return False, "geo_redirect"
                        if "consent.google.com" in loc_l:
                            return False, "consent_redirect"
                        if loc_l.startswith("https://gemini.google.com/"):
                            url = loc
                            continue
                        if "accounts.google.com" in loc_l:
                            # Login wall without CAPTCHA/geo-block: allowed only if API GeoIP also passes
                            return True, "web_login_ok"
                        return False, "unexpected_redirect"

                    if resp.status != 200:
                        return False, f"web_http_{resp.status}"

                    body = (await resp.content.read(65536)).decode("utf-8", errors="ignore").lower()
                    blocked_markers = (
                        "gemini isn't currently supported in your country",
                        "gemini is not currently supported in your country",
                        "not available in your country",
                        "unsupported region",
                        "unusual traffic from your computer network",
                        "our systems have detected unusual traffic",
                    )
                    if any(m in body for m in blocked_markers):
                        return False, "web_geo_blocked"
                    if "wiz_global_data" in body or "bard" in body:
                        return True, "web_app_ok"
                    return False, "web_unexpected_body"
            return False, "web_redirect_loop"
        except Exception as exc:
            return False, f"web_{type(exc).__name__}"

    (api_ok, api_note), (web_ok, web_note), google_gl = await asyncio.gather(
        _chk_api_geo(),
        _chk_web_app(),
        _probe_google_gl(session),
    )
    # Hard veto if Google's OWN consumer GeoIP classifies this exit IP as blocked (e.g. RU!)
    if google_gl and google_gl in ai_blocked:
        return False, f"google_gl_{google_gl}", google_gl
    # Hard veto if Google API explicitly reports geoblock / 403 / 429
    if api_note in ("google_geo_blocked",) or api_note.startswith("api_http_"):
        return False, api_note, google_gl
    if not web_ok:
        return False, web_note, google_gl
    if api_ok:
        return True, f"{web_note}+{api_note}" + (f"+gl_{google_gl}" if google_gl else ""), google_gl
    # If real /app shell loaded cleanly (200 + WIZ_global_data) and API only had a transient timeout,
    # allow it only when Google consumer GeoIP is verified non-blocked.
    if (
        web_note == "web_app_ok"
        and api_note in ("api_TimeoutError", "api_ServerTimeoutError")
        and google_gl
        and google_gl not in ai_blocked
    ):
        return True, f"web_app_ok_gl_{google_gl}", google_gl
    return False, api_note, google_gl


async def _check_chatgpt(
    session: aiohttp.ClientSession,
    country: str,
    ai_blocked: set[str],
) -> tuple[bool, str]:
    if country in ai_blocked or country == "XX":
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


STUN_TARGETS: tuple[tuple[str, int], ...] = (
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
)


class _StunDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.queue.put_nowait(data)

    def error_received(self, exc: Exception) -> None:
        pass


def _build_socks5_udp_stun(dst_host: str, dst_port: int, tx_id: bytes) -> bytes:
    host_b = dst_host.encode("ascii")
    socks_hdr = b"\x00\x00\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", dst_port)
    stun_req = struct.pack("!HHI", 0x0001, 0x0000, 0x2112A442) + tx_id
    return socks_hdr + stun_req


def _extract_socks5_udp_payload(data: bytes) -> bytes | None:
    if len(data) < 10 or data[2] != 0:
        return None
    atyp = data[3]
    if atyp == 1:
        offset = 10
    elif atyp == 4:
        offset = 22
    elif atyp == 3:
        if len(data) < 5:
            return None
        offset = 5 + data[4] + 2
    else:
        return None
    if len(data) <= offset:
        return None
    return data[offset:]


def _is_valid_stun_reply(payload: bytes, tx_id: bytes) -> bool:
    if len(payload) < 20:
        return False
    msg_type, _, magic = struct.unpack("!HHI", payload[:8])
    return msg_type == 0x0101 and magic == 0x2112A442 and payload[8:20] == tx_id


async def _probe_udp_stun(
    port: int,
    probes: int = 3,
    per_probe_timeout: float = 1.6,
) -> tuple[bool, int, int, str]:
    """Verify real bidirectional UDP relay via Xray SOCKS5 UDP ASSOCIATE + RFC 5389 STUN.

    Proves UDP works on non-53 ports (required for Discord Voice & online games)
    and measures packet delivery (out of `probes`) + average UDP RTT.
    """
    writer: asyncio.StreamWriter | None = None
    udp_transport: asyncio.DatagramTransport | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port),
            timeout=2.5,
        )
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        auth_resp = await asyncio.wait_for(reader.readexactly(2), timeout=2.0)
        if auth_resp != b"\x05\x00":
            return False, 0, 99999, "socks_auth"

        # Request UDP ASSOCIATE (0.0.0.0:0)
        writer.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        hdr = await asyncio.wait_for(reader.readexactly(4), timeout=2.0)
        if hdr[0] != 5 or hdr[1] != 0:
            return False, 0, 99999, f"udp_assoc_{hdr[1]}"

        atyp = hdr[3]
        if atyp == 1:
            raw_addr = await asyncio.wait_for(reader.readexactly(4), timeout=2.0)
            relay_host = socket.inet_ntoa(raw_addr)
            if relay_host == "0.0.0.0":
                relay_host = "127.0.0.1"
        elif atyp == 4:
            raw_addr = await asyncio.wait_for(reader.readexactly(16), timeout=2.0)
            relay_host = socket.inet_ntop(socket.AF_INET6, raw_addr)
            if relay_host == "::":
                relay_host = "127.0.0.1"
        elif atyp == 3:
            alen = (await asyncio.wait_for(reader.readexactly(1), timeout=2.0))[0]
            relay_host = (await asyncio.wait_for(reader.readexactly(alen), timeout=2.0)).decode(
                "ascii", "ignore"
            )
        else:
            return False, 0, 99999, f"bad_atyp_{atyp}"

        relay_port = struct.unpack(
            "!H", await asyncio.wait_for(reader.readexactly(2), timeout=2.0)
        )[0]

        loop = asyncio.get_running_loop()
        local_udp_host = "::1" if ":" in relay_host else "127.0.0.1"
        udp_transport, proto = await loop.create_datagram_endpoint(
            _StunDatagramProtocol,
            local_addr=(local_udp_host, 0),
        )

        async def _send_one(target: tuple[str, int]) -> int | None:
            tx_id = os.urandom(12)
            pkt = _build_socks5_udp_stun(target[0], target[1], tx_id)
            t0 = time.perf_counter()
            udp_transport.sendto(pkt, (relay_host, relay_port))
            deadline = loop.time() + per_probe_timeout
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    return None
                try:
                    raw = await asyncio.wait_for(proto.queue.get(), timeout=remaining)
                except asyncio.TimeoutError:
                    return None
                payload = _extract_socks5_udp_payload(raw)
                if payload and _is_valid_stun_reply(payload, tx_id):
                    return int((time.perf_counter() - t0) * 1000)

        # Find a responsive STUN server on probe #1; fail fast if UDP is completely blocked
        chosen_target: tuple[str, int] | None = None
        rtts: list[int] = []
        for target in STUN_TARGETS:
            rtt = await _send_one(target)
            if rtt is not None:
                chosen_target = target
                rtts.append(rtt)
                break

        if chosen_target is None:
            return False, 0, 99999, "udp_timeout"

        # Send remaining probes to measure packet delivery & average RTT
        for _ in range(probes - 1):
            await asyncio.sleep(0.035)
            rtt = await _send_one(chosen_target)
            if rtt is not None:
                rtts.append(rtt)

        received = len(rtts)
        avg_rtt = int(sum(rtts) / received) if rtts else 99999
        ok = received >= 2
        return ok, received, avg_rtt, f"udp_{received}/{probes}"
    except Exception as exc:
        return False, 0, 99999, f"udp_{type(exc).__name__}"
    finally:
        if udp_transport is not None:
            try:
                udp_transport.close()
            except Exception:
                pass
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def _check_discord_ws(session: aiohttp.ClientSession, country: str) -> tuple[bool, str]:
    """Verify Discord REST API, real WebSocket Gateway (Hello op:10), and media CDN in parallel."""
    if country == "RU":
        return False, "geo_RU"

    async def _chk_api() -> tuple[bool, str]:
        try:
            async with session.get("https://discord.com/api/v10/experiments") as resp:
                if resp.status != 200:
                    return False, f"api_http_{resp.status}"
                return True, "ok"
        except Exception as exc:
            return False, f"api_{type(exc).__name__}"

    async def _chk_ws() -> tuple[bool, str]:
        try:
            async with session.ws_connect(
                "wss://gateway.discord.gg/?v=10&encoding=json",
                timeout=aiohttp.ClientWSTimeout(ws_receive=5.0, ws_close=1.5),
                heartbeat=None,
            ) as ws:
                msg = await ws.receive()
                if msg.type != aiohttp.WSMsgType.TEXT:
                    return False, f"ws_type_{msg.type.name}"
                payload = json.loads(msg.data)
                if payload.get("op") != 10 or not isinstance(
                    (payload.get("d") or {}).get("heartbeat_interval"), int
                ):
                    return False, "ws_bad_hello"
                return True, "ok"
        except Exception as exc:
            return False, f"ws_{type(exc).__name__}"

    async def _chk_cdn() -> tuple[bool, str]:
        try:
            async with session.head("https://cdn.discordapp.com/embed/avatars/0.png") as resp:
                if resp.status in (403, 429) or resp.status >= 500:
                    return False, f"cdn_http_{resp.status}"
                return True, "ok"
        except Exception as exc:
            return False, f"cdn_{type(exc).__name__}"

    (api_ok, api_note), (ws_ok, ws_note), (cdn_ok, cdn_note) = await asyncio.gather(
        _chk_api(),
        _chk_ws(),
        _chk_cdn(),
    )
    if not ws_ok:
        return False, ws_note
    if not api_ok:
        return False, api_note
    if not cdn_ok:
        return False, cdn_note
    return True, "ok_ws"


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
                tasks = [
                    asyncio.create_task(_check_youtube(session)),
                    asyncio.create_task(_check_gemini(session, result.country, ai_blocked)),
                    asyncio.create_task(_check_chatgpt(session, result.country, ai_blocked)),
                    asyncio.create_task(_check_instagram(session)),
                    asyncio.create_task(_check_discord_ws(session, result.country)),
                    asyncio.create_task(_check_twitch(session)),
                    asyncio.create_task(_probe_udp_stun(port)),
                ]
                try:
                    outcomes = await asyncio.gather(*tasks, return_exceptions=True)
                except BaseException:
                    for t in tasks:
                        if not t.done():
                            t.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    raise

                def _unpack(idx: int, default: Any) -> Any:
                    val = outcomes[idx]
                    if isinstance(val, BaseException):
                        return default
                    return val

                yt_ok, yt_note, yt_kbps = _unpack(0, (False, "probe_err", 0.0))
                gem_ok, gem_note, google_gl = _unpack(1, (False, "probe_err", ""))
                gpt_ok, gpt_note = _unpack(2, (False, "probe_err"))
                ig_ok, ig_note = _unpack(3, (False, "probe_err"))
                dc_ws_ok, dc_ws_note = _unpack(4, (False, "probe_err"))
                tw_ok, tw_note = _unpack(5, (False, "probe_err"))
                udp_ok, udp_recv, udp_rtt, udp_note = _unpack(6, (False, 0, 99999, "udp_err"))

                # Cross-check Google GL extracted from YouTube watch HTML as well
                if not google_gl and yt_note.startswith("ok_gl_"):
                    google_gl = yt_note[-2:].upper()
                if gem_ok and google_gl and google_gl in ai_blocked:
                    gem_ok = False
                    gem_note = f"google_gl_{google_gl}"
                result.google_gl = google_gl

                # Discord passes only when BOTH chat WebSocket/API AND voice UDP work
                dc_ok = dc_ws_ok and udp_ok
                if dc_ok:
                    dc_note = f"ok_ws_{udp_note}"
                elif dc_ws_ok and not udp_ok:
                    dc_note = f"ws_ok_no_udp({udp_note})"
                else:
                    dc_note = dc_ws_note

                result.youtube_kbps = yt_kbps
                result.udp_ok = udp_ok
                result.udp_received = udp_recv
                result.udp_rtt_ms = udp_rtt
                result.discord_ws_ok = dc_ws_ok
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
                    "udp": udp_note,
                }
        except Exception as exc:
            logger.debug("Service probe error on %s: %s", result.node.fingerprint, exc)


def _select_diverse_pool(pool: list[ProxyNode], limit: int) -> list[ProxyNode]:
    """Select up to `limit` nodes while guaranteeing non-VLESS protocols (Hy2/Trojan/VMess) get sampled."""
    if limit <= 0 or len(pool) <= limit:
        return pool[: max(0, limit)]
    # Reserve up to 15% of slots (capped strictly <= limit // 2) for non-vless protocols
    secondary = [n for n in pool if n.protocol != "vless"]
    primary = [n for n in pool if n.protocol == "vless"]
    target_sec = min(limit // 2, max(1, int(limit * 0.15))) if limit >= 2 else 0
    sec_quota = min(len(secondary), target_sec)
    prim_quota = max(0, limit - sec_quota)
    chosen = primary[:prim_quota] + secondary[:sec_quota]
    if len(chosen) < limit:
        used = {n.fingerprint for n in chosen}
        for n in pool:
            if n.fingerprint not in used:
                chosen.append(n)
                used.add(n.fingerprint)
                if len(chosen) >= limit:
                    break
    return chosen[:limit]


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
    ru_payload_bytes = int(chk_cfg.get("ru_payload_bytes", 131072))
    base_payload_bytes = int(chk_cfg.get("base_payload_bytes", 65536))

    # Cap candidates while keeping whitelist and general pools balanced & protocol-diverse
    max_gen = int(chk_cfg.get("max_candidates_general", 1500))
    max_wl = int(chk_cfg.get("max_candidates_whitelist", 700))
    wl_pool = _select_diverse_pool([n for n in nodes if n.is_whitelist], max_wl)
    gen_pool = _select_diverse_pool([n for n in nodes if not n.is_whitelist], max_gen)
    candidates = wl_pool + gen_pool

    logger.info(
        "Candidates selected for checking: %d total (%d WL + %d general) [mode=%s]",
        len(candidates),
        len(wl_pool),
        len(gen_pool),
        f"RU-{ru_payload_bytes // 1024}KB" if ru_check_mode else "FULL",
    )

    # Stage 1: fast TCP prefilter
    tcp_alive = await prefilter_tcp(
        candidates,
        timeout_sec=float(chk_cfg.get("tcp_timeout_sec", 2.0)),
        concurrency=int(chk_cfg.get("tcp_concurrency", 300)),
    )

    batch_size = max(1, int(chk_cfg.get("xray_batch_size", 180)))
    base_port = int(chk_cfg.get("xray_base_port", 20000))
    startup_wait = float(chk_cfg.get("xray_startup_wait_sec", 2.5))
    base_timeout = float(chk_cfg.get("base_timeout_sec", 6.0))
    base_concurrency = int(chk_cfg.get("base_concurrency", 40))
    svc_timeout = float(chk_cfg.get("service_timeout_sec", 8.5))
    svc_concurrency = int(chk_cfg.get("service_concurrency", 40))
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

            # Stage 2: RU 128KB+2nd-conn anti-TSPU check OR base HTTPS + 64KB sustained check
            base_sem = asyncio.Semaphore(base_concurrency)

            async def _run_base(port: int) -> tuple[bool, int, str, str, str]:
                async with base_sem:
                    hard_cap = 18.0 if ru_check_mode else 16.0
                    try:
                        if ru_check_mode:
                            return await asyncio.wait_for(
                                _probe_ru_payload(port, max(base_timeout, 7.5), ru_payload_bytes),
                                timeout=hard_cap,
                            )
                        return await asyncio.wait_for(
                            _probe_base(port, max(base_timeout, 5.5), base_payload_bytes),
                            timeout=hard_cap,
                        )
                    except asyncio.TimeoutError:
                        return False, 99999, "", "XX", "base_hard_timeout"

            base_outcomes = await asyncio.gather(*(_run_base(port) for _, port in mapping))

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
                f"RU {ru_payload_bytes // 1024}KB+2nd"
                if ru_check_mode
                else f"base HTTPS+{base_payload_bytes // 1024}KB",
            )

            # Stage 3: service checks on alive nodes while Xray batch is still up
            if batch_alive and not skip_services and not ru_check_mode:
                sem = asyncio.Semaphore(svc_concurrency)
                svc_hard_cap = max(svc_timeout * 2.5, 20.0)

                async def _run_svc(res: CheckResult, port: int) -> None:
                    try:
                        await asyncio.wait_for(
                            _probe_services_for_node(res, port, svc_timeout, ai_blocked, sem),
                            timeout=svc_hard_cap,
                        )
                    except asyncio.TimeoutError:
                        logger.debug("Service probe hard-timeout on %s", res.node.fingerprint)

                await asyncio.gather(*(_run_svc(res, port) for res, port in batch_alive))

    alive_total = sum(1 for r in all_results if r.alive)
    logger.info("Verification complete: %d alive out of %d tested via Xray", alive_total, len(all_results))
    return all_results
