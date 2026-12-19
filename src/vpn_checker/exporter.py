from __future__ import annotations

import base64
import ipaddress
import json
import logging
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from .models import CheckResult, ProxyNode
from .parser import _is_blocked_sni
from .xray_manager import node_to_outbound

logger = logging.getLogger(__name__)

COUNTRY_NAMES_RU = {
    "DE": "Германия",
    "NL": "Нидерланды",
    "PL": "Польша",
    "US": "США",
    "GB": "Великобритания",
    "FI": "Финляндия",
    "SE": "Швеция",
    "FR": "Франция",
    "EE": "Эстония",
    "LV": "Латвия",
    "LT": "Литва",
    "AT": "Австрия",
    "CH": "Швейцария",
    "CZ": "Чехия",
    "SG": "Сингапур",
    "JP": "Япония",
    "CA": "Канада",
    "TR": "Турция",
    "KZ": "Казахстан",
    "RU": "Россия",
    "IT": "Италия",
    "ES": "Испания",
    "NO": "Норвегия",
    "IE": "Ирландия",
    "RO": "Румыния",
    "BG": "Болгария",
    "UA": "Украина",
    "KR": "Южная Корея",
    "HR": "Хорватия",
}


def country_flag(code: str) -> str:
    c = (code or "").upper()
    if len(c) != 2 or not c.isalpha() or c == "XX":
        return "🌐"
    return chr(0x1F1E6 + ord(c[0]) - ord("A")) + chr(0x1F1E6 + ord(c[1]) - ord("A"))


def _service_badges(res: CheckResult) -> str:
    all_six = all(
        res.services.get(k)
        for k in ("youtube", "gemini", "chatgpt", "instagram", "discord", "twitch")
    )
    if all_six:
        return "ALL"
    badges: list[str] = []
    if res.services.get("youtube"):
        badges.append("YT")
    if res.services.get("gemini") and res.services.get("chatgpt"):
        badges.append("AI")
    elif res.services.get("gemini"):
        badges.append("GEM")
    elif res.services.get("chatgpt"):
        badges.append("GPT")
    if res.services.get("instagram"):
        badges.append("IG")
    if res.services.get("discord"):
        badges.append("DC")
    if res.services.get("twitch"):
        badges.append("TW")
    return " ".join(badges)


def format_node_label(res: CheckResult, prefix: str = "") -> str:
    """Compact Happ display name without fake runner ping (Happ shows real device ping)."""
    flag = country_flag(res.country)
    cc = res.country if res.country != "XX" else "??"
    parts = [f"{flag} {cc}", res.node.transport_label]
    badges = _service_badges(res)
    # In [Универсал] the prefix already implies all services work
    if badges and not (prefix == "Универсал" and badges == "ALL"):
        parts.append(badges)
    body = " • ".join(parts)
    if prefix:
        return f"[{prefix}] {body}"
    return body


def _format_hostport(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _build_canonical_happ_uri(node: ProxyNode) -> str:
    """Rebuild a clean, strict Happ/Xray-compatible URI without broken/missing fields."""
    p = node.params
    hostport = _format_hostport(node.host, node.port)

    if node.protocol == "vless":
        transport = "tcp" if node.transport in ("tcp", "raw", "") else node.transport
        q: list[tuple[str, str]] = [
            ("encryption", p.get("encryption") or "none"),
            ("security", node.security),
            ("type", transport),
        ]
        sni = p.get("sni") or p.get("host") or node.host
        if sni:
            q.append(("sni", sni))
        # Reality requires a valid stable uTLS fingerprint; normalize empty/unsafe/random to chrome
        fp = (p.get("fp") or "").strip()
        if not fp or fp.lower() in ("unsafe", "random", "randomized"):
            fp = "chrome"
        q.append(("fp", fp))

        if node.security == "reality":
            if p.get("pbk"):
                q.append(("pbk", p["pbk"]))
            if p.get("sid"):
                q.append(("sid", p["sid"]))
            if p.get("spx"):
                q.append(("spx", p["spx"]))
        elif node.security == "tls":
            if p.get("alpn"):
                q.append(("alpn", p["alpn"]))
            if p.get("allowInsecure"):
                q.append(("allowInsecure", "1"))

        flow = (p.get("flow") or "").strip()
        if flow and transport == "tcp" and node.security in ("reality", "tls"):
            q.append(("flow", flow))

        if transport in ("ws", "xhttp", "httpupgrade"):
            q.append(("path", p.get("path") or "/"))
            if p.get("host"):
                q.append(("host", p["host"]))
            if transport == "xhttp" and p.get("mode"):
                q.append(("mode", p["mode"]))
        elif transport == "grpc":
            if p.get("serviceName"):
                q.append(("serviceName", p["serviceName"]))
            if p.get("mode"):
                q.append(("mode", p["mode"]))

        return f"vless://{quote(p['uuid'], safe='')}@{hostport}?{urlencode(q, safe='/:,')}"

    if node.protocol == "trojan":
        transport = "tcp" if node.transport in ("tcp", "raw", "") else node.transport
        q = [
            ("security", node.security),
            ("type", transport),
        ]
        sni = p.get("sni") or p.get("host") or node.host
        if sni:
            q.append(("sni", sni))
        fp = (p.get("fp") or "").strip()
        if not fp or fp.lower() in ("unsafe", "random", "randomized"):
            fp = "chrome"
        q.append(("fp", fp))
        if node.security == "reality":
            if p.get("pbk"):
                q.append(("pbk", p["pbk"]))
            if p.get("sid"):
                q.append(("sid", p["sid"]))
            if p.get("spx"):
                q.append(("spx", p["spx"]))
        elif node.security == "tls":
            if p.get("alpn"):
                q.append(("alpn", p["alpn"]))
            if p.get("allowInsecure"):
                q.append(("allowInsecure", "1"))
        if transport in ("ws", "xhttp", "httpupgrade"):
            q.append(("path", p.get("path") or "/"))
            if p.get("host"):
                q.append(("host", p["host"]))
        elif transport == "grpc" and p.get("serviceName"):
            q.append(("serviceName", p["serviceName"]))
        return f"trojan://{quote(p['password'], safe='')}@{hostport}?{urlencode(q, safe='/:,')}"

    return node.raw_uri


def attach_label_to_uri(node: ProxyNode, label: str) -> str:
    """Return a clean Happ/Xray-compatible share URI with the formatted display name."""
    if node.protocol == "vmess":
        raw_dict = dict(node.params.get("vmess_raw_dict") or {})
        if raw_dict:
            raw_dict["ps"] = label
            encoded = base64.b64encode(
                json.dumps(raw_dict, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).decode("ascii")
            return f"vmess://{encoded}"
        return node.raw_uri
    base_uri = _build_canonical_happ_uri(node)
    encoded_label = quote(label, safe="")
    return f"{base_uri}#{encoded_label}"


def _happ_header(
    title: str,
    update_interval_hours: int,
    announce: str = "",
    support_url: str = "",
) -> list[str]:
    title_b64 = base64.b64encode(title.encode("utf-8")).decode("ascii")
    lines = [
        f"#profile-title: base64:{title_b64}",
        f"#profile-update-interval: {update_interval_hours}",
        # total=0 designates unlimited traffic in Happ / V2Ray clients
        "#subscription-userinfo: upload=0; download=0; total=0; expire=0",
    ]
    if announce:
        ann_b64 = base64.b64encode(announce.encode("utf-8")).decode("ascii")
        lines.append(f"#announce: base64:{ann_b64}")
    if support_url:
        lines.append(f"#support-url: {support_url}")
        lines.append(f"#profile-web-page-url: {support_url}")
    return lines


def _format_profile_title(brand: str, suffix: str, fallback_suffix: str = "") -> str:
    """Keep Happ #profile-title within the 25-character UI limit."""
    title = f"{brand} • {suffix}" if brand else suffix
    if len(title) <= 25:
        return title
    if fallback_suffix:
        alt = f"{brand} • {fallback_suffix}" if brand else fallback_suffix
        if len(alt) <= 25:
            return alt
    return title[:25].rstrip()


# Well-known public decoy SNIs legitimately reused by unrelated independent servers
COMMON_DECOY_SNI_DOMAINS = {
    "apple.com",
    "icloud.com",
    "microsoft.com",
    "amazon.com",
    "awsstatic.com",
    "samsung.com",
    "asus.com",
    "logitech.com",
    "bing.com",
    "amd.com",
    "nvidia.com",
    "yahoo.com",
    "google.com",
    "googleapis.com",
    "sony.ee",
    "yandex.ru",
    "yandex.net",
    "vk.com",
    "vk-portal.net",
    "vkvideo.ru",
    "hhcdn.ru",
    "max.ru",
    "ozon.ru",
    "wb.ru",
    "wildberries.ru",
    "lamoda.ru",
    "rutube.ru",
    "kinopoisk.ru",
    "dzen.ru",
    "2gis.ru",
    "habr.com",
    "sberbank.ru",
    "gosuslugi.ru",
    "mail.ru",
    "avito.ru",
    "tbank.ru",
    "mts.ru",
    "rt.ru",
    "cdek.ru",
    "dns-shop.ru",
    "mvideo.ru",
}


def _sni_trust_tier(sni: str) -> int:
    """Prefer clean major decoy / Russian whitelist SNIs over random VPN-farm domains."""
    dom = _base_domain(sni)
    if not dom:
        return 1
    if dom in COMMON_DECOY_SNI_DOMAINS:
        return 0
    if dom.endswith((".ru", ".su", ".xn--p1ai")):
        return 0
    return 1


MULTI_LABEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp",
    "com.br", "net.br", "org.br",
    "com.tr", "net.tr", "org.tr",
    "net.ru", "org.ru", "pp.ru", "msk.ru", "spb.ru",
    "co.il", "co.kr", "com.hk", "com.sg", "com.cn",
}


def _base_domain(name: str) -> str:
    h = (name or "").strip().lower().strip("[]").rstrip(".")
    if not h or "." not in h:
        return h
    try:
        ipaddress.ip_address(h)
        return ""
    except ValueError:
        parts = h.split(".")
        if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_LABEL_TLDS:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:]) if len(parts) >= 2 else h


def _subnet_key(host: str) -> str:
    h = (host or "").strip().lower().strip("[]")
    try:
        ip = ipaddress.ip_address(h)
        if ip.version == 4:
            net = ipaddress.ip_network(f"{ip}/24", strict=False)
            return str(net)
        net = ipaddress.ip_network(f"{ip}/48", strict=False)
        return str(net)
    except ValueError:
        return _base_domain(h) or h


def _farm_sni_key(sni: str) -> str:
    dom = _base_domain(sni)
    if not dom or dom in COMMON_DECOY_SNI_DOMAINS:
        return ""
    return dom


def _diversify_pool(
    pool: list[CheckResult],
    limit: int,
    max_per_subnet: int,
    max_per_farm_sni: int = 0,
) -> list[CheckResult]:
    """Limit clones from the same /24 IP subnet or VPN farm SNI domain."""
    if max_per_subnet <= 0 and max_per_farm_sni <= 0:
        return pool[:limit]
    out: list[CheckResult] = []
    sub_cnt: Counter[str] = Counter()
    sni_cnt: Counter[str] = Counter()
    for res in pool:
        if len(out) >= limit:
            break
        sk = _subnet_key(res.node.host)
        fk = _farm_sni_key(res.node.sni)
        if max_per_subnet > 0 and sk and sub_cnt[sk] >= max_per_subnet:
            continue
        if max_per_farm_sni > 0 and fk and sni_cnt[fk] >= max_per_farm_sni:
            continue
        if sk:
            sub_cnt[sk] += 1
        if fk:
            sni_cnt[fk] += 1
        out.append(res)
    return out


def _is_ip_addr(host: str) -> bool:
    h = (host or "").strip().strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def build_happ_auto_json(
    nodes: list[CheckResult],
    brand: str,
    updated_at: str,
) -> dict[str, Any]:
    """Build a 1-button Happ Xray JSON profile (leastPing + observatory + RU-DIRECT)."""
    outbounds: list[dict[str, Any]] = []
    outbound_domains: set[str] = set()
    first_tag = ""

    for idx, res in enumerate(nodes, start=1):
        tag = f"fg-node-{idx:03d}"
        try:
            ob = node_to_outbound(res.node, tag)
        except Exception as exc:
            logger.debug("Skipping outbound in auto.json: %s", exc)
            continue
        outbounds.append(ob)
        if not first_tag:
            first_tag = tag
        if res.node.host and not _is_ip_addr(res.node.host):
            outbound_domains.add(res.node.host.strip().lower())

    outbounds.extend(
        [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
            {"tag": "dns-out", "protocol": "dns"},
        ]
    )

    dns_servers: list[Any] = []
    if outbound_domains:
        # Resolve VPN server domains via device system DNS so there is zero bootstrap deadlock
        dns_servers.append(
            {
                "address": "localhost",
                "domains": [f"full:{d}" for d in sorted(outbound_domains)],
                "skipFallback": True,
            }
        )
    dns_servers.extend(
        [
            {
                # Resolve Russian domains via Yandex DNS directly for correct RU GeoDNS/CDN
                "address": "77.88.8.8",
                "domains": [
                    "domain:ru",
                    "domain:xn--p1ai",
                    "domain:su",
                    "geosite:category-ru",
                ],
                "skipFallback": True,
                "queryStrategy": "UseIPv4",
                "timeoutMs": 3000,
            },
            "https://dns.google/dns-query",
            "https://cloudflare-dns.com/dns-query",
            "https://dns.quad9.net/dns-query",
            "https://dns.adguard-dns.com/dns-query",
        ]
    )

    balancer: dict[str, Any] = {
        "tag": "fg-auto",
        "selector": ["fg-node-"],
        "strategy": {"type": "leastPing"},
    }
    if first_tag:
        balancer["fallbackTag"] = first_tag

    server_count = max(0, len(outbounds) - 3)
    return {
        "remarks": _format_profile_title(brand, "Автовыбор"),
        "meta": {
            "serverDescription": f"Автовыбор ({server_count} нод • RU-Direct) | @minelacs"
        },
        "_meta": {
            "name": f"{brand} — Happ Auto Select (Universal + RU-DIRECT)",
            "updated_at": updated_at,
            "nodes": server_count,
            "strategy": "leastPing",
            "probe_interval": "3m",
        },
        "log": {"loglevel": "warning"},
        "dns": {
            "hosts": {
                "localhost": "127.0.0.1",
                "dns.google": ["8.8.8.8", "8.8.4.4"],
                "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
                "dns.quad9.net": ["9.9.9.9", "149.112.112.112"],
                "dns.adguard-dns.com": ["94.140.14.14", "94.140.15.15"],
            },
            "servers": dns_servers,
            "queryStrategy": "UseIPv4",
            "disableCache": False,
            "serveStale": True,
            "useSystemHosts": True,
            "enableParallelQuery": True,
            "tag": "dns-remote",
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic"],
                    "metadataOnly": False,
                },
            },
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
                "settings": {},
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic"],
                    "metadataOnly": False,
                },
            },
            {
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "port": 10853,
                "protocol": "dokodemo-door",
                "settings": {
                    "address": "1.1.1.1",
                    "port": 53,
                    "network": "tcp,udp",
                },
            },
        ],
        "outbounds": outbounds,
        "observatory": {
            "subjectSelector": ["fg-node-"],
            "probeURL": "https://www.gstatic.com/generate_204",
            "probeInterval": "3m",
            "enableConcurrency": True,
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "domainMatcher": "hybrid",
            "balancers": [balancer],
            "rules": [
                {
                    # Keep Russian DNS lookups (Yandex DNS) direct for accurate RU GeoDNS/CDN
                    "type": "field",
                    "inboundTag": ["dns-remote"],
                    "ip": ["77.88.8.8", "77.88.8.1"],
                    "port": "53",
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "inboundTag": ["dns-remote"],
                    "balancerTag": "fg-auto",
                },
                {
                    "type": "field",
                    "inboundTag": ["dns-in"],
                    "outboundTag": "dns-out",
                },
                {
                    "type": "field",
                    "domain": [
                        "full:localhost",
                        "domain:local",
                        "domain:lan",
                        "regexp:^[^.]+$",
                    ],
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "ip": [
                        "127.0.0.0/8",
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "169.254.0.0/16",
                        "100.64.0.0/10",
                        "::1/128",
                        "fc00::/7",
                        "fe80::/10",
                    ],
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "domain": [
                        "domain:ru",
                        "domain:xn--p1ai",
                        "domain:su",
                        "geosite:category-ru",
                    ],
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "ip": ["geoip:ru"],
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "balancerTag": "fg-auto",
                },
            ],
        },
    }


def _write_subscription(
    path: Path,
    title: str,
    lines: list[str],
    update_interval_hours: int,
    announce: str = "",
    support_url: str = "",
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = _happ_header(title, update_interval_hours, announce=announce, support_url=support_url)
    content = "\n".join(header + lines) + "\n"
    path.write_text(content, encoding="utf-8")


NEAR_EUROPE = {"FI", "EE", "LV", "LT", "SE", "PL", "DE", "NL"}
OTHER_EUROPE = {"FR", "CH", "GB", "BG", "TR", "AT", "CZ", "NO", "RO", "IT", "ES"}


def _geo_tier(country: str) -> int:
    """Compensate for US-based GitHub Actions runners by preferring EU nodes for RU/EU users."""
    c = (country or "").upper()
    if c in NEAR_EUROPE:
        return 0
    if c in OTHER_EUROPE:
        return 1
    return 2


def _stability_tier(streak: int) -> int:
    """Rank long-lived stable nodes above brand-new ephemeral ones."""
    if streak >= 4:
        return 0
    if streak >= 2:
        return 1
    return 2


def _sort_key_default(res: CheckResult) -> tuple[Any, ...]:
    return (
        res.node.source_priority,
        _geo_tier(res.country),
        _sni_trust_tier(res.node.sni),
        _stability_tier(res.node.alive_streak),
        res.node.dpi_rank,
        -res.node.alive_streak,
        res.latency_ms,
    )


def _sort_key_youtube(res: CheckResult) -> tuple[Any, ...]:
    speed_tier = 0 if res.youtube_kbps >= 250 else (1 if res.youtube_kbps >= 100 else 2)
    return (
        res.node.source_priority,
        _geo_tier(res.country),
        _sni_trust_tier(res.node.sni),
        speed_tier,
        _stability_tier(res.node.alive_streak),
        res.node.dpi_rank,
        -res.node.alive_streak,
        -res.youtube_kbps,
        res.latency_ms,
    )


def _ru_ping_tier(ru_ms: int) -> int:
    if ru_ms < 450:
        return 0
    if ru_ms < 900:
        return 1
    if ru_ms < 99999:
        return 2
    return 1


def _sort_key_games(res: CheckResult) -> tuple[Any, ...]:
    return (
        0 if res.udp_received >= 3 else 1,
        0 if res.services.get("discord") else 1,
        res.node.source_priority,
        _geo_tier(res.country),
        _sni_trust_tier(res.node.sni),
        _stability_tier(res.node.alive_streak),
        _ru_ping_tier(res.node.ru_latency_ms),
        res.node.game_transport_rank,
        -res.node.alive_streak,
        res.node.ru_latency_ms if res.node.ru_latency_ms < 99999 else res.latency_ms,
        res.udp_rtt_ms,
        res.latency_ms,
    )


def _sort_key_whitelist(res: CheckResult) -> tuple[Any, ...]:
    foreign_exit = 0 if res.country not in ("RU", "BY", "CN", "XX") else 1
    return (
        res.node.source_priority,
        foreign_exit,
        _stability_tier(res.node.alive_streak),
        res.node.dpi_rank,
        -res.passed_services_count,
        -res.node.alive_streak,
        res.latency_ms,
    )


def save_alive_cache(
    cache_path: Path,
    alive_results: list[CheckResult],
    ttl_hours: float,
) -> None:
    """Persist alive nodes so subsequent runs retain healthy servers even if a source blips."""
    now = time.time()
    cutoff = now - ttl_hours * 3600
    merged: dict[str, dict[str, Any]] = {}

    prev_streak_map: dict[str, int] = {}
    if cache_path.exists():
        try:
            old = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(old, dict) and isinstance(old.get("nodes"), list):
                for item in old["nodes"]:
                    if not isinstance(item, dict):
                        continue
                    if float(item.get("last_seen_alive") or 0) >= cutoff:
                        fp = item.get("fingerprint")
                        if fp:
                            merged[fp] = item
        except Exception as exc:
            logger.debug("Could not read alive cache %s: %s", cache_path, exc)

    for res in alive_results:
        n = res.node
        prev = merged.get(n.fingerprint, {})
        prev_streak = max(int(prev.get("streak", 0) or 0), n.alive_streak)
        new_streak = min(prev_streak + 1, 999)
        prev_streak_map[n.fingerprint] = new_streak
        merged[n.fingerprint] = {
            "fingerprint": n.fingerprint,
            "raw_uri": n.raw_uri,
            "is_whitelist_source": n.is_whitelist_source,
            "source_priority": n.source_priority,
            "sources": sorted(n.sources),
            "last_seen_alive": now,
            "country": res.country,
            "latency_ms": res.latency_ms,
            "streak": new_streak,
        }

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(
        json.dumps({"updated_at": now, "nodes": list(merged.values())}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    logger.info("Saved %d alive nodes to cache %s", len(merged), cache_path)


def export_ru_pool(
    results: list[CheckResult],
    out_dir: Path,
) -> dict[str, Any]:
    """Export Stage-1 Russia-verified nodes for Stage-2 GitHub service checks."""
    out_dir.mkdir(parents=True, exist_ok=True)
    alive = [r for r in results if r.alive]
    alive.sort(key=lambda r: (r.node.source_priority, r.node.dpi_rank, r.latency_ms))

    now = time.time()
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    nodes_payload = []
    txt_lines = []
    for res in alive:
        n = res.node
        clean_uri = _build_canonical_happ_uri(n) if n.protocol in ("vless", "trojan") else n.raw_uri
        nodes_payload.append(
            {
                "fingerprint": n.fingerprint,
                "raw_uri": clean_uri,
                "is_whitelist_source": n.is_whitelist_source,
                "source_priority": n.source_priority,
                "sources": sorted(n.sources),
                "ru_latency_ms": res.latency_ms,
            }
        )
        txt_lines.append(clean_uri)

    payload = {
        "updated_at": now,
        "updated_at_utc": now_str,
        "tested_xray": len(results),
        "ru_alive": len(alive),
        "nodes": nodes_payload,
    }
    (out_dir / "ru_verified.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (out_dir / "ru_verified.txt").write_text(
        "\n".join(txt_lines) + ("\n" if txt_lines else ""),
        encoding="utf-8",
    )
    logger.info("Exported %d RU-verified nodes to %s", len(alive), out_dir / "ru_verified.json")
    return payload


def _update_source_history(
    history_path: Path,
    current_by_source: dict[str, dict[str, int]],
    configured_sources: list[str],
    ru_pool_used: bool,
    window_days: int = 7,
) -> tuple[int, dict[str, dict[str, Any]]]:
    """Append current run source metrics to 7-day rolling history and compute summary stats."""
    now = time.time()
    cutoff = now - window_days * 86400
    entries: list[dict[str, Any]] = []

    if history_path.exists():
        try:
            old = json.loads(history_path.read_text(encoding="utf-8"))
            for item in old.get("runs", []):
                if float(item.get("ts", 0)) >= cutoff:
                    entries.append(item)
        except Exception:
            pass

    entries.append(
        {
            "ts": now,
            "ru_pool": ru_pool_used,
            "sources": current_by_source,
        }
    )

    history_path.parent.mkdir(parents=True, exist_ok=True)
    history_path.write_text(
        json.dumps({"updated_at": now, "runs": entries}, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )

    # Show only currently active sources from sources.yaml so removed sources disappear immediately
    if configured_sources:
        all_names = sorted(set(configured_sources))
    else:
        all_names = sorted(
            set(current_by_source.keys())
            | {s for e in entries for s in (e.get("sources") or {}).keys()}
        )
    total_runs = len(entries)
    summary: dict[str, dict[str, Any]] = {}

    for name in all_names:
        cur = current_by_source.get(name, {})
        alive_vals = [int((e.get("sources") or {}).get(name, {}).get("alive", 0)) for e in entries]
        uni_vals = [int((e.get("sources") or {}).get(name, {}).get("universal", 0)) for e in entries]
        wl_vals = [int((e.get("sources") or {}).get(name, {}).get("wl", 0)) for e in entries]
        all_vals = [int((e.get("sources") or {}).get(name, {}).get("in_all", 0)) for e in entries]

        avg_alive = round(sum(alive_vals) / total_runs, 1)
        avg_uni = round(sum(uni_vals) / total_runs, 1)
        avg_wl = round(sum(wl_vals) / total_runs, 1)
        avg_all = round(sum(all_vals) / total_runs, 1)
        max_alive = max(alive_vals) if alive_vals else 0

        if max_alive == 0 and total_runs >= 6:
            badge = "🔴 0 за 7д"
        elif max_alive == 0:
            badge = "⚪ 0 пока"
        elif avg_all >= 3.0 or avg_alive >= 15.0:
            badge = "🟢 Топ"
        else:
            badge = "🟡 Норм"

        summary[name] = {
            "cur_alive": int(cur.get("alive", 0)),
            "cur_in_all": int(cur.get("in_all", 0)),
            "cur_universal": int(cur.get("universal", 0)),
            "cur_wl": int(cur.get("wl", 0)),
            "avg_alive_7d": avg_alive,
            "avg_universal_7d": avg_uni,
            "avg_wl_7d": avg_wl,
            "avg_in_all_7d": avg_all,
            "max_alive_7d": max_alive,
            "status": badge,
        }

    # Order best sources first
    ordered = dict(
        sorted(
            summary.items(),
            key=lambda kv: (
                -kv[1]["avg_in_all_7d"],
                -kv[1]["avg_alive_7d"],
                -kv[1]["cur_alive"],
                kv[0],
            ),
        )
    )
    return total_runs, ordered


def export_all(
    results: list[CheckResult],
    all_collected_nodes: list[ProxyNode],
    source_stats: dict[str, int],
    settings_cfg: dict[str, Any],
    out_dir: Path,
    cache_path: Path,
    ru_pool_used: bool = False,
    ru_pool_status: str = "",
    configured_sources: list[str] | None = None,
    history_path: Path | None = None,
) -> dict[str, Any]:
    """Generate Happ subscriptions, country files, stats.json, and report.md."""
    exp_cfg = settings_cfg.get("export", {})
    brand = str(exp_cfg.get("brand_name", "FreeGate")).strip()
    announce = str(exp_cfg.get("announce", "")).strip()
    support_url = str(exp_cfg.get("support_url", "")).strip()
    update_hours = int(exp_cfg.get("update_interval_hours", 1))
    cat_limit = int(exp_cfg.get("category_limit", 120))
    country_limit = int(exp_cfg.get("country_limit", 100))
    country_min = int(exp_cfg.get("country_min_nodes", 3))
    yt_min_kbps = float(exp_cfg.get("youtube_min_kbps", 80))
    max_sub_all = int(exp_cfg.get("max_per_subnet_all", 1))
    max_sub_cat = int(exp_cfg.get("max_per_subnet_category", 2))
    max_farm_all = int(exp_cfg.get("max_per_farm_sni_all", 2))
    universal_req = list(
        exp_cfg.get(
            "universal_required_services",
            ["youtube", "gemini", "chatgpt", "instagram", "discord", "twitch"],
        )
    )
    quotas = exp_cfg.get("all_quotas", {})

    allowed_countries = {
        str(c).strip().upper()
        for c in (exp_cfg.get("allowed_countries") or [])
        if str(c).strip()
    }
    games_countries = {
        str(c).strip().upper()
        for c in (
            exp_cfg.get("games_countries")
            or ["FI", "EE", "LV", "LT", "SE", "PL", "DE", "NL", "FR", "CH", "BG", "TR", "GB"]
        )
        if str(c).strip()
    }
    filter_cats_by_country = bool(
        exp_cfg.get("filter_categories_by_allowed_countries", False)
    )

    alive = [r for r in results if r.alive]
    alive.sort(key=_sort_key_default)

    blocked_sni = tuple(settings_cfg.get("protocols", {}).get("blocked_sni") or ())
    cat_alive = [
        r
        for r in alive
        if (not allowed_countries or not filter_cats_by_country or r.country in allowed_countries)
        and not _is_blocked_sni(r.node.sni, blocked_sni)
    ]

    # 1. Build category pools
    universal_pool = sorted(
        [r for r in cat_alive if r.is_universal(universal_req)],
        key=_sort_key_default,
    )
    yt_fast = [r for r in cat_alive if r.youtube_ok and r.youtube_kbps >= yt_min_kbps]
    if len(yt_fast) >= 12:
        youtube_pool = sorted(yt_fast, key=_sort_key_youtube)
    else:
        # Soft fallback if fewer than 12 nodes hit the threshold on a slow day
        youtube_pool = sorted(
            [r for r in cat_alive if r.youtube_ok],
            key=lambda r: (0 if r.youtube_kbps >= yt_min_kbps else 1, _sort_key_youtube(r)),
        )
    ai_both = [r for r in cat_alive if r.ai_ok]
    if len(ai_both) >= 15:
        ai_pool = sorted(ai_both, key=_sort_key_default)
    else:
        # Keep dual-AI (Gemini+ChatGPT) strictly on top; soft-fill with GEM/GPT-only nodes if scarce
        ai_any = [
            r
            for r in cat_alive
            if r.services.get("gemini") or r.services.get("chatgpt")
        ]
        ai_pool = sorted(
            ai_any,
            key=lambda r: (
                0 if r.ai_ok else 1,
                0 if r.services.get("gemini") else 1,
                _sort_key_default(r),
            ),
        )
    socials_pool = sorted(
        [r for r in cat_alive if r.socials_score >= 2],
        key=lambda r: (
            -r.socials_score,
            0 if r.services.get("discord") else 1,
            r.node.source_priority,
            _geo_tier(r.country),
            _sni_trust_tier(r.node.sni),
            _stability_tier(r.node.alive_streak),
            r.node.dpi_rank,
            r.latency_ms,
        ),
    )

    # Gaming pool: close Europe + low-jitter transport (TCP-Reality / Hy2) + working UDP + Discord
    games_udp_eu = [
        r
        for r in cat_alive
        if r.country in games_countries and r.node.is_game_transport and r.udp_ok
    ]
    games_strict = [r for r in games_udp_eu if r.services.get("discord")]
    games_lossless = [r for r in games_strict if r.udp_received >= 3]
    if len(games_lossless) >= 12:
        games_pool = sorted(games_lossless, key=_sort_key_games)
    elif len(games_strict) >= 8:
        games_pool = sorted(games_strict, key=_sort_key_games)
    else:
        games_pool = sorted(games_udp_eu, key=_sort_key_games)
    whitelist_pool = sorted(
        [
            r
            for r in alive
            if r.node.is_whitelist
            and r.country not in ("", "XX")
            and (r.passed_services_count >= 1 or not r.services)
        ],
        key=_sort_key_whitelist,
    )

    # Group by real Exit country (restricted to allowed_countries if set)
    by_country: dict[str, list[CheckResult]] = {}
    for r in alive:
        if r.country and r.country != "XX":
            if allowed_countries and r.country not in allowed_countries:
                continue
            by_country.setdefault(r.country, []).append(r)
    for cc in by_country:
        by_country[cc].sort(key=_sort_key_default)

    # 2. Build all.txt (Variant B: fair 2-pass deduplicated quotas so no category is starved)
    used_fps: set[str] = set()
    all_sub_cnt: Counter[str] = Counter()
    all_sni_cnt: Counter[str] = Counter()

    # Inside all.txt, reserve [AI] for servers that actually work with Gemini (or dual-AI),
    # rather than letting ChatGPT-only nodes drain all slots ahead of [YT] and [Games].
    ai_all_pool = [r for r in ai_pool if r.ai_ok or r.services.get("gemini")]
    if not ai_all_pool:
        ai_all_pool = ai_pool

    q_uni = int(quotas.get("universal", 15))
    q_games = int(quotas.get("games", 12))
    q_yt = int(quotas.get("youtube", 12))
    q_ai = int(quotas.get("ai", 12))
    q_soc = int(quotas.get("socials", 10))
    q_wl = int(quotas.get("whitelist", 15))

    category_specs: list[tuple[str, list[CheckResult], int]] = [
        ("Универсал", universal_pool, q_uni),
        ("Игры", games_pool, q_games),
        ("YT", youtube_pool, q_yt),
        ("AI", ai_all_pool, q_ai),
        ("Social", socials_pool, q_soc),
        ("WL", whitelist_pool, q_wl),
    ]

    section_lines: dict[str, list[str]] = {prefix: [] for prefix, _, _ in category_specs}
    country_quotas: dict[str, int] = quotas.get("countries", {"DE": 10, "NL": 10, "PL": 10})
    for cc in country_quotas:
        section_lines.setdefault(cc.upper(), [])

    def _take_into(pool: list[CheckResult], add_limit: int, prefix: str) -> None:
        taken = 0
        bucket = section_lines.setdefault(prefix, [])
        for res in pool:
            if taken >= add_limit:
                break
            if res.node.fingerprint in used_fps:
                continue
            sk = _subnet_key(res.node.host)
            fk = _farm_sni_key(res.node.sni)
            if max_sub_all > 0 and sk and all_sub_cnt[sk] >= max_sub_all:
                continue
            if max_farm_all > 0 and fk and all_sni_cnt[fk] >= max_farm_all:
                continue
            used_fps.add(res.node.fingerprint)
            if sk:
                all_sub_cnt[sk] += 1
            if fk:
                all_sni_cnt[fk] += 1
            label = format_node_label(res, prefix=prefix)
            bucket.append(attach_label_to_uri(res.node, label))
            taken += 1

    # Pass 1: guaranteed base share per category (allocate WL base before Social/YT drain it,
    # while keeping final display order in `ordered_prefixes` below).
    pass1_order = [
        ("Универсал", universal_pool, min(q_uni, 6)),
        ("WL", whitelist_pool, min(q_wl, 5)),
        ("Игры", games_pool, min(q_games, 5)),
        ("YT", youtube_pool, min(q_yt, 5)),
        ("AI", ai_all_pool, min(q_ai, 4)),
        ("Social", socials_pool, min(q_soc, 3)),
    ]
    for prefix, pool, base_cap in pass1_order:
        _take_into(pool, base_cap, prefix)

    # Pass 2: top up remaining unused capacity up to full quotas
    for prefix, pool, full_cap in category_specs:
        remaining = max(0, full_cap - len(section_lines[prefix]))
        if remaining > 0:
            _take_into(pool, remaining, prefix)

    # Pass 3: fill key country quotas
    for cc, q_lim in country_quotas.items():
        cc_u = cc.upper()
        _take_into(by_country.get(cc_u, []), int(q_lim), cc_u)

    ordered_prefixes = [p for p, _, _ in category_specs] + [cc.upper() for cc in country_quotas]
    all_lines: list[str] = []
    all_section_counts: dict[str, int] = {}
    for prefix in ordered_prefixes:
        lines = section_lines.get(prefix, [])
        all_lines.extend(lines)
        all_section_counts[prefix] = len(lines)

    # Diversify category files so one /24 farm can't dominate a subscription
    uni_out = _diversify_pool(universal_pool, cat_limit, max_sub_cat, max_farm_all * 2)
    games_out = _diversify_pool(games_pool, cat_limit, max_sub_cat, max_farm_all * 2)
    yt_out = _diversify_pool(youtube_pool, cat_limit, max_sub_cat, max_farm_all * 2)
    ai_out = _diversify_pool(ai_pool, cat_limit, max_sub_cat, max_farm_all * 2)
    soc_out = _diversify_pool(socials_pool, cat_limit, max_sub_cat, max_farm_all * 2)
    wl_out = _diversify_pool(whitelist_pool, cat_limit, max_sub_cat, max_farm_all * 2)

    # One-button Happ Auto-Select JSON (Variant 1: strictly Universal first, soft top-up if < limit)
    auto_limit = int(exp_cfg.get("auto_json_limit", 15))
    auto_candidates: list[CheckResult] = list(universal_pool)
    auto_seen = {r.node.fingerprint for r in auto_candidates}
    if len(auto_candidates) < auto_limit:
        topup = sorted(
            [r for r in cat_alive if r.node.fingerprint not in auto_seen and r.youtube_ok],
            key=lambda r: (
                -r.passed_services_count,
                0 if r.ai_ok else 1,
                0 if r.services.get("discord") else 1,
                _sort_key_default(r),
            ),
        )
        auto_candidates.extend(topup)
    auto_out = _diversify_pool(auto_candidates, auto_limit, max_sub_all, max_farm_all)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    auto_json_count = 0
    auto_path = out_dir / "auto.json"
    if auto_out:
        auto_cfg = build_happ_auto_json(auto_out, brand=brand, updated_at=now_str)
        auto_json_count = int((auto_cfg.get("_meta") or {}).get("nodes", 0))
        out_dir.mkdir(parents=True, exist_ok=True)
        auto_path.write_text(
            json.dumps(auto_cfg, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    else:
        auto_path.unlink(missing_ok=True)

    # Write main subscriptions
    _write_subscription(
        out_dir / "all.txt",
        _format_profile_title(brand, "Всё сразу"),
        all_lines,
        update_hours,
        announce=announce,
        support_url=support_url,
    )
    _write_subscription(
        out_dir / "universal.txt",
        _format_profile_title(brand, "Универсал"),
        [attach_label_to_uri(r.node, format_node_label(r)) for r in uni_out],
        update_hours,
        announce=announce,
        support_url=support_url,
    )
    _write_subscription(
        out_dir / "games.txt",
        _format_profile_title(brand, "Для игр", "Игры"),
        [attach_label_to_uri(r.node, format_node_label(r)) for r in games_out],
        update_hours,
        announce=announce,
        support_url=support_url,
    )
    _write_subscription(
        out_dir / "youtube.txt",
        _format_profile_title(brand, "YouTube"),
        [attach_label_to_uri(r.node, format_node_label(r)) for r in yt_out],
        update_hours,
        announce=announce,
        support_url=support_url,
    )
    _write_subscription(
        out_dir / "ai.txt",
        _format_profile_title(brand, "Нейросети", "AI"),
        [attach_label_to_uri(r.node, format_node_label(r)) for r in ai_out],
        update_hours,
        announce=announce,
        support_url=support_url,
    )
    _write_subscription(
        out_dir / "socials.txt",
        _format_profile_title(brand, "Соцсети"),
        [attach_label_to_uri(r.node, format_node_label(r)) for r in soc_out],
        update_hours,
        announce=announce,
        support_url=support_url,
    )
    _write_subscription(
        out_dir / "whitelist.txt",
        _format_profile_title(brand, "Белые списки", "WL"),
        [attach_label_to_uri(r.node, format_node_label(r, prefix="WL")) for r in wl_out],
        update_hours,
        announce=announce,
        support_url=support_url,
    )

    # Optional fallback list of trusted WL-source nodes that failed from US runner (possible RU-only ingress)
    unverified_wl_count = 0
    if exp_cfg.get("save_unverified_whitelist", True):
        alive_fps = {r.node.fingerprint for r in alive}
        unverified_lim = int(exp_cfg.get("unverified_whitelist_limit", 150))
        unverified_nodes = [
            n
            for n in all_collected_nodes
            if n.is_whitelist_source and n.fingerprint not in alive_fps
        ][:unverified_lim]
        unverified_lines = [
            attach_label_to_uri(n, f"[WL-Резерв] {n.transport_label} • {n.sni or n.host}")
            for n in unverified_nodes
        ]
        unverified_wl_count = len(unverified_lines)
        _write_subscription(
            out_dir / "whitelist_unverified.txt",
            _format_profile_title(brand, "WL Резерв"),
            unverified_lines,
            update_hours,
            announce=announce,
            support_url=support_url,
        )

    # Clean stale country files and write fresh ones for countries with >= country_min nodes
    countries_dir = out_dir / "countries"
    countries_dir.mkdir(parents=True, exist_ok=True)
    for old_f in countries_dir.glob("*.txt"):
        old_f.unlink(missing_ok=True)

    exported_countries: dict[str, int] = {}
    for cc, pool in sorted(by_country.items(), key=lambda kv: -len(kv[1])):
        if len(pool) < country_min:
            continue
        selected = _diversify_pool(pool, country_limit, max_sub_cat, max_farm_all * 2)
        cname = COUNTRY_NAMES_RU.get(cc, cc)
        _write_subscription(
            countries_dir / f"{cc.lower()}.txt",
            _format_profile_title(brand, f"{country_flag(cc)} {cname}", f"{country_flag(cc)} {cc}"),
            [attach_label_to_uri(r.node, format_node_label(r)) for r in selected],
            update_hours,
            announce=announce,
            support_url=support_url,
        )
        exported_countries[cc] = len(selected)

    # Compute pre-save stability metric before updating alive_cache.json
    stable_3plus = sum(1 for r in alive if r.node.alive_streak >= 3)

    # Persist alive cache
    ttl_hours = float(settings_cfg.get("checker", {}).get("cache_ttl_hours", 48))
    save_alive_cache(cache_path, alive, ttl_hours)

    # Build stats & human-readable report
    proto_counts = Counter(r.node.protocol for r in alive)
    transport_counts = Counter(r.node.transport_label for r in alive)
    country_counts = Counter(r.country for r in alive)
    service_counts = {
        svc: sum(1 for r in alive if r.services.get(svc))
        for svc in ("youtube", "gemini", "chatgpt", "instagram", "discord", "twitch")
    }
    service_counts["discord_ws"] = sum(1 for r in alive if r.discord_ws_ok)
    service_counts["udp_ok"] = sum(1 for r in alive if r.udp_ok)
    service_counts["udp_lossless"] = sum(1 for r in alive if r.udp_received >= 3)

    # Per-source effectiveness (current run + 7-day rolling average)
    cfg_src_list = list(configured_sources or [])
    src_names = set(cfg_src_list)
    for r in alive:
        src_names.update(s for s in r.node.sources if s not in ("cache", "ru_pool"))

    uni_fps = {r.node.fingerprint for r in universal_pool}
    yt_fps = {r.node.fingerprint for r in youtube_pool}
    ai_fps = {r.node.fingerprint for r in ai_pool}
    wl_fps = {r.node.fingerprint for r in whitelist_pool}

    current_by_source: dict[str, dict[str, int]] = {
        s: {"alive": 0, "universal": 0, "yt": 0, "ai": 0, "wl": 0, "in_all": 0}
        for s in src_names
    }
    for r in alive:
        fp = r.node.fingerprint
        for s in r.node.sources:
            if s in ("cache", "ru_pool"):
                continue
            bucket = current_by_source.setdefault(
                s, {"alive": 0, "universal": 0, "yt": 0, "ai": 0, "wl": 0, "in_all": 0}
            )
            bucket["alive"] += 1
            if fp in uni_fps:
                bucket["universal"] += 1
            if fp in yt_fps:
                bucket["yt"] += 1
            if fp in ai_fps:
                bucket["ai"] += 1
            if fp in wl_fps:
                bucket["wl"] += 1
            if fp in used_fps:
                bucket["in_all"] += 1

    hist_file = history_path or (cache_path.parent / "source_history.json")
    history_runs_7d, source_leaderboard = _update_source_history(
        history_path=hist_file,
        current_by_source=current_by_source,
        configured_sources=cfg_src_list,
        ru_pool_used=ru_pool_used,
        window_days=7,
    )

    stats = {
        "updated_at": now_str,
        "ru_pool_used": ru_pool_used,
        "ru_pool_status": ru_pool_status or (
            "Активен (проверено из РФ + 128КБ анти-ТСПУ)"
            if ru_pool_used
            else "Прямой сбор из РФ-источников"
        ),
        "collected_unique": len(all_collected_nodes),
        "tested_xray": len(results),
        "alive_total": len(alive),
        "stable_nodes_3plus": stable_3plus,
        "categories": {
            "all_mix": len(all_lines),
            "all_sections": all_section_counts,
            "auto_json": auto_json_count,
            "universal": len(uni_out),
            "games": len(games_out),
            "youtube": len(yt_out),
            "ai": len(ai_out),
            "socials": len(soc_out),
            "whitelist_verified": len(wl_out),
            "whitelist_unverified": unverified_wl_count,
        },
        "services": service_counts,
        "protocols": dict(proto_counts.most_common()),
        "transports": dict(transport_counts.most_common()),
        "countries_all": dict(country_counts.most_common()),
        "countries_exported": exported_countries,
        "sources": source_stats,
        "history_runs_7d": history_runs_7d,
        "source_leaderboard": source_leaderboard,
    }

    (out_dir / "stats.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    _write_report_md(out_dir / "report.md", stats)
    return stats


def _write_report_md(path: Path, stats: dict[str, Any]) -> None:
    ru_mode_str = stats.get("ru_pool_status") or (
        "Активен (проверено из РФ + 128КБ анти-ТСПУ)"
        if stats.get("ru_pool_used")
        else "Нет (прямой сбор из РФ-источников)"
    )
    lines = [
        "# Отчёт проверки VPN-конфигов",
        "",
        f"**Обновлено:** `{stats['updated_at']}`",
        f"**Двухэтапный РФ-фильтр (`ru-pool`):** {ru_mode_str}",
        "",
        "## Сводка",
        f"- Уникальных валидных собрано: **{stats['collected_unique']}**",
        f"- Проверено через Xray-core: **{stats['tested_xray']}**",
        f"- Живых серверов: **{stats['alive_total']}**",
        "",
        "## Категории подписок (`output/`)",
        "| Файл | Описание | Кол-во |",
        "|---|---|---|",
        f"| `output/all.txt` | Всё сразу (микс без дублей) | {stats['categories']['all_mix']} |",
        f"| `output/auto.json` | Автовыбор 1 кнопкой (Happ JSON • Универсал + RU-Direct) | {stats['categories'].get('auto_json', 0)} |",
        f"| `output/universal.txt` | Универсал (все сервисы сразу) | {stats['categories']['universal']} |",
        f"| `output/games.txt` | Для игр (UDP 0% потерь + Европа + Discord) | {stats['categories']['games']} |",
        f"| `output/youtube.txt` | YouTube (без бот-чека) | {stats['categories']['youtube']} |",
        f"| `output/ai.txt` | Нейросети (Gemini + ChatGPT) | {stats['categories']['ai']} |",
        f"| `output/socials.txt` | Соцсети (IG / DC / Twitch) | {stats['categories']['socials']} |",
        f"| `output/whitelist.txt` | Белые списки (проверенные) | {stats['categories']['whitelist_verified']} |",
        f"| `output/whitelist_unverified.txt` | Белые списки (резерв РФ-вход) | {stats['categories']['whitelist_unverified']} |",
        "",
        "## Состав `all.txt` по блокам",
        ", ".join(f"`[{k}]`: {v}" for k, v in stats["categories"]["all_sections"].items()),
        "",
        "## Доступность сервисов среди живых нод",
        "| Сервис | Прошли проверку |",
        "|---|---|",
    ]
    for svc, cnt in stats["services"].items():
        lines.append(f"| {svc} | {cnt} |")

    lines.extend(
        [
            "",
            "## Распределение по странам (реальный Exit IP)",
            "| Страна | Код | Живых | Файл подписки |",
            "|---|---|---|---|",
        ]
    )
    exported = stats["countries_exported"]
    for cc, cnt in stats["countries_all"].items():
        cname = COUNTRY_NAMES_RU.get(cc, cc)
        fcol = f"`output/countries/{cc.lower()}.txt`" if cc in exported else "—"
        lines.append(f"| {country_flag(cc)} {cname} | `{cc}` | {cnt} | {fcol} |")

    lines.extend(
        [
            "",
            "## Транспорты среди живых",
            "| Транспорт | Кол-во |",
            "|---|---|",
        ]
    )
    for tr, cnt in stats["transports"].items():
        lines.append(f"| {tr} | {cnt} |")

    lb = stats.get("source_leaderboard") or {}
    if lb:
        runs_7d = stats.get("history_runs_7d", 1)
        lines.extend(
            [
                "",
                f"## Рейтинг источников (сейчас и среднее за 7 дней — {runs_7d} прогонов)",
                "| Источник | Сейчас (жив / all.txt) | Ср. живых (7д) | Ср. Универсал (7д) | Ср. WL (7д) | Ср. в all.txt (7д) | Статус |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for name, m in lb.items():
            lines.append(
                f"| `{name}` | {m['cur_alive']} / {m['cur_in_all']} | {m['avg_alive_7d']} | "
                f"{m['avg_universal_7d']} | {m['avg_wl_7d']} | {m['avg_in_all_7d']} | {m['status']} |"
            )

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
