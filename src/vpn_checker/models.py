from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ProxyNode:
    """Normalized proxy configuration parsed from a share URI."""

    fingerprint: str
    protocol: str  # vless, hysteria2, trojan, vmess
    raw_uri: str  # Original URI without fragment (clean, valid for Happ)
    host: str
    port: int
    security: str  # reality, tls, none
    transport: str  # tcp, ws, grpc, xhttp, httpupgrade, hysteria
    sni: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    sources: set[str] = field(default_factory=set)
    source_priority: int = 2  # 1 = RU/TSPU-verified sources, 2 = global/TG sources
    is_whitelist_source: bool = False
    is_whitelist_heuristic: bool = False
    from_cache: bool = False
    last_seen_alive: float = 0.0
    alive_streak: int = 0
    ru_latency_ms: int = 99999

    @property
    def is_whitelist(self) -> bool:
        return self.is_whitelist_source or self.is_whitelist_heuristic

    @property
    def is_udp(self) -> bool:
        return self.protocol == "hysteria2"

    @property
    def is_game_transport(self) -> bool:
        """Low-jitter transports suitable for online games and Discord Voice (no HTTP/2 XHTTP/gRPC)."""
        if self.protocol == "hysteria2":
            return True
        return (
            self.protocol == "vless"
            and self.security == "reality"
            and self.transport in ("tcp", "raw")
        )

    @property
    def game_transport_rank(self) -> int:
        if self.protocol == "vless" and self.security == "reality" and self.transport in ("tcp", "raw"):
            flow = str(self.params.get("flow", "")).strip().lower()
            return 0 if "vision" in flow else 1
        if self.protocol == "hysteria2":
            return 2
        return 5

    def __repr__(self) -> str:
        # Redact credentials (raw_uri, uuid, password, auth) from logs and tracebacks
        return (
            f"ProxyNode(fp={self.fingerprint!r}, proto={self.protocol!r}, "
            f"host={self.host!r}, port={self.port}, sec={self.security!r}, "
            f"tr={self.transport!r}, sni={self.sni!r})"
        )

    @property
    def transport_label(self) -> str:
        if self.protocol == "hysteria2":
            return "Hy2"
        if self.security == "reality":
            if self.transport == "xhttp":
                return "XHTTP-Reality"
            if self.transport == "grpc":
                return "gRPC-Reality"
            return "Reality"
        if self.protocol == "trojan":
            return "Trojan"
        if self.protocol == "vmess":
            return "VMess"
        if self.transport == "xhttp":
            return "XHTTP"
        if self.transport == "ws":
            return "WS-TLS"
        if self.transport == "grpc":
            return "gRPC-TLS"
        if self.transport == "httpupgrade":
            return "HTTPUpgrade-TLS"
        return self.protocol.upper()

    @property
    def dpi_rank(self) -> int:
        """Lower is better for DPI resistance & universal Happ compatibility."""
        if self.protocol == "vless" and self.security == "reality" and self.transport in ("tcp", "raw"):
            return 0
        if self.protocol == "vless" and self.security == "reality" and self.transport == "xhttp":
            return 1
        if self.protocol == "vless" and self.security == "reality":
            return 2
        if self.protocol == "hysteria2":
            return 3
        if self.protocol == "trojan" and self.security == "reality":
            return 4
        if self.protocol == "vless" and self.security == "tls" and self.transport == "xhttp":
            return 5
        if self.protocol == "trojan" and self.security == "tls":
            return 6
        if self.protocol == "vless" and self.security == "tls":
            return 7
        if self.protocol == "vmess" and self.security == "tls":
            return 8
        return 10


@dataclass
class CheckResult:
    """Result of probing a ProxyNode through Xray-core."""

    node: ProxyNode
    alive: bool = False
    latency_ms: int = 99999
    exit_ip: str = ""
    country: str = "XX"  # ISO-3166 alpha-2 from real exit IP
    google_gl: str = ""  # Google consumer GeoIP country code (from YouTube sw.js_data / GL)
    services: dict[str, bool] = field(default_factory=dict)
    service_notes: dict[str, str] = field(default_factory=dict)
    youtube_kbps: float = 0.0
    udp_ok: bool = False
    udp_received: int = 0
    udp_rtt_ms: int = 99999
    discord_ws_ok: bool = False
    error: str = ""

    @property
    def ai_ok(self) -> bool:
        return bool(self.services.get("gemini") and self.services.get("chatgpt"))

    @property
    def youtube_ok(self) -> bool:
        return bool(self.services.get("youtube"))

    @property
    def socials_ok(self) -> bool:
        return bool(
            self.services.get("instagram")
            and self.services.get("discord")
            and self.services.get("twitch")
        )

    @property
    def socials_score(self) -> int:
        return sum(
            1 for k in ("instagram", "discord", "twitch") if self.services.get(k)
        )

    def is_universal(self, required: list[str]) -> bool:
        return self.alive and all(self.services.get(s, False) for s in required)

    @property
    def passed_services_count(self) -> int:
        return sum(1 for v in self.services.values() if v)
