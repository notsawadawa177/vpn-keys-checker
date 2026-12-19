from __future__ import annotations

import base64
import hashlib
import html
import ipaddress
import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .models import ProxyNode

# Match share links across raw text, HTML, or subscription blobs (excluding zero-width chars)
URI_PATTERN = re.compile(
    r"(?:vless|vmess|trojan|hysteria2|hy2)://[^\s\u200b\u200c\u200d\ufeff\"'<>`\\]+",
    re.IGNORECASE,
)

# Common trailing punctuation when URIs appear inside prose/markdown/HTML
# Note: keep '}' so JSON-valued query params like extra={...} stay intact
TRAILING_JUNK = ".,;)]>\"'`"
PSEUDO_TLDS = (".lan", ".local", ".internal", ".localhost", ".home.arpa")


def _safe_b64decode(data: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", data.strip())
    if not cleaned:
        return None
    # Support both standard and URL-safe base64
    cleaned = cleaned.replace("-", "+").replace("_", "/")
    pad = (-len(cleaned)) % 4
    cleaned += "=" * pad
    try:
        return base64.b64decode(cleaned, validate=False)
    except Exception:
        return None


def decode_subscription_text(raw_text: str) -> str:
    """Return raw text, decoding Base64 subscription payloads if detected."""
    text = raw_text.strip()
    if not text:
        return ""
    # If share URIs are already plainly visible, keep as-is (plus HTML unescape)
    if URI_PATTERN.search(text):
        return html.unescape(text)
    # Try Base64 decoding (common for v2ray subscriptions)
    decoded = _safe_b64decode(text)
    if decoded:
        try:
            decoded_str = decoded.decode("utf-8", errors="ignore")
            if URI_PATTERN.search(decoded_str):
                return html.unescape(decoded_str)
        except Exception:
            pass
    return html.unescape(text)


def extract_uris(text: str) -> list[str]:
    """Extract raw proxy share URIs from text or Base64 subscription content."""
    decoded = decode_subscription_text(text)
    if not decoded:
        return []
    found: list[str] = []
    for match in URI_PATTERN.findall(decoded):
        uri = match.strip().rstrip(TRAILING_JUNK)
        if uri:
            found.append(uri)
    return found


def _is_valid_public_host(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    h = host.strip().lower().strip("[]").rstrip(".")
    if h in ("localhost", "0.0.0.0", "127.0.0.1", "::1", "example.com", "your.server.com"):
        return False
    if h.endswith(PSEUDO_TLDS):
        return False
    if " " in h or "/" in h or "@" in h:
        return False
    # Reject alternate numeric/octal/hex IPv4 representations (e.g. 0177.0.0.1, 0x7f000001)
    if re.match(r"^(?:0[0-7]+|\d+|0x[0-9a-f]+)(?:\.(?:0[0-7]+|\d+|0x[0-9a-f]+)){0,3}$", h):
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            return False
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    try:
        ip = ipaddress.ip_address(h)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False
        return True
    except ValueError:
        # Domain name sanity check
        if "." not in h:
            return False
        if not re.match(r"^[a-z0-9._-]+$", h):
            return False
        return True


def _matches_whitelist_sni(
    sni: str,
    host: str,
    suffixes: tuple[str, ...],
    excludes: tuple[str, ...],
) -> bool:
    for candidate in (sni, host):
        c = (candidate or "").strip().lower().rstrip(".")
        if not c:
            continue
        if any(c == ex or c.endswith("." + ex) for ex in excludes):
            continue
        for suf in suffixes:
            s = suf.lower().lstrip(".")
            if suf.startswith("."):
                if c.endswith(suf.lower()):
                    return True
            else:
                if c == s or c.endswith("." + s):
                    return True
    return False


def _make_fingerprint(parts: list[Any], case_sensitive_idx: set[int] | None = None) -> str:
    cs = case_sensitive_idx or set()
    norm = [
        str(p).strip() if idx in cs else str(p).strip().lower()
        for idx, p in enumerate(parts)
    ]
    joined = "|".join(norm)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:24]


def _strip_fragment(uri: str) -> str:
    return uri.split("#", 1)[0].strip()


def _parse_port(raw_port: str | int | None) -> int | None:
    if raw_port is None:
        return None
    if isinstance(raw_port, int):
        return raw_port if 1 <= raw_port <= 65535 else None
    s = str(raw_port).strip()
    if not s:
        return None
    # Hysteria2 sometimes uses port ranges like 20000-30000 or 20000,20001
    if "-" in s:
        s = s.split("-", 1)[0]
    if "," in s:
        s = s.split(",", 1)[0]
    try:
        p = int(s)
        return p if 1 <= p <= 65535 else None
    except ValueError:
        return None


def _get_q(qs: dict[str, list[str]], key: str, default: str = "") -> str:
    vals = qs.get(key)
    if not vals:
        return default
    return vals[0].strip()


def _is_ip_literal(value: str) -> bool:
    v = (value or "").strip().strip("[]")
    if not v:
        return False
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _normalize_fp(fp: str) -> str:
    val = (fp or "").strip()
    if not val or val.lower() in ("unsafe", "random", "randomized"):
        return "chrome"
    return val


def _is_blocked_sni(sni: str, blocked_sni: tuple[str, ...]) -> bool:
    c = (sni or "").strip().lower().rstrip(".")
    if not c or not blocked_sni:
        return False
    for b in blocked_sni:
        b_clean = b.strip().lower().lstrip(".")
        if not b_clean:
            continue
        if c == b_clean or c.endswith("." + b_clean):
            return True
    return False


def parse_uri(
    uri: str,
    allowed_protocols: set[str],
    require_tls_or_reality: bool = True,
    wl_suffixes: tuple[str, ...] = (),
    wl_excludes: tuple[str, ...] = (),
    blocked_sni: tuple[str, ...] = (),
    require_reality_for_vless: bool = False,
    allowed_vless_transports: set[str] | None = None,
) -> ProxyNode | None:
    """Parse and validate a single proxy share URI into a ProxyNode."""
    clean_uri = _strip_fragment(uri)
    if not clean_uri or "://" not in clean_uri:
        return None

    scheme = clean_uri.split("://", 1)[0].lower()
    if scheme == "hy2":
        protocol = "hysteria2"
    else:
        protocol = scheme

    if protocol not in allowed_protocols:
        return None

    node: ProxyNode | None = None
    if protocol == "vmess":
        node = _parse_vmess(
            clean_uri, require_tls_or_reality, wl_suffixes, wl_excludes
        )
    elif protocol == "vless":
        node = _parse_vless(
            clean_uri,
            require_tls_or_reality,
            wl_suffixes,
            wl_excludes,
            require_reality=require_reality_for_vless,
            allowed_transports=allowed_vless_transports,
        )
    elif protocol == "trojan":
        node = _parse_trojan(
            clean_uri, require_tls_or_reality, wl_suffixes, wl_excludes
        )
    elif protocol == "hysteria2":
        node = _parse_hysteria2(
            clean_uri, wl_suffixes, wl_excludes
        )

    if node and _is_blocked_sni(unquote(node.sni), blocked_sni):
        return None
    return node


def _parse_vless(
    clean_uri: str,
    require_tls_or_reality: bool,
    wl_suffixes: tuple[str, ...],
    wl_excludes: tuple[str, ...],
    require_reality: bool = False,
    allowed_transports: set[str] | None = None,
) -> ProxyNode | None:
    try:
        parsed = urlsplit(clean_uri)
        raw_port = parsed.port
    except ValueError:
        return None

    uuid = unquote(parsed.username or "").strip()
    host = (parsed.hostname or "").strip()
    port = _parse_port(raw_port)
    if not uuid or not port or not _is_valid_public_host(host):
        return None

    qs = parse_qs(parsed.query, keep_blank_values=False)
    security = _get_q(qs, "security", "none").lower()
    if security not in ("reality", "tls", "none", ""):
        return None
    if not security:
        security = "none"

    if require_reality and security != "reality":
        return None
    if require_tls_or_reality and security not in ("reality", "tls"):
        return None

    transport = _get_q(qs, "type", "tcp").lower()
    if transport == "splithttp":
        transport = "xhttp"
    elif transport == "raw":
        transport = "tcp"
    elif transport == "gun":
        transport = "grpc"
    if allowed_transports is not None:
        valid_transports = allowed_transports
    elif security == "reality":
        valid_transports = {"tcp", "xhttp", "grpc"}
    else:
        valid_transports = {"tcp", "ws", "grpc", "xhttp", "httpupgrade"}
    if transport not in valid_transports:
        return None

    sni = unquote(_get_q(qs, "sni") or _get_q(qs, "peer") or _get_q(qs, "host")).strip()
    pbk = _get_q(qs, "pbk")
    if security == "reality":
        if not pbk:
            return None
        # RFC 6066 forbids IP literals in SNI; Reality requires a real domain decoy
        if not sni or _is_ip_literal(sni):
            return None

    fp_val = _normalize_fp(_get_q(qs, "fp", "chrome"))

    params = {
        "uuid": uuid,
        "encryption": _get_q(qs, "encryption", "none") or "none",
        "flow": _get_q(qs, "flow"),
        "sni": sni,
        "fp": fp_val,
        "pbk": pbk,
        "sid": _get_q(qs, "sid"),
        "spx": unquote(_get_q(qs, "spx")),
        "alpn": unquote(_get_q(qs, "alpn")),
        "path": unquote(_get_q(qs, "path")),
        "host": unquote(_get_q(qs, "host")),
        "serviceName": unquote(_get_q(qs, "serviceName") or _get_q(qs, "service_name")),
        "mode": _get_q(qs, "mode"),
        "headerType": _get_q(qs, "headerType"),
        "allowInsecure": _get_q(qs, "allowInsecure") in ("1", "true")
        or _get_q(qs, "insecure") in ("1", "true"),
        "extra": unquote(_get_q(qs, "extra")),
    }

    fp = _make_fingerprint(
        [
            "vless",
            host,
            port,
            uuid,
            transport,
            security,
            sni,
            pbk,
            params["sid"],
            params["flow"] if transport == "tcp" else "",
            params["path"] if transport != "tcp" else "",
            params["serviceName"] if transport == "grpc" else "",
            params["host"] if transport != "tcp" else "",
            params["extra"],
        ],
        case_sensitive_idx={7, 8, 10, 11, 13},
    )
    wl_heur = _matches_whitelist_sni(sni or params["host"], host, wl_suffixes, wl_excludes)
    return ProxyNode(
        fingerprint=fp,
        protocol="vless",
        raw_uri=clean_uri,
        host=host,
        port=port,
        security=security,
        transport=transport,
        sni=sni,
        params=params,
        is_whitelist_heuristic=wl_heur,
    )


def _parse_trojan(
    clean_uri: str,
    require_tls_or_reality: bool,
    wl_suffixes: tuple[str, ...],
    wl_excludes: tuple[str, ...],
) -> ProxyNode | None:
    try:
        parsed = urlsplit(clean_uri)
        raw_port = parsed.port
    except ValueError:
        return None

    password = unquote(parsed.username or "").strip()
    host = (parsed.hostname or "").strip()
    port = _parse_port(raw_port)
    if not password or not port or not _is_valid_public_host(host):
        return None

    qs = parse_qs(parsed.query, keep_blank_values=False)
    # Trojan uses TLS by default unless explicitly disabled
    security = _get_q(qs, "security", "tls").lower() or "tls"
    if require_tls_or_reality and security not in ("tls", "reality"):
        return None

    transport = _get_q(qs, "type", "tcp").lower()
    if transport == "splithttp":
        transport = "xhttp"
    elif transport == "raw":
        transport = "tcp"
    elif transport == "gun":
        transport = "grpc"
    valid_tr = {"tcp", "xhttp", "grpc"} if security == "reality" else {"tcp", "ws", "grpc", "xhttp", "httpupgrade"}
    if transport not in valid_tr:
        return None

    sni = unquote(_get_q(qs, "sni") or _get_q(qs, "peer") or _get_q(qs, "host") or host).strip()
    pbk = _get_q(qs, "pbk")
    if security == "reality":
        if not pbk or not sni or _is_ip_literal(sni):
            return None

    params = {
        "password": password,
        "sni": sni,
        "fp": _normalize_fp(_get_q(qs, "fp", "chrome")),
        "pbk": pbk,
        "sid": _get_q(qs, "sid"),
        "spx": unquote(_get_q(qs, "spx")),
        "alpn": unquote(_get_q(qs, "alpn")),
        "path": unquote(_get_q(qs, "path")),
        "host": unquote(_get_q(qs, "host")),
        "serviceName": unquote(_get_q(qs, "serviceName") or _get_q(qs, "service_name")),
        "mode": _get_q(qs, "mode"),
        "allowInsecure": _get_q(qs, "allowInsecure") in ("1", "true")
        or _get_q(qs, "insecure") in ("1", "true"),
    }

    fp = _make_fingerprint(
        [
            "trojan",
            host,
            port,
            password,
            transport,
            security,
            sni,
            pbk,
            params["sid"],
            params["path"],
            params["serviceName"],
        ],
        case_sensitive_idx={3, 7, 8, 9, 10},
    )
    wl_heur = _matches_whitelist_sni(sni or params["host"], host, wl_suffixes, wl_excludes)
    return ProxyNode(
        fingerprint=fp,
        protocol="trojan",
        raw_uri=clean_uri,
        host=host,
        port=port,
        security=security,
        transport=transport,
        sni=sni,
        params=params,
        is_whitelist_heuristic=wl_heur,
    )


def _parse_vmess(
    clean_uri: str,
    require_tls_or_reality: bool,
    wl_suffixes: tuple[str, ...],
    wl_excludes: tuple[str, ...],
) -> ProxyNode | None:
    payload = clean_uri.split("://", 1)[1]
    raw_bytes = _safe_b64decode(payload)
    if not raw_bytes:
        return None
    try:
        cfg = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    except Exception:
        return None
    if not isinstance(cfg, dict):
        return None

    host = str(cfg.get("add", "")).strip()
    port = _parse_port(cfg.get("port"))
    uuid = str(cfg.get("id", "")).strip()
    if not host or not port or not uuid or not _is_valid_public_host(host):
        return None

    tls_val = str(cfg.get("tls", "")).strip().lower()
    security = "tls" if tls_val in ("tls", "1", "true") else "none"
    if require_tls_or_reality and security != "tls":
        return None

    transport = str(cfg.get("net", "tcp")).strip().lower()
    if transport == "splithttp":
        transport = "xhttp"
    if transport == "raw":
        transport = "tcp"
    if transport not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade"):
        return None

    sni = str(cfg.get("sni", "")).strip() or str(cfg.get("host", "")).strip()
    ws_host = str(cfg.get("host", "")).strip()
    path = str(cfg.get("path", "")).strip()

    try:
        aid = int(cfg.get("aid", 0) or 0)
    except (ValueError, TypeError):
        aid = 0

    params = {
        "uuid": uuid,
        "aid": aid,
        "scy": str(cfg.get("scy", "auto") or "auto").strip(),
        "sni": sni,
        "fp": _normalize_fp(str(cfg.get("fp", "chrome") or "chrome")),
        "alpn": str(cfg.get("alpn", "") or "").strip(),
        "host": ws_host,
        "path": path,
        "serviceName": path if transport == "grpc" else "",
        "headerType": str(cfg.get("type", "") or "").strip(),
        "allowInsecure": str(cfg.get("skip-cert-verify", "")).lower() in ("1", "true"),
        "vmess_raw_dict": cfg,
    }

    fp = _make_fingerprint(
        ["vmess", host, port, uuid, transport, security, sni, path, aid, params["scy"]],
        case_sensitive_idx={7},
    )
    wl_heur = _matches_whitelist_sni(sni or ws_host, host, wl_suffixes, wl_excludes)
    return ProxyNode(
        fingerprint=fp,
        protocol="vmess",
        raw_uri=clean_uri,
        host=host,
        port=port,
        security=security,
        transport=transport,
        sni=sni,
        params=params,
        is_whitelist_heuristic=wl_heur,
    )


def _parse_hysteria2(
    clean_uri: str,
    wl_suffixes: tuple[str, ...],
    wl_excludes: tuple[str, ...],
) -> ProxyNode | None:
    # Handle port ranges like hy2://pass@host:20000-30000/?sni=...
    body = clean_uri.split("://", 1)[1]
    query_part = ""
    if "?" in body:
        before_q, _, query_part = body.partition("?")
    else:
        before_q = body
    auth_part, _, _ = before_q.partition("/")

    if "@" not in auth_part:
        return None
    auth, hostport = auth_part.rsplit("@", 1)
    auth = unquote(auth).strip()
    if not auth:
        return None

    # Parse host and port (supporting IPv6 [::1]:443 and port ranges)
    host = ""
    raw_port = ""
    if hostport.startswith("["):
        end_bracket = hostport.find("]")
        if end_bracket == -1:
            return None
        host = hostport[1:end_bracket]
        after = hostport[end_bracket + 1 :]
        if after.startswith(":"):
            raw_port = after[1:]
    elif ":" in hostport:
        host, raw_port = hostport.rsplit(":", 1)
    else:
        host = hostport
        raw_port = "443"

    port = _parse_port(raw_port or "443")
    if not port or not _is_valid_public_host(host):
        return None

    qs = parse_qs(query_part, keep_blank_values=False)
    sni = unquote(_get_q(qs, "sni") or _get_q(qs, "peer") or host).strip()
    obfs = _get_q(qs, "obfs").lower()
    obfs_password = unquote(_get_q(qs, "obfs-password"))

    # Note: Xray-core v26 supports standard Hysteria2; salamander obfs uses finalmask.
    params = {
        "auth": auth,
        "sni": sni,
        "allowInsecure": _get_q(qs, "insecure") in ("1", "true")
        or _get_q(qs, "allowInsecure") in ("1", "true"),
        "obfs": obfs,
        "obfs_password": obfs_password,
        "mport": _get_q(qs, "mport"),
        "pinSHA256": _get_q(qs, "pinSHA256"),
    }

    fp = _make_fingerprint(
        ["hysteria2", host, port, auth, sni, obfs, obfs_password],
        case_sensitive_idx={3, 6},
    )
    wl_heur = _matches_whitelist_sni(sni, host, wl_suffixes, wl_excludes)
    return ProxyNode(
        fingerprint=fp,
        protocol="hysteria2",
        raw_uri=clean_uri,
        host=host,
        port=port,
        security="tls",
        transport="hysteria",
        sni=sni,
        params=params,
        is_whitelist_heuristic=wl_heur,
    )
