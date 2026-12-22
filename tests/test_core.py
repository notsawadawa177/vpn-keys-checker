from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vpn_checker.checker import (
    _extract_google_gl_from_sw,
    _extract_google_gl_from_yt_html,
    _select_diverse_pool,
)
from vpn_checker.exporter import _base_domain, build_happ_auto_json, export_all
from vpn_checker.models import CheckResult, ProxyNode
from vpn_checker.parser import extract_uris, parse_uri
from vpn_checker.xray_manager import DEFAULT_XRAY_VERSION, _parse_bool, _xray_download_url


class ParserTests(unittest.TestCase):
    def test_vmess_non_int_aid_does_not_crash(self) -> None:
        payload = {
            "v": "2",
            "add": "1.2.3.4",
            "port": "443",
            "id": "11111111-1111-1111-1111-111111111111",
            "aid": [1, 2],
            "net": "ws",
            "tls": "tls",
            "sni": "example.com",
            "fp": "randomized",
        }
        uri = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
        node = parse_uri(uri, {"vmess"}, require_tls_or_reality=True)
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.params["aid"], 0)
        self.assertEqual(node.params["fp"], "chrome")

    def test_reality_rejects_ip_sni_and_percent_encoded_blocked_sni(self) -> None:
        ip_uri = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&type=tcp&sni=1.2.3.4&pbk=AbC"
        self.assertIsNone(parse_uri(ip_uri, {"vless"}, True, blocked_sni=("cloudflare.com",)))

        enc_uri = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&type=tcp&sni=%63loudflare.com&pbk=AbC"
        self.assertIsNone(parse_uri(enc_uri, {"vless"}, True, blocked_sni=("cloudflare.com",)))

    def test_gun_alias_service_name_and_fp_normalization(self) -> None:
        uri = (
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443"
            "?security=reality&type=gun&service_name=MySvc&sni=www.apple.com&fp=unsafe&pbk=AbCdEf"
        )
        node = parse_uri(uri, {"vless"}, True, require_reality_for_vless=True, allowed_vless_transports={"tcp", "grpc"})
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.transport, "grpc")
        self.assertEqual(node.params["serviceName"], "MySvc")
        self.assertEqual(node.params["fp"], "chrome")

    def test_fingerprint_preserves_case_sensitive_pbk(self) -> None:
        u1 = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&type=tcp&sni=www.apple.com&pbk=AbCd"
        u2 = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&type=tcp&sni=www.apple.com&pbk=abcd"
        n1 = parse_uri(u1, {"vless"}, True)
        n2 = parse_uri(u2, {"vless"}, True)
        assert n1 and n2
        self.assertNotEqual(n1.fingerprint, n2.fingerprint)
        self.assertEqual(len(n1.fingerprint), 24)

    def test_invalid_hosts_rejected(self) -> None:
        for bad_host in ("127.0.0.1", "127.0.0.1.", "0177.0.0.1", "router.local", "box.internal"):
            uri = f"vless://11111111-1111-1111-1111-111111111111@{bad_host}:443?security=reality&type=tcp&sni=www.apple.com&pbk=AbC"
            self.assertIsNone(parse_uri(uri, {"vless"}, True), f"Expected rejection for {bad_host}")

    def test_extract_uris_keeps_json_closing_brace(self) -> None:
        raw = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&type=xhttp&sni=www.apple.com&pbk=AbC&extra={%22a%22:1}"
        extracted = extract_uris(raw)
        self.assertEqual(len(extracted), 1)
        self.assertTrue(extracted[0].endswith("extra={%22a%22:1}"))

    def test_repr_redacts_secrets(self) -> None:
        uri = "vless://super-secret-uuid@1.2.3.4:443?security=reality&type=tcp&sni=www.apple.com&pbk=secretPbk"
        node = parse_uri(uri, {"vless"}, True)
        assert node
        rep = repr(node)
        self.assertNotIn("super-secret-uuid", rep)
        self.assertNotIn("secretPbk", rep)

    def test_hysteria2_query_with_slash(self) -> None:
        uri = "hy2://MyPass@1.2.3.4:443?sni=www.apple.com&obfs=salamander&obfs-password=ObfPass&extra=/foo"
        node = parse_uri(uri, {"hysteria2"}, True)
        assert node
        self.assertEqual(node.params["auth"], "MyPass")
        self.assertEqual(node.params["obfs_password"], "ObfPass")


class EngineTests(unittest.TestCase):
    def test_xray_download_url_is_pinned(self) -> None:
        url, _ = _xray_download_url()
        self.assertIn(f"/releases/download/{DEFAULT_XRAY_VERSION}/", url)
        self.assertNotIn("/releases/latest/", url)

    def test_google_gl_extractors(self) -> None:
        sw_sample = ')]}\'\n\n[["yt.sw.adr",null,[[["en","RU",null,"31.77.158.180"]]]]]'
        self.assertEqual(_extract_google_gl_from_sw(sw_sample), "RU")
        sw_sg = ')]}\'\n\n[["yt.sw.adr",null,[[["en","SG",null,"168.138.161.153"]]]]]'
        self.assertEqual(_extract_google_gl_from_sw(sw_sg), "SG")
        yt_html = '...{"INNERTUBE_CONTEXT_GL":"NL","HL":"en"}...'
        self.assertEqual(_extract_google_gl_from_yt_html(yt_html), "NL")

    def test_parse_bool(self) -> None:
        self.assertFalse(_parse_bool("false"))
        self.assertFalse(_parse_bool("0"))
        self.assertFalse(_parse_bool(False))
        self.assertTrue(_parse_bool("1"))
        self.assertTrue(_parse_bool("true"))
        self.assertTrue(_parse_bool(True))

    def test_select_diverse_pool_small_limit(self) -> None:
        nodes = [
            ProxyNode(
                fingerprint=f"v_{i}", protocol="vless", raw_uri="", host="1.2.3.4",
                port=443, security="reality", transport="tcp",
            )
            for i in range(15)
        ] + [
            ProxyNode(
                fingerprint=f"h_{i}", protocol="hysteria2", raw_uri="", host="2.2.3.4",
                port=443, security="tls", transport="hysteria",
            )
            for i in range(5)
        ]
        chosen = _select_diverse_pool(nodes, limit=5)
        self.assertEqual(len(chosen), 5)
        self.assertTrue(any(n.protocol == "hysteria2" for n in chosen))

    def test_base_domain_multilabel(self) -> None:
        self.assertEqual(_base_domain("sub.alpha.co.uk"), "alpha.co.uk")
        self.assertEqual(_base_domain("sub.beta.co.uk"), "beta.co.uk")
        self.assertEqual(_base_domain("a.b.example.com"), "example.com")

    def test_auto_json_has_direct_ru_dns_and_export_all(self) -> None:
        settings = yaml.safe_load((ROOT / "config" / "settings.yaml").read_text(encoding="utf-8"))
        nodes = []
        for i in range(4):
            n = ProxyNode(
                fingerprint=f"fp_{i}",
                protocol="vless",
                raw_uri=f"vless://11111111-1111-1111-1111-{i:012d}@10.20.{i}.1:443?security=reality&type=tcp&sni=www.apple.com&pbk=abc",
                host=f"10.20.{i}.1",
                port=443,
                security="reality",
                transport="tcp",
                sni="www.apple.com",
                params={"uuid": f"11111111-1111-1111-1111-{i:012d}", "sni": "www.apple.com", "pbk": "abc", "fp": "chrome"},
                sources={"src_a"},
                source_priority=1,
            )
            nodes.append(
                CheckResult(
                    node=n, alive=True, latency_ms=100 + i, country="DE", youtube_kbps=250.0,
                    udp_ok=True, udp_received=3,
                    services={"youtube": True, "gemini": True, "chatgpt": True, "instagram": True, "discord": True, "twitch": True},
                )
            )
        cfg = build_happ_auto_json(nodes, "FreeGate", "2026-12-19 00:00:00 UTC")
        rules = cfg["routing"]["rules"]
        # First rule must route Yandex DNS (77.88.8.8) direct, before generic dns-remote balancer
        self.assertEqual(rules[0]["outboundTag"], "direct")
        self.assertIn("77.88.8.8", rules[0]["ip"])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            stats = export_all(
                results=nodes,
                all_collected_nodes=[r.node for r in nodes],
                source_stats={"src_a": 4},
                settings_cfg=settings,
                out_dir=p / "out",
                cache_path=p / "cache.json",
                ru_pool_used=True,
                configured_sources=["src_a"],
            )
            self.assertEqual(stats["categories"]["auto_json"], 4)
            self.assertTrue((p / "out" / "auto.json").exists())


if __name__ == "__main__":
    unittest.main()
