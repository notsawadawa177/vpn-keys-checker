from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import platform
import re
import shutil
import stat
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from .models import ProxyNode

logger = logging.getLogger(__name__)

MAX_XRAY_BINARY_BYTES = 120 * 1024 * 1024  # 120 MB zip-bomb guard
# Pin to last verified release supporting legacy settings.vnext (Xray 26.12.22 removed it,
# dropping all VLESS outbounds and risking incompatibility with older Happ clients).
DEFAULT_XRAY_VERSION = "v26.11.9"


def _parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value or "").strip().lower() in ("1", "true", "yes")


def _verify_sha256_from_dgst(zip_path: Path, dgst_url: str) -> None:
    """Verify downloaded archive against official Xray-core .dgst SHA2-256 digest."""
    req = urllib.request.Request(dgst_url, headers={"User-Agent": "vpn-checker/0.1"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        dgst_text = resp.read(65536).decode("utf-8", errors="ignore")
    m = re.search(r"SHA2-256\s*=\s*([0-9a-fA-F]{64})", dgst_text)
    if not m:
        raise RuntimeError(f"Could not parse SHA2-256 checksum from {dgst_url}")
    expected = m.group(1).lower()
    h = hashlib.sha256()
    with open(zip_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    actual = h.hexdigest().lower()
    if actual != expected:
        raise RuntimeError(
            f"Xray-core SHA-256 mismatch for {zip_path.name}: expected {expected}, got {actual}"
        )
    logger.info("Verified Xray-core SHA-256: %s", actual[:16] + "...")


def _xray_download_url() -> tuple[str, str]:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "windows":
        asset = "Xray-windows-64.zip"
        exe = "xray.exe"
    elif system == "linux":
        if machine in ("aarch64", "arm64"):
            asset = "Xray-linux-arm64-v8a.zip"
        else:
            asset = "Xray-linux-64.zip"
        exe = "xray"
    elif system == "darwin":
        if machine in ("aarch64", "arm64"):
            asset = "Xray-macos-arm64-v8a.zip"
        else:
            asset = "Xray-macos-64.zip"
        exe = "xray"
    else:
        raise RuntimeError(f"Unsupported OS for Xray-core auto-download: {system}/{machine}")
    version = os.environ.get("XRAY_VERSION", DEFAULT_XRAY_VERSION).strip() or DEFAULT_XRAY_VERSION
    url = f"https://github.com/XTLS/Xray-core/releases/download/{version}/{asset}"
    return url, exe


def ensure_xray_binary(bin_dir: Path) -> Path:
    """Locate or auto-download the latest Xray-core binary into bin_dir."""
    exe_name = "xray.exe" if platform.system().lower() == "windows" else "xray"
    local_bin = bin_dir / exe_name
    if local_bin.exists():
        return local_bin

    system_xray = shutil.which("xray")
    if system_xray:
        return Path(system_xray)

    bin_dir.mkdir(parents=True, exist_ok=True)
    url, exe = _xray_download_url()
    dgst_url = f"{url}.dgst"
    zip_path = bin_dir / "xray_download.zip"
    tmp_bin = bin_dir / f".{exe}.tmp"
    logger.info("Downloading latest Xray-core from %s ...", url)

    req = urllib.request.Request(url, headers={"User-Agent": "vpn-checker/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp, open(zip_path, "wb") as f:
            shutil.copyfileobj(resp, f)

        # Verify archive integrity against official Xray release .dgst checksum
        _verify_sha256_from_dgst(zip_path, dgst_url)

        extracted = False
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.infolist():
                if Path(member.filename).name.lower() == exe.lower():
                    if member.file_size > MAX_XRAY_BINARY_BYTES:
                        raise RuntimeError(
                            f"Refusing oversized Xray binary entry: {member.file_size} bytes"
                        )
                    written = 0
                    with zf.open(member) as src, open(tmp_bin, "wb") as dst:
                        while True:
                            chunk = src.read(65536)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > MAX_XRAY_BINARY_BYTES:
                                raise RuntimeError("Xray binary exceeded max allowed extract size")
                            dst.write(chunk)
                    extracted = True
                    break
        if not extracted or not tmp_bin.exists():
            raise RuntimeError(f"Failed to extract {exe} from {url}")

        if platform.system().lower() != "windows":
            tmp_bin.chmod(tmp_bin.stat().st_mode | stat.S_IEXEC)
        os.replace(tmp_bin, local_bin)
    except Exception:
        tmp_bin.unlink(missing_ok=True)
        raise
    finally:
        zip_path.unlink(missing_ok=True)

    logger.info("Xray-core installed to %s", local_bin)
    return local_bin


def _build_stream_settings(node: ProxyNode) -> dict[str, Any]:
    p = node.params
    if node.protocol == "hysteria2":
        tls_settings: dict[str, Any] = {
            "serverName": p.get("sni") or node.host,
            "alpn": ["h3"],
            "allowInsecure": _parse_bool(p.get("allowInsecure", False)),
        }
        stream: dict[str, Any] = {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": tls_settings,
            "hysteriaSettings": {
                "version": 2,
                "auth": p.get("auth", ""),
            },
        }
        if p.get("obfs") == "salamander" and p.get("obfs_password"):
            stream["finalmask"] = {
                "udp": [
                    {
                        "type": "salamander",
                        "settings": {"password": p["obfs_password"]},
                    }
                ]
            }
        return stream

    transport = node.transport
    net_map = {
        "tcp": "raw",
        "raw": "raw",
        "ws": "ws",
        "grpc": "grpc",
        "xhttp": "xhttp",
        "httpupgrade": "httpupgrade",
    }
    network = net_map.get(transport, "raw")
    stream = {
        "network": network,
        "security": node.security,
    }

    if node.security == "reality":
        stream["realitySettings"] = {
            "serverName": p.get("sni") or node.host,
            "fingerprint": p.get("fp") or "chrome",
            "publicKey": p.get("pbk", ""),
            "shortId": p.get("sid", ""),
            "spiderX": p.get("spx") or "/",
        }
    elif node.security == "tls":
        tls_cfg: dict[str, Any] = {
            "serverName": p.get("sni") or p.get("host") or node.host,
            "fingerprint": p.get("fp") or "chrome",
            "allowInsecure": _parse_bool(p.get("allowInsecure", False)),
        }
        alpn_raw = str(p.get("alpn", "")).strip()
        if alpn_raw:
            tls_cfg["alpn"] = [a.strip() for a in alpn_raw.split(",") if a.strip()]
        stream["tlsSettings"] = tls_cfg

    if network == "ws":
        ws_cfg: dict[str, Any] = {"path": p.get("path") or "/"}
        if p.get("host"):
            ws_cfg["host"] = p["host"]
        stream["wsSettings"] = ws_cfg
    elif network == "grpc":
        grpc_cfg: dict[str, Any] = {
            "serviceName": p.get("serviceName") or p.get("path", "").lstrip("/")
        }
        if p.get("mode") == "multi":
            grpc_cfg["multiMode"] = True
        stream["grpcSettings"] = grpc_cfg
    elif network == "xhttp":
        xhttp_cfg: dict[str, Any] = {"path": p.get("path") or "/"}
        if p.get("host"):
            xhttp_cfg["host"] = p["host"]
        if p.get("mode"):
            xhttp_cfg["mode"] = p["mode"]
        stream["xhttpSettings"] = xhttp_cfg
    elif network == "httpupgrade":
        hu_cfg: dict[str, Any] = {"path": p.get("path") or "/"}
        if p.get("host"):
            hu_cfg["host"] = p["host"]
        stream["httpupgradeSettings"] = hu_cfg

    return stream


def node_to_outbound(node: ProxyNode, tag: str) -> dict[str, Any]:
    """Convert a ProxyNode into an Xray-core outbound JSON dict."""
    p = node.params
    stream = _build_stream_settings(node)

    if node.protocol == "vless":
        user: dict[str, Any] = {
            "id": p["uuid"],
            "encryption": p.get("encryption") or "none",
        }
        # XTLS flow is only valid over raw TCP + TLS/Reality
        flow = str(p.get("flow", "")).strip()
        if flow and node.transport in ("tcp", "raw") and node.security in ("tls", "reality"):
            user["flow"] = flow
        return {
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": node.host,
                        "port": node.port,
                        "users": [user],
                    }
                ]
            },
            "streamSettings": stream,
        }

    if node.protocol == "trojan":
        return {
            "tag": tag,
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": node.host,
                        "port": node.port,
                        "password": p["password"],
                    }
                ]
            },
            "streamSettings": stream,
        }

    if node.protocol == "vmess":
        user = {
            "id": p["uuid"],
            "security": p.get("scy") or "auto",
        }
        if int(p.get("aid", 0)) > 0:
            user["alterId"] = int(p["aid"])
        return {
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": node.host,
                        "port": node.port,
                        "users": [user],
                    }
                ]
            },
            "streamSettings": stream,
        }

    if node.protocol == "hysteria2":
        return {
            "tag": tag,
            "protocol": "hysteria",
            "settings": {
                "version": 2,
                "address": node.host,
                "port": node.port,
            },
            "streamSettings": stream,
        }

    raise ValueError(f"Unsupported protocol: {node.protocol}")


def build_batch_config(
    nodes: list[ProxyNode],
    base_port: int,
) -> tuple[dict[str, Any], list[tuple[ProxyNode, int]]]:
    """Build a single multi-inbound/multi-outbound Xray config for a batch of nodes."""
    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    mapping: list[tuple[ProxyNode, int]] = []

    for idx, node in enumerate(nodes):
        port = base_port + idx
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        try:
            ob = node_to_outbound(node, out_tag)
        except Exception:
            continue
        inbounds.append(
            {
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"udp": True},
            }
        )
        outbounds.append(ob)
        rules.append(
            {
                "type": "field",
                "inboundTag": [in_tag],
                "outboundTag": out_tag,
            }
        )
        mapping.append((node, port))

    config = {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules,
        },
    }
    return config, mapping


async def _test_config_valid(xray_bin: Path, cfg: dict[str, Any], tmp_dir: Path) -> bool:
    test_file = tmp_dir / "test_cfg.json"
    test_file.write_text(json.dumps(cfg), encoding="utf-8")
    proc = await asyncio.create_subprocess_exec(
        str(xray_bin),
        "run",
        "-test",
        "-c",
        str(test_file),
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=25.0)
    except asyncio.TimeoutError:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        logger.warning("xray run -test timed out after 25s")
        return False
    if proc.returncode != 0 and stderr:
        logger.debug("xray run -test error: %s", stderr.decode("utf-8", "ignore")[:300])
    return proc.returncode == 0


async def filter_valid_xray_nodes(
    xray_bin: Path,
    nodes: list[ProxyNode],
    base_port: int,
    tmp_dir: Path,
) -> tuple[dict[str, Any], list[tuple[ProxyNode, int]]]:
    """Ensure every node in the batch passes `xray run -test`, isolating bad ones cleanly."""
    cfg, mapping = build_batch_config(nodes, base_port)
    if not mapping:
        return cfg, []

    if await _test_config_valid(xray_bin, cfg, tmp_dir):
        return cfg, mapping

    # Divide-and-conquer to isolate and drop malformed public configs without failing the batch
    async def _isolate(subset: list[ProxyNode]) -> list[ProxyNode]:
        if not subset:
            return []
        sub_cfg, sub_map = build_batch_config(subset, base_port)
        if not sub_map:
            return []
        if await _test_config_valid(xray_bin, sub_cfg, tmp_dir):
            return [n for n, _ in sub_map]
        if len(subset) == 1:
            logger.debug("Dropped Xray-invalid node: %s (%s)", subset[0].fingerprint, subset[0].protocol)
            return []
        mid = len(subset) // 2
        left = await _isolate(subset[:mid])
        right = await _isolate(subset[mid:])
        return left + right

    valid_nodes = await _isolate([n for n, _ in mapping])
    dropped = len(mapping) - len(valid_nodes)
    if len(mapping) >= 10 and dropped > len(mapping) * 0.5:
        logger.warning(
            "Xray config test dropped %d/%d nodes (%.0f%%)! Check Xray-core schema compatibility.",
            dropped,
            len(mapping),
            (dropped / len(mapping)) * 100.0,
        )
    return build_batch_config(valid_nodes, base_port)


class XrayBatchRunner:
    """Async context manager that runs one Xray-core process for a batch of nodes."""

    def __init__(
        self,
        xray_bin: Path,
        nodes: list[ProxyNode],
        base_port: int = 20000,
        startup_wait: float = 2.0,
    ) -> None:
        self.xray_bin = xray_bin
        self.nodes = nodes
        self.base_port = base_port
        self.startup_wait = startup_wait
        self._tmp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._proc: asyncio.subprocess.Process | None = None
        self.mapping: list[tuple[ProxyNode, int]] = []

    async def __aenter__(self) -> list[tuple[ProxyNode, int]]:
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="xray_batch_")
        try:
            tmp_path = Path(self._tmp_dir.name)
            cfg, mapping = await filter_valid_xray_nodes(
                self.xray_bin, self.nodes, self.base_port, tmp_path
            )
            self.mapping = mapping
            if not mapping:
                return []

            cfg_path = tmp_path / "config.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

            self._proc = await asyncio.create_subprocess_exec(
                str(self.xray_bin),
                "run",
                "-c",
                str(cfg_path),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )

            # Wait until first and last SOCKS ports are listening
            first_port = mapping[0][1]
            last_port = mapping[-1][1]
            deadline = asyncio.get_running_loop().time() + max(self.startup_wait, 3.0)
            ready = False
            while asyncio.get_running_loop().time() < deadline:
                if self._proc.returncode is not None:
                    err = ""
                    if self._proc.stderr:
                        err = (await self._proc.stderr.read()).decode("utf-8", "ignore")
                    logger.error(
                        "Xray batch exited early (code %s): %s", self._proc.returncode, err[:400]
                    )
                    self.mapping = []
                    return []
                if await self._port_open(first_port) and await self._port_open(last_port):
                    ready = True
                    break
                await asyncio.sleep(0.1)

            if not ready:
                logger.warning(
                    "Xray batch startup timed out waiting for ports %d..%d; proceeding",
                    first_port,
                    last_port,
                )

            return self.mapping
        except Exception:
            await self.__aexit__(None, None, None)
            raise

    @staticmethod
    async def _port_open(port: int) -> bool:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port),
                timeout=0.2,
            )
            writer.close()
            await writer.wait_closed()
            return True
        except Exception:
            return False

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._proc and self._proc.returncode is None:
            try:
                self._proc.terminate()
                await asyncio.wait_for(self._proc.wait(), timeout=3.0)
            except Exception:
                try:
                    self._proc.kill()
                    await self._proc.wait()
                except Exception:
                    pass
        if self._tmp_dir:
            try:
                self._tmp_dir.cleanup()
            except OSError as exc:
                logger.debug("Temp dir cleanup ignored: %s", exc)
            self._tmp_dir = None
