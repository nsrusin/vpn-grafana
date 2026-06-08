#!/usr/bin/env python3
"""Prometheus exporter for Amnezia VPN containers with WireGuard/AWG peer stats."""

from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Dict, List, Tuple

LISTEN_ADDR = os.environ.get("EXPORTER_LISTEN", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("EXPORTER_PORT", "9101"))
PEER_NAMES_FILE = Path(os.environ.get("PEER_NAMES_FILE", "/opt/monitoring/amnezia-wg-peers.json"))
CONTAINERS_CONFIG = Path(os.environ.get("CONTAINERS_CONFIG", "/opt/monitoring/amnezia-vpn-containers.json"))
USE_CLIENTS_TABLE = os.environ.get("AMNEZIA_USE_CLIENTS_TABLE", "true").lower() not in ("0", "false", "no")
SCRAPE_INTERVAL = float(os.environ.get("SCRAPE_INTERVAL", "10"))
MAX_PEER_BITRATE = float(os.environ.get("MAX_PEER_BITRATE", "262144000"))

LEGACY_CONTAINER = os.environ.get("AMNEZIA_WG_CONTAINER", "amnezia-awg2")
LEGACY_INTERFACE = os.environ.get("AMNEZIA_WG_INTERFACE", "awg0")
LEGACY_CLIENTS_TABLE = os.environ.get("AMNEZIA_CLIENTS_TABLE", "/opt/amnezia/awg/clientsTable")


@dataclass(frozen=True)
class VpnContainer:
    container: str
    protocol: str
    interface: str
    clients_table: str


def load_containers() -> List[VpnContainer]:
    if CONTAINERS_CONFIG.is_file():
        data = json.loads(CONTAINERS_CONFIG.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError(f"{CONTAINERS_CONFIG} must contain a JSON list")
        containers: List[VpnContainer] = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            containers.append(
                VpnContainer(
                    container=str(entry["container"]),
                    protocol=str(entry.get("protocol", "wireguard")),
                    interface=str(entry["interface"]),
                    clients_table=str(entry.get("clients_table", "/opt/amnezia/awg/clientsTable")),
                )
            )
        if containers:
            return containers

    return [
        VpnContainer(
            container=LEGACY_CONTAINER,
            protocol="amneziawg",
            interface=LEGACY_INTERFACE,
            clients_table=LEGACY_CLIENTS_TABLE,
        )
    ]


def load_peer_names() -> Dict[str, str]:
    if not PEER_NAMES_FILE.is_file():
        return {}
    try:
        data = json.loads(PEER_NAMES_FILE.read_text(encoding="utf-8"))
        return {str(k): str(v) for k, v in data.items()}
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return {}


def load_clients_table(vpn_container: VpnContainer) -> Tuple[Dict[str, str], Dict[str, str]]:
    if not USE_CLIENTS_TABLE:
        return {}, {}

    cmd = ["docker", "exec", vpn_container.container, "cat", vpn_container.clients_table]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=15)
    if proc.returncode != 0:
        return {}, {}

    try:
        entries = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {}, {}

    by_public_key: Dict[str, str] = {}
    by_allowed_ips: Dict[str, str] = {}
    if not isinstance(entries, list):
        return by_public_key, by_allowed_ips

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        public_key = str(entry.get("clientId", "")).strip()
        user_data = entry.get("userData")
        if not isinstance(user_data, dict):
            continue
        client_name = str(user_data.get("clientName", "")).strip()
        allowed_ips = str(user_data.get("allowedIps", "")).strip()
        if not client_name:
            continue
        if public_key:
            by_public_key[public_key] = client_name
        if allowed_ips:
            by_allowed_ips[allowed_ips] = client_name
    return by_public_key, by_allowed_ips


def wg_dump(vpn_container: VpnContainer) -> List[Tuple[str, str, str, str, int, int]]:
    cmd = ["docker", "exec", vpn_container.container, "wg", "show", "all", "dump"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=15)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{vpn_container.container}: {proc.stderr.strip() or f'wg dump failed with code {proc.returncode}'}"
        )

    peers: List[Tuple[str, str, str, str, int, int]] = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 8:
            continue
        if parts[0] != vpn_container.interface or "/" not in parts[4]:
            continue
        public_key = parts[1]
        endpoint = parts[3] if parts[3] not in ("(none)", "") else ""
        allowed_ips = parts[4]
        try:
            rx_bytes = int(parts[6])
            tx_bytes = int(parts[7])
        except (IndexError, ValueError) as exc:
            raise RuntimeError(f"invalid wg dump line in {vpn_container.container}: {line!r}") from exc
        peers.append((public_key, endpoint, allowed_ips, parts[5], rx_bytes, tx_bytes))
    return peers


def resolve_client_name(
    public_key: str,
    allowed_ips: str,
    vpn_ip: str,
    peer_names: Dict[str, str],
    by_public_key: Dict[str, str],
    by_allowed_ips: Dict[str, str],
) -> str:
    return (
        peer_names.get(public_key)
        or peer_names.get(allowed_ips)
        or peer_names.get(vpn_ip)
        or by_public_key.get(public_key)
        or by_allowed_ips.get(allowed_ips)
        or by_allowed_ips.get(vpn_ip)
        or vpn_ip
    )


def esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def peer_state_key(container: str, public_key: str) -> str:
    return f"{container}|{public_key}"


def bitrate_bps(previous: int, current: int, elapsed_s: float) -> float:
    if elapsed_s <= 0:
        return 0.0
    if current < previous:
        return 0.0
    bps = (current - previous) / elapsed_s * 8
    if bps > MAX_PEER_BITRATE:
        return 0.0
    return bps


class MetricsStore:
    def __init__(self) -> None:
        self._metrics = ""
        self._last_error = ""
        self._last_scrape = 0.0
        self._peer_prev: Dict[str, Tuple[int, int, float]] = {}

    def scrape(self) -> None:
        try:
            peer_names = load_peer_names()
            containers = load_containers()
            now = time.time()
            lines = [
                "# HELP amnezia_vpn_scrape_success Whether the last scrape succeeded.",
                "# TYPE amnezia_vpn_scrape_success gauge",
                "amnezia_vpn_scrape_success 1",
                "# HELP amnezia_vpn_peer_receive_bytes_total Bytes received from peer.",
                "# TYPE amnezia_vpn_peer_receive_bytes_total counter",
                "# HELP amnezia_vpn_peer_transmit_bytes_total Bytes transmitted to peer.",
                "# TYPE amnezia_vpn_peer_transmit_bytes_total counter",
                "# HELP amnezia_vpn_peer_latest_handshake_seconds Unix timestamp of last handshake.",
                "# TYPE amnezia_vpn_peer_latest_handshake_seconds gauge",
                "# HELP amnezia_vpn_peer_upload_bitrate Upload bitrate in bits per second (client -> server).",
                "# TYPE amnezia_vpn_peer_upload_bitrate gauge",
                "# HELP amnezia_vpn_peer_download_bitrate Download bitrate in bits per second (server -> client).",
                "# TYPE amnezia_vpn_peer_download_bitrate gauge",
            ]
            scraped_containers = 0
            for vpn_container in containers:
                try:
                    peers = wg_dump(vpn_container)
                    by_public_key, by_allowed_ips = load_clients_table(vpn_container)
                    scraped_containers += 1
                except Exception as container_exc:  # noqa: BLE001 - isolate per container
                    print(f"warning: {vpn_container.container}: {container_exc}")
                    continue
                for public_key, endpoint, allowed_ips, handshake, rx_bytes, tx_bytes in peers:
                    vpn_ip = allowed_ips.split(",", 1)[0].strip()
                    name = resolve_client_name(
                        public_key,
                        allowed_ips,
                        vpn_ip,
                        peer_names,
                        by_public_key,
                        by_allowed_ips,
                    )
                    labels = (
                        f'container="{esc(vpn_container.container)}",protocol="{esc(vpn_container.protocol)}",'
                        f'interface="{esc(vpn_container.interface)}",peer="{esc(public_key[:12])}",'
                        f'vpn_ip="{esc(vpn_ip)}",name="{esc(name)}",endpoint="{esc(endpoint)}"'
                    )
                    state_key = peer_state_key(vpn_container.container, public_key)
                    prev = self._peer_prev.get(state_key)
                    if prev is None:
                        upload_bps = 0.0
                        download_bps = 0.0
                    else:
                        prev_rx, prev_tx, prev_ts = prev
                        elapsed_s = now - prev_ts
                        upload_bps = bitrate_bps(prev_rx, rx_bytes, elapsed_s)
                        download_bps = bitrate_bps(prev_tx, tx_bytes, elapsed_s)
                    self._peer_prev[state_key] = (rx_bytes, tx_bytes, now)

                    lines.append(f"amnezia_vpn_peer_receive_bytes_total{{{labels}}} {rx_bytes}")
                    lines.append(f"amnezia_vpn_peer_transmit_bytes_total{{{labels}}} {tx_bytes}")
                    lines.append(f"amnezia_vpn_peer_upload_bitrate{{{labels}}} {upload_bps}")
                    lines.append(f"amnezia_vpn_peer_download_bitrate{{{labels}}} {download_bps}")
                    try:
                        handshake_ts = int(handshake)
                    except ValueError:
                        handshake_ts = 0
                    lines.append(f"amnezia_vpn_peer_latest_handshake_seconds{{{labels}}} {handshake_ts}")
            if containers and scraped_containers == 0:
                raise RuntimeError("no VPN containers scraped successfully")
            self._metrics = "\n".join(lines) + "\n"
            self._last_error = ""
            self._last_scrape = time.time()
        except Exception as exc:  # noqa: BLE001 - exporter must stay up
            self._metrics = "\n".join(
                [
                    "# HELP amnezia_vpn_scrape_success Whether the last scrape succeeded.",
                    "# TYPE amnezia_vpn_scrape_success gauge",
                    "amnezia_vpn_scrape_success 0",
                ]
            ) + "\n"
            self._last_error = str(exc)
            self._last_scrape = time.time()

    @property
    def metrics(self) -> str:
        if time.time() - self._last_scrape > SCRAPE_INTERVAL:
            self.scrape()
        return self._metrics

    @property
    def last_error(self) -> str:
        return self._last_error


STORE = MetricsStore()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path not in ("/", "/metrics"):
            self.send_error(404)
            return
        STORE.scrape()
        body = STORE.metrics.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def main() -> None:
    STORE.scrape()
    if STORE.last_error:
        print(f"initial scrape warning: {STORE.last_error}")
    server = HTTPServer((LISTEN_ADDR, LISTEN_PORT), Handler)
    print(f"amnezia-vpn-exporter listening on {LISTEN_ADDR}:{LISTEN_PORT}")
    server.serve_forever()


if __name__ == "__main__":
    main()
