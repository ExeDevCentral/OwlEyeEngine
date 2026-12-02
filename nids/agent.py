#!/usr/bin/env python3
"""
OwlEyeEngine Unified NIDS Low-Level Packet Sensor.
Combines local JSONL capture (legacy `owleye-nids`) and remote Client-Server
HTTP ingestion (legacy `-OwlEye-NIDS-`) with optional `X-OwlEye-Key` auth.
Requires `scapy` (`pip install -r requirements-nids-sensor.txt`) and root/CAP_NET_RAW.
"""

import argparse
import datetime as dt
import json
import logging
import os
import sys
from typing import Any, Dict, Optional

import requests

try:
    from scapy.all import ICMP, IP, TCP, UDP, sniff  # type: ignore
except ImportError:
    ICMP = IP = TCP = UDP = sniff = None  # type: ignore

logger = logging.getLogger("owleye.nids.agent")


def iso_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def get_layer_field(packet: Any, layer: Any, field: str, default: Optional[Any] = None) -> Any:
    if layer is None or not packet.haslayer(layer):
        return default
    try:
        return getattr(packet[layer], field)
    except Exception:
        return default


def packet_to_event(
    packet: Any,
    server_ip: Optional[str] = None,
    *,
    ip_layer: Any = None,
    tcp_layer: Any = None,
    udp_layer: Any = None,
    icmp_layer: Any = None,
) -> Optional[Dict[str, Any]]:
    """Extract normalized low-level telemetry dictionary from a Scapy packet."""
    l_ip = ip_layer if ip_layer is not None else IP
    l_tcp = tcp_layer if tcp_layer is not None else TCP
    l_udp = udp_layer if udp_layer is not None else UDP
    l_icmp = icmp_layer if icmp_layer is not None else ICMP

    if l_ip is None or not packet.haslayer(l_ip):
        return None

    src_ip = get_layer_field(packet, l_ip, "src")
    dst_ip = get_layer_field(packet, l_ip, "dst")

    if server_ip and src_ip != server_ip and dst_ip != server_ip:
        return None

    direction = (
        "to_server"
        if server_ip and dst_ip == server_ip
        else "from_server"
        if server_ip and src_ip == server_ip
        else "unknown"
    )

    event: Dict[str, Any] = {
        "timestamp_utc": iso_now(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "ip_proto": get_layer_field(packet, l_ip, "proto"),
        "packet_len": len(packet),
        "direction": direction,
        "layer4": "OTHER",
        "src_port": None,
        "dst_port": None,
        "flags": None,
        "icmp_type": None,
        "icmp_code": None,
    }

    if l_tcp is not None and packet.haslayer(l_tcp):
        event["layer4"] = "TCP"
        event["src_port"] = get_layer_field(packet, l_tcp, "sport")
        event["dst_port"] = get_layer_field(packet, l_tcp, "dport")
        flags = get_layer_field(packet, l_tcp, "flags")
        event["flags"] = str(flags) if flags is not None else None
    elif l_udp is not None and packet.haslayer(l_udp):
        event["layer4"] = "UDP"
        event["src_port"] = get_layer_field(packet, l_udp, "sport")
        event["dst_port"] = get_layer_field(packet, l_udp, "dport")
    elif l_icmp is not None and packet.haslayer(l_icmp):
        event["layer4"] = "ICMP"
        event["icmp_type"] = get_layer_field(packet, l_icmp, "type")
        event["icmp_code"] = get_layer_field(packet, l_icmp, "code")

    return event


def fmt_event(event: Dict[str, Any]) -> str:
    base = (
        f"[{event['timestamp_utc']}] "
        f"{event['direction']} "
        f"{event['layer4']} "
        f"{event['src_ip']}:{event['src_port']} -> {event['dst_ip']}:{event['dst_port']} "
        f"len={event['packet_len']}"
    )
    if event["layer4"] == "TCP" and event.get("flags"):
        base += f" flags={event['flags']}"
    if event["layer4"] == "ICMP":
        base += f" type={event.get('icmp_type')} code={event.get('icmp_code')}"
    return base


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OwlEyeEngine Unified Low-Level NIDS Sensor (TCP/UDP/ICMP)."
    )
    parser.add_argument("--iface", help="Network interface (optional), e.g. eth0, wlan0")
    parser.add_argument("--server-ip", help="Filter traffic to/from this server IP")
    parser.add_argument(
        "--bpf",
        default="ip",
        help="Optional BPF filter (default: 'ip')",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = continuous)",
    )
    parser.add_argument(
        "--manager-url",
        default="http://127.0.0.1:8000",
        help="OwlEyeEngine FastAPI Manager base URL (set empty '' for local-only JSONL mode)",
    )
    parser.add_argument(
        "--api-key",
        default=os.getenv("OWLEYE_NIDS_API_KEY", ""),
        help="Optional X-OwlEye-Key header token (defaults to OWLEYE_NIDS_API_KEY env var)",
    )
    parser.add_argument(
        "--out",
        default="",
        help="Optional local JSONL file path to also record events",
    )

    args = parser.parse_args()

    if sniff is None:
        print(
            "Error: scapy is not installed. Run: pip install -r requirements-nids-sensor.txt",
            file=sys.stderr,
        )
        return 1

    session = requests.Session()
    headers = {"Content-Type": "application/json"}
    if args.api_key:
        headers["X-OwlEye-Key"] = args.api_key

    endpoint = (
        f"{args.manager_url.rstrip('/')}/api/nids/ingest"
        if args.manager_url.strip()
        else ""
    )

    print("=== OwlEyeEngine Unified NIDS Sensor ===")
    print(f"[*] Interface: {args.iface or 'auto'}")
    print(f"[*] BPF Filter: {args.bpf}")
    if endpoint:
        print(f"[*] Manager Endpoint: {endpoint}")
    if args.out:
        print(f"[*] Local JSONL Output: {args.out}")

    processed = 0
    out_fp = open(args.out, "a", encoding="utf-8") if args.out else None

    try:
        def on_packet(packet: Any) -> None:
            nonlocal processed
            event = packet_to_event(packet, args.server_ip)
            if not event:
                return
            print(fmt_event(event))
            processed += 1

            if out_fp is not None:
                out_fp.write(json.dumps(event, ensure_ascii=False) + "\n")
                out_fp.flush()

            if endpoint:
                try:
                    resp = session.post(endpoint, json=event, headers=headers, timeout=2)
                    if resp.status_code >= 400:
                        logger.warning("Manager rejected event: HTTP %s", resp.status_code)
                except requests.exceptions.RequestException as exc:
                    logger.error("Failed to push event to Manager: %s", exc)

        sniff(
            iface=args.iface,
            filter=args.bpf,
            prn=on_packet,
            store=False,
            count=args.count if args.count > 0 else 0,
        )
    except PermissionError:
        print("Error: insufficient privileges (requires root or CAP_NET_RAW).", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        if out_fp is not None:
            out_fp.close()
        session.close()

    print(f"\nCapture finished. Events processed: {processed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
