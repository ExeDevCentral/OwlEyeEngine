"""
OwlEyeEngine NIDS Heuristic Analyzer.
Thread-safe bounded sliding-window detector for sensitive ports, traffic bursts,
port scans, and TCP SYN floods.
"""

import logging
import threading
import time
from collections import defaultdict, deque
from typing import Any, Callable, Deque, Dict, FrozenSet, List, Optional, Set

logger = logging.getLogger("owleye.nids.analyzer")

DEFAULT_SUSPICIOUS_PORTS: FrozenSet[int] = frozenset({21, 23, 2323, 445, 3389, 4444, 31337})


class NidsAnalyzer:
    """Sliding-window network anomaly detector with bounded memory."""

    def __init__(
        self,
        *,
        window_ms: int = 15_000,
        burst_threshold: int = 300,
        scan_threshold: int = 20,
        syn_threshold: int = 40,
        max_window_events: int = 5_000,
        suspicious_ports: Optional[FrozenSet[int]] = None,
        on_alert: Optional[Callable[[str, str, str, str], bool]] = None,
    ) -> None:
        self.window_ms = max(1_000, int(window_ms))
        self.burst_threshold = max(1, int(burst_threshold))
        self.scan_threshold = max(1, int(scan_threshold))
        self.syn_threshold = max(1, int(syn_threshold))
        self.suspicious_ports = suspicious_ports if suspicious_ports is not None else DEFAULT_SUSPICIOUS_PORTS
        self._on_alert = on_alert
        self._window: Deque[Dict[str, Any]] = deque(maxlen=max(100, int(max_window_events)))
        self._lock = threading.Lock()

    def _emit(
        self,
        triggered: List[Dict[str, str]],
        severity: str,
        title: str,
        detail: str,
        alert_key: str,
    ) -> None:
        should_record = True
        if self._on_alert is not None:
            should_record = bool(self._on_alert(severity, title, detail, alert_key))
        if should_record:
            logger.warning("NIDS ALERT [%s] %s - %s", severity.upper(), title, detail)
            triggered.append(
                {
                    "severity": severity,
                    "title": title,
                    "detail": detail,
                    "alert_key": alert_key,
                }
            )

    def analyze_event(
        self,
        event: Dict[str, Any],
        *,
        now_ms: Optional[float] = None,
    ) -> List[Dict[str, str]]:
        """Evaluate static and sliding-window rules against an incoming event."""
        triggered: List[Dict[str, str]] = []
        ts_ms = float(now_ms) if now_ms is not None else (time.time() * 1000.0)

        src = str(event.get("src_ip") or "unknown")
        dst = str(event.get("dst_ip") or "unknown")
        dport = event.get("dst_port")

        # 1. Instant static rules (sensitive ports)
        if dport is not None:
            try:
                dport_int = int(dport)
            except (TypeError, ValueError):
                dport_int = -1
            if dport_int in self.suspicious_ports:
                self._emit(
                    triggered,
                    "low",
                    "Sensitive Port Access",
                    f"Connection to sensitive port {dport_int} from {src} to {dst}",
                    f"sensitive-{src}-{dst}-{dport_int}",
                )

        # 2. Bounded sliding-window heuristics
        with self._lock:
            cached = dict(event)
            cached["_t"] = ts_ms
            self._window.append(cached)

            cutoff = ts_ms - self.window_ms
            while self._window and self._window[0]["_t"] < cutoff:
                self._window.popleft()

            snapshot = list(self._window)

        eps = len(snapshot)
        if eps >= self.burst_threshold:
            self._emit(
                triggered,
                "medium",
                "Traffic Burst Detected",
                f"Detected {eps} network events within {self.window_ms}ms window",
                "burst",
            )

        syn_by_pair: Dict[str, int] = defaultdict(int)
        ports_by_src: Dict[str, Set[int]] = defaultdict(set)

        for ev in snapshot:
            ev_src = str(ev.get("src_ip") or "unknown")
            ev_dst = str(ev.get("dst_ip") or "unknown")
            ev_dport = ev.get("dst_port")

            if ev_dport is not None:
                try:
                    ev_dport_int = int(ev_dport)
                except (TypeError, ValueError):
                    ev_dport_int = 0
                if ev_dport_int > 0:
                    ports_by_src[ev_src].add(ev_dport_int)

            if ev.get("layer4") == "TCP":
                flags = str(ev.get("flags") or "")
                if "S" in flags and "A" not in flags:
                    syn_by_pair[f"{ev_src}->{ev_dst}"] += 1

        for ev_src, ports in ports_by_src.items():
            if len(ports) >= self.scan_threshold:
                self._emit(
                    triggered,
                    "medium",
                    "Possible Port Scan",
                    f"{ev_src} probed {len(ports)} distinct destination ports.",
                    f"scan-{ev_src}",
                )

        for pair, count in syn_by_pair.items():
            if count >= self.syn_threshold:
                self._emit(
                    triggered,
                    "high",
                    "Possible SYN Flood",
                    f"{pair} generated {count} unanswered SYN packets.",
                    f"synflood-{pair}",
                )

        return triggered

    def get_config(self) -> Dict[str, Any]:
        return {
            "window_ms": self.window_ms,
            "burst_threshold": self.burst_threshold,
            "scan_threshold": self.scan_threshold,
            "syn_threshold": self.syn_threshold,
            "suspicious_ports": sorted(self.suspicious_ports),
            "window_buffered_events": len(self._window),
        }
