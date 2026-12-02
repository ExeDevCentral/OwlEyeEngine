"""
OwlEyeEngine NIDS Persistence Layer.
SQLite3 (WAL mode) with true alert cooldown and optional Supabase Dual-Write.
Automatically falls back to /tmp when running on read-only serverless filesystems (e.g. Vercel).
"""

import logging
import os
import sqlite3
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional

try:
    from supabase import create_client as _supabase_create_client
except ImportError:
    _supabase_create_client = None

logger = logging.getLogger("owleye.nids.database")

MAX_QUERY_LIMIT = 1000
DEFAULT_COOLDOWN_SECONDS = 60.0


def _resolve_db_path(configured_path: Optional[str] = None) -> str:
    """Resolve a writable SQLite path, falling back to temp dir on serverless platforms."""
    target = configured_path or os.getenv("OWLEYE_NIDS_DB_PATH")
    if target:
        return target
    if os.getenv("VERCEL") or os.getenv("AWS_LAMBDA_FUNCTION_NAME"):
        return os.path.join(tempfile.gettempdir(), "owleye_nids.db")
    return "owleye_nids.db"


class NidsDatabase:
    """Thread-safe SQLite WAL persistence with true alert cooldown and optional Supabase sync."""

    def __init__(
        self,
        db_path: Optional[str] = None,
        cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
        enable_supabase: bool = True,
    ) -> None:
        self.db_path = _resolve_db_path(db_path)
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self._lock = threading.Lock()
        self._supabase: Optional[Any] = None

        if enable_supabase:
            self._init_supabase()
        self.init_db()

    def _init_supabase(self) -> None:
        url = os.getenv("SUPABASE_URL", "").strip()
        key = os.getenv("SUPABASE_KEY", "").strip()
        if not (url and key and _supabase_create_client):
            return
        try:
            self._supabase = _supabase_create_client(url, key)
            logger.info("Supabase dual-write enabled for NIDS persistence.")
        except Exception as exc:
            logger.error("Failed to initialize Supabase client: %s", exc)
            self._supabase = None

    def _connect(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(self.db_path, timeout=10.0)
        except sqlite3.OperationalError:
            fallback = os.path.join(tempfile.gettempdir(), "owleye_nids.db")
            if self.db_path == fallback:
                raise
            logger.warning("Primary DB path %s not writable; falling back to %s", self.db_path, fallback)
            self.db_path = fallback
            conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        """Yield a thread-locked, transaction-managed SQLite connection that always closes."""
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    yield conn
            finally:
                conn.close()

    def init_db(self) -> None:
        """Create NIDS tables and indexes if they do not exist."""
        with self._session() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    ip_proto INTEGER,
                    packet_len INTEGER,
                    direction TEXT,
                    layer4 TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    flags TEXT,
                    icmp_type INTEGER,
                    icmp_code INTEGER
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    alert_key TEXT UNIQUE NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_nids_events_ts ON events(timestamp_utc)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_nids_alerts_ts ON alerts(timestamp_utc)"
            )

    def insert_event(self, event: Dict[str, Any]) -> None:
        """Persist a single validated network event."""
        timestamp = event.get("timestamp_utc") or datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO events (
                    timestamp_utc, src_ip, dst_ip, ip_proto, packet_len,
                    direction, layer4, src_port, dst_port, flags, icmp_type, icmp_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    event.get("src_ip"),
                    event.get("dst_ip"),
                    event.get("ip_proto"),
                    event.get("packet_len"),
                    event.get("direction"),
                    event.get("layer4"),
                    event.get("src_port"),
                    event.get("dst_port"),
                    event.get("flags"),
                    event.get("icmp_type"),
                    event.get("icmp_code"),
                ),
            )

        if self._supabase is not None:
            try:
                clean = {k: v for k, v in event.items() if not k.startswith("_")}
                clean.setdefault("timestamp_utc", timestamp)
                self._supabase.table("events").insert(clean).execute()
            except Exception as exc:
                logger.error("Supabase event sync failed: %s", exc)

    def insert_alert(
        self,
        severity: str,
        title: str,
        detail: str,
        alert_key: str,
        *,
        now: Optional[datetime] = None,
    ) -> bool:
        """
        Insert or update an alert respecting per-key cooldown.
        Returns True if the alert is new or cooldown expired (caller should notify),
        False if suppressed by cooldown.
        """
        current = now or datetime.now(timezone.utc)
        timestamp_utc = current.isoformat()

        with self._session() as conn:
            row = conn.execute(
                "SELECT timestamp_utc FROM alerts WHERE alert_key = ?",
                (alert_key,),
            ).fetchone()

            if row is not None and self.cooldown_seconds > 0:
                try:
                    previous = datetime.fromisoformat(str(row["timestamp_utc"]).replace("Z", "+00:00"))
                    if previous.tzinfo is None:
                        previous = previous.replace(tzinfo=timezone.utc)
                    if (current - previous).total_seconds() < self.cooldown_seconds:
                        return False
                except ValueError:
                    pass

            conn.execute(
                """
                INSERT INTO alerts (timestamp_utc, severity, title, detail, alert_key)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(alert_key) DO UPDATE SET
                    timestamp_utc = excluded.timestamp_utc,
                    severity = excluded.severity,
                    title = excluded.title,
                    detail = excluded.detail
                """,
                (timestamp_utc, severity, title, detail, alert_key),
            )

        if self._supabase is not None:
            try:
                self._supabase.table("alerts").upsert(
                    {
                        "timestamp_utc": timestamp_utc,
                        "severity": severity,
                        "title": title,
                        "detail": detail,
                        "alert_key": alert_key,
                    },
                    on_conflict="alert_key",
                ).execute()
            except Exception as exc:
                logger.error("Supabase alert upsert failed: %s", exc)

        return True

    def get_recent_events(self, limit: int = 250) -> List[Dict[str, Any]]:
        """Fetch latest network events in chronological order (bounded)."""
        bounded = max(1, min(int(limit), MAX_QUERY_LIMIT))
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?",
                (bounded,),
            ).fetchall()
        return [dict(row) for row in reversed(rows)]

    def get_recent_alerts(self, limit: int = 200) -> List[Dict[str, Any]]:
        """Fetch latest alerts newest-first (bounded)."""
        bounded = max(1, min(int(limit), MAX_QUERY_LIMIT))
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
                (bounded,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_counts(self) -> Dict[str, int]:
        """Return total persisted event and alert counts."""
        with self._session() as conn:
            events_count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            alerts_count = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
        return {"events": events_count, "alerts": alerts_count}
