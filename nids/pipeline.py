"""
OwlEyeEngine NIDS Pipeline Orchestrator.
Unifies persistence (SQLite WAL + optional Supabase), sliding-window analysis,
external webhook dispatch, and TelemetryEngine correlation.
"""

from typing import Any, Dict, List, Optional

from nids.analyzer import NidsAnalyzer
from nids.database import NidsDatabase
from nids.integrators import NidsIntegrator


class NidsPipeline:
    """Single entry point for NIDS event ingestion, detection, and querying."""

    def __init__(
        self,
        *,
        db: Optional[NidsDatabase] = None,
        integrator: Optional[NidsIntegrator] = None,
        analyzer: Optional[NidsAnalyzer] = None,
        telemetry_engine: Optional[Any] = None,
    ) -> None:
        self.db = db or NidsDatabase()
        self.integrator = integrator or NidsIntegrator.from_env()
        self.telemetry_engine = telemetry_engine
        self.analyzer = analyzer or NidsAnalyzer(on_alert=self._handle_alert)

    def _handle_alert(self, severity: str, title: str, detail: str, alert_key: str) -> bool:
        inserted = self.db.insert_alert(severity, title, detail, alert_key)
        if not inserted:
            return False

        self.integrator.notify_all_channels(severity, title, detail)

        if self.telemetry_engine is not None and hasattr(self.telemetry_engine, "record_telemetry_event"):
            self.telemetry_engine.record_telemetry_event(
                f"NIDS_{title.upper().replace(' ', '_')}",
                {"title": title, "detail": detail, "alert_key": alert_key},
                severity=severity.upper(),
            )
        return True

    def ingest(self, event: Dict[str, Any], *, now_ms: Optional[float] = None) -> Dict[str, Any]:
        """Persist event and run heuristic NIDS rules."""
        self.db.insert_event(event)
        alerts = self.analyzer.analyze_event(event, now_ms=now_ms)
        return {"ok": True, "alerts_triggered": len(alerts), "alerts": alerts}

    def get_events(self, limit: int = 250) -> List[Dict[str, Any]]:
        return self.db.get_recent_events(limit=limit)

    def get_alerts(self, limit: int = 200) -> List[Dict[str, Any]]:
        return self.db.get_recent_alerts(limit=limit)

    def get_status(self) -> Dict[str, Any]:
        return {
            "status": "operational",
            "counts": self.db.get_counts(),
            "analyzer": self.analyzer.get_config(),
            "channels": self.integrator.enabled_channels(),
            "supabase_enabled": self.db._supabase is not None,
        }
