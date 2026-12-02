"""
OwlEyeEngine NIDS FastAPI Router.
Replaces the legacy Flask server from `-OwlEye-NIDS-` with hardened,
Pydantic-validated FastAPI endpoints mounted directly on OwlEyeEngine.
"""

import os
from typing import Any, Callable, Dict, Optional

from fastapi import APIRouter, Header, HTTPException, Query

from nids.pipeline import NidsPipeline
from security_config import NidsEventRequest, verify_nids_api_key


def create_nids_router(
    get_pipeline: Callable[[], NidsPipeline],
) -> APIRouter:
    """Build an APIRouter wired to the shared NidsPipeline instance."""
    router = APIRouter(tags=["nids"])

    def _check_auth(x_owleye_key: Optional[str]) -> None:
        expected = os.getenv("OWLEYE_NIDS_API_KEY", "").strip()
        if not verify_nids_api_key(x_owleye_key, expected or None):
            raise HTTPException(status_code=401, detail="Invalid or missing X-OwlEye-Key")

    @router.post("/api/nids/ingest", status_code=201)
    @router.post("/api/capture/agent", status_code=201)
    def ingest_nids_event(
        payload: NidsEventRequest,
        x_owleye_key: Optional[str] = Header(default=None, alias="X-OwlEye-Key"),
    ) -> Dict[str, Any]:
        """Ingest a validated network packet event from a distributed NIDS agent."""
        _check_auth(x_owleye_key)
        pipeline = get_pipeline()
        return pipeline.ingest(payload.model_dump())

    @router.get("/api/nids/events")
    def list_nids_events(
        limit: int = Query(default=250, ge=1, le=1000),
    ) -> Dict[str, Any]:
        """Return recent low-level NIDS packet events."""
        pipeline = get_pipeline()
        return {"events": pipeline.get_events(limit=limit)}

    @router.get("/api/nids/alerts")
    def list_nids_alerts(
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> Dict[str, Any]:
        """Return recent NIDS heuristic alerts (port scan, SYN flood, burst, sensitive ports)."""
        pipeline = get_pipeline()
        return {"alerts": pipeline.get_alerts(limit=limit)}

    @router.get("/api/nids/status")
    def nids_status() -> Dict[str, Any]:
        """Return NIDS pipeline health, thresholds, counts, and enabled channels (no secrets)."""
        pipeline = get_pipeline()
        return pipeline.get_status()

    return router
