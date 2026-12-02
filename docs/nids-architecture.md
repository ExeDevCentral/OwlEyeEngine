# OwlEyeEngine - Unified NIDS Architecture
# Consolidated from legacy `owleye-nids` and `-OwlEye-NIDS-`

## Overview

The `nids/` package consolidates two former private MVP repositories into the single canonical **OwlEyeEngine** platform:

- **`owleye-nids`** (low-level Scapy packet monitor + JSONL logging + anomaly rules)
- **`-OwlEye-NIDS-`** (Client-Server architecture with remote Scapy agent, SQLite/Supabase dual-write, and webhook integrators)

Instead of running a separate Flask service, the NIDS Manager is now served directly by OwlEyeEngine's hardened **FastAPI** runtime (`web_dashboard.py`) with zero extra core dependencies on Vercel.

## Module Layout

- `nids/database.py` — Thread-safe SQLite3 WAL persistence (`owleye_nids.db`, automatic `/tmp` fallback on serverless), true per-key alert cooldown, and optional Supabase Dual-Write.
- `nids/analyzer.py` — Thread-safe bounded sliding-window detector (`deque(maxlen=5000)`) for Sensitive Ports, Traffic Bursts, Port Scans, and TCP SYN Floods.
- `nids/integrators.py` — SSRF-hardened, redirect-disabled webhook dispatcher for n8n, Discord, and Telegram.
- `nids/pipeline.py` — Unified orchestrator correlating NIDS alerts with `TelemetryEngine`.
- `nids/router.py` — FastAPI routes (`/api/nids/ingest`, `/api/capture/agent`, `/api/nids/events`, `/api/nids/alerts`, `/api/nids/status`) backed by Pydantic `NidsEventRequest` and optional `X-OwlEye-Key` auth.
- `nids/agent.py` — Unified Scapy low-level sensor supporting both local JSONL capture (`--out`) and remote HTTP push (`--manager-url`).

## Security Controls Applied

1. **Input validation at the boundary** (`NidsEventRequest` in `security_config.py`): strict IPv4/IPv6 validation, port bounds (`0..65535`), protocol enum allowlist, TCP flag character allowlist, and ISO-8601 timestamp check.
2. **Optional timing-safe API key authentication** (`OWLEYE_NIDS_API_KEY` via `X-OwlEye-Key` header + `hmac.compare_digest`).
3. **SSRF protection on outbound webhooks** (`validate_webhook_url` + redirect blocking; private/loopback hosts blocked unless `OWLEYE_ALLOW_PRIVATE_WEBHOOKS=true`).
4. **Bounded memory & query caps** (`deque(maxlen=5000)`, query limits `1..1000`, 64 KiB request cap).
5. **True alert cooldown** (prevents webhook alert storms on repeated packets).
