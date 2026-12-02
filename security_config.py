"""
OwlEyeEngine - Security Headers, Input Validation & SEO Configuration.
Kept framework-agnostic so both FastAPI runtime and stdlib unit tests can import it directly.
"""

import hmac
import ipaddress
import os
import re
from datetime import datetime, timezone
from typing import Dict, FrozenSet, List, Literal, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator

CANONICAL_BASE_URL = "https://owl-eye-engine.vercel.app"
MAX_REQUEST_BODY_BYTES = 65_536  # 64 KiB JSON payload cap
ALLOWED_KERNEL_SUBSYSTEMS: FrozenSet[str] = frozenset({"PROCESS", "NETWORK", "MEMORY", "DEFENSE"})

SECURITY_HEADERS: Dict[str, str] = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
}

DEFAULT_CORS_ORIGINS: List[str] = [
    CANONICAL_BASE_URL,
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]


def get_cors_origins() -> List[str]:
    """Resolve allowed CORS origins from OWLEYE_CORS_ORIGINS or safe defaults."""
    raw = os.getenv("OWLEYE_CORS_ORIGINS", "").strip()
    if not raw:
        return list(DEFAULT_CORS_ORIGINS)
    origins = [origin.strip() for origin in raw.split(",") if origin.strip()]
    return origins or list(DEFAULT_CORS_ORIGINS)


def validate_ip_address(value: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address string."""
    if not isinstance(value, str):
        raise ValueError("IP address must be a string")
    candidate = value.strip()
    if not candidate or len(candidate) > 45:
        raise ValueError("Invalid IP address length")
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4/IPv6 address: {candidate!r}") from exc
    return str(parsed)


class KillProcessRequest(BaseModel):
    pid: int = Field(..., gt=0, le=4_194_304, description="Target OS process ID")
    reason: str = Field(
        default="Manual Admin Termination",
        min_length=1,
        max_length=200,
        description="Audit reason for process termination",
    )

    @field_validator("reason")
    @classmethod
    def _clean_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Reason cannot be blank")
        return cleaned


class BlockIPRequest(BaseModel):
    ip: str = Field(..., min_length=3, max_length=45, description="Target IPv4 or IPv6 address")
    reason: str = Field(
        default="Manual Admin Block",
        min_length=1,
        max_length=200,
        description="Audit reason for firewall rule",
    )

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        return validate_ip_address(value)

    @field_validator("reason")
    @classmethod
    def _clean_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Reason cannot be blank")
        return cleaned


class ToggleDefenseRequest(BaseModel):
    enabled: bool


_TCP_FLAGS_RE = re.compile(r"^[A-Za-z0-9_+\-\s]{0,16}$")


class NidsEventRequest(BaseModel):
    """Strict boundary schema for distributed NIDS agent telemetry ingestion."""

    src_ip: str = Field(..., min_length=3, max_length=45)
    dst_ip: str = Field(..., min_length=3, max_length=45)
    ip_proto: Optional[int] = Field(default=None, ge=0, le=255)
    packet_len: int = Field(default=0, ge=0, le=65_535)
    direction: Literal["to_server", "from_server", "unknown"] = "unknown"
    layer4: Literal["TCP", "UDP", "ICMP", "OTHER"] = "OTHER"
    src_port: Optional[int] = Field(default=None, ge=0, le=65_535)
    dst_port: Optional[int] = Field(default=None, ge=0, le=65_535)
    flags: Optional[str] = Field(default=None, max_length=16)
    icmp_type: Optional[int] = Field(default=None, ge=0, le=255)
    icmp_code: Optional[int] = Field(default=None, ge=0, le=255)
    timestamp_utc: Optional[str] = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        max_length=40,
    )

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _validate_ips(cls, value: str) -> str:
        return validate_ip_address(value)

    @field_validator("flags")
    @classmethod
    def _validate_flags(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not _TCP_FLAGS_RE.match(cleaned):
            raise ValueError("Invalid TCP flags format")
        return cleaned or None

    @field_validator("timestamp_utc")
    @classmethod
    def _validate_timestamp(cls, value: Optional[str]) -> str:
        if not value or not value.strip():
            return datetime.now(timezone.utc).isoformat()
        candidate = value.strip()
        # Verify ISO-8601 parseability (accept trailing Z)
        try:
            datetime.fromisoformat(candidate.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 timestamp: {candidate!r}") from exc
        return candidate


def validate_webhook_url(url: str, *, allow_private: bool = False) -> str:
    """Validate outbound webhook URLs against SSRF and unsafe schemes."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Webhook URL must be a non-empty string")
    candidate = url.strip()
    if len(candidate) > 2048:
        raise ValueError("Webhook URL exceeds maximum length")

    parsed = urlparse(candidate)
    allowed_schemes = {"https", "http"} if allow_private else {"https"}
    if parsed.scheme.lower() not in allowed_schemes:
        raise ValueError(f"Disallowed webhook URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError("Webhook URL must include a hostname")
    if parsed.username or parsed.password:
        raise ValueError("Webhook URL must not embed credentials")

    host = parsed.hostname.lower()
    if not allow_private:
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
            raise ValueError(f"Disallowed local webhook host: {host!r}")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None and (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError(f"Disallowed non-public webhook IP: {host!r}")

    return candidate


def verify_nids_api_key(provided: Optional[str], expected: Optional[str]) -> bool:
    """Constant-time API key check. Returns True when no key is configured."""
    if not expected:
        return True
    if not provided:
        return False
    return hmac.compare_digest(provided.strip(), expected.strip())


def build_robots_txt(base_url: str = CANONICAL_BASE_URL) -> str:
    """Generate robots.txt allowing public pages and disallowing internal API endpoints."""
    base = base_url.rstrip("/")
    return (
        "User-agent: *\n"
        "Allow: /\n"
        "Allow: /dashboard\n"
        "Disallow: /api/\n"
        "Disallow: /ws/\n"
        "Disallow: /metrics\n"
        f"Sitemap: {base}/sitemap.xml\n"
    )


def build_sitemap_xml(base_url: str = CANONICAL_BASE_URL) -> str:
    """Generate XML sitemap for OwlEyeEngine public web routes."""
    base = base_url.rstrip("/")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        "  <url>\n"
        f"    <loc>{base}/</loc>\n"
        "    <changefreq>weekly</changefreq>\n"
        "    <priority>1.0</priority>\n"
        "  </url>\n"
        "  <url>\n"
        f"    <loc>{base}/dashboard</loc>\n"
        "    <changefreq>daily</changefreq>\n"
        "    <priority>0.9</priority>\n"
        "  </url>\n"
        "</urlset>\n"
    )
