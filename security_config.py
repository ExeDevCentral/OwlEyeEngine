"""
OwlEyeEngine - Security Headers, Input Validation & SEO Configuration.
Kept framework-agnostic so both FastAPI runtime and stdlib unit tests can import it directly.
"""

import ipaddress
import os
from typing import Dict, FrozenSet, List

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
