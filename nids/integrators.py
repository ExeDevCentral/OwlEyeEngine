"""
OwlEyeEngine NIDS External Integrators (n8n, Discord, Telegram).
Hardened with SSRF URL validation, redirect blocking, timeouts, and zero secret logging.
"""

import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any, Dict, Tuple

from security_config import validate_webhook_url

logger = logging.getLogger("owleye.nids.integrators")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Forbid HTTP redirects on outbound webhooks to mitigate SSRF redirect bypasses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for NIDS webhooks",
            headers,
            fp,
        )


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


class NidsIntegrator:
    """Dispatches NIDS alerts to configured external channels safely."""

    def __init__(
        self,
        *,
        n8n_webhook_url: str = "",
        discord_webhook_url: str = "",
        telegram_bot_token: str = "",
        telegram_chat_id: str = "",
        allow_private_webhooks: bool = False,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.n8n_webhook_url = n8n_webhook_url.strip()
        self.discord_webhook_url = discord_webhook_url.strip()
        self.telegram_bot_token = telegram_bot_token.strip()
        self.telegram_chat_id = telegram_chat_id.strip()
        self.allow_private_webhooks = allow_private_webhooks
        self.timeout_seconds = max(1.0, float(timeout_seconds))

    @classmethod
    def from_env(cls) -> "NidsIntegrator":
        allow_private = os.getenv("OWLEYE_ALLOW_PRIVATE_WEBHOOKS", "false").lower() == "true"
        return cls(
            n8n_webhook_url=os.getenv("N8N_WEBHOOK_URL", ""),
            discord_webhook_url=os.getenv("DISCORD_WEBHOOK_URL", ""),
            telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", ""),
            telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", ""),
            allow_private_webhooks=allow_private,
        )

    def enabled_channels(self) -> Dict[str, bool]:
        """Return boolean channel availability without exposing any credential or URL."""
        return {
            "n8n": bool(self.n8n_webhook_url),
            "discord": bool(self.discord_webhook_url),
            "telegram": bool(self.telegram_bot_token and self.telegram_chat_id),
        }

    def post_json(
        self,
        url: str,
        payload: Dict[str, Any],
        *,
        allow_private: bool = False,
    ) -> Tuple[bool, str]:
        """Validate URL against SSRF and send a JSON POST with redirects disabled."""
        try:
            safe_url = validate_webhook_url(url, allow_private=allow_private)
        except ValueError as exc:
            return False, f"invalid_url: {exc}"

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            safe_url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "OwlEyeEngine-NIDS/4.0"},
            method="POST",
        )
        try:
            with _OPENER.open(req, timeout=self.timeout_seconds) as resp:  # nosec B310
                if 200 <= resp.status < 300:
                    return True, "ok"
                return False, f"http_{resp.status}"
        except urllib.error.URLError as exc:
            return False, f"network_error: {type(exc).__name__}"

    def notify_all_channels(self, severity: str, title: str, detail: str) -> Dict[str, str]:
        """Dispatch alert across all enabled channels; returns per-channel status."""
        results: Dict[str, str] = {}

        if self.n8n_webhook_url:
            ok, status = self.post_json(
                self.n8n_webhook_url,
                {
                    "source": "OwlEyeEngine-NIDS",
                    "severity": severity,
                    "title": title,
                    "detail": detail,
                },
                allow_private=self.allow_private_webhooks,
            )
            results["n8n"] = status
            if not ok:
                logger.error("NIDS n8n webhook dispatch failed: %s", status)

        message = f"[OwlEye NIDS][{severity.upper()}] {title} — {detail}"

        if self.discord_webhook_url:
            ok, status = self.post_json(
                self.discord_webhook_url,
                {"content": message},
                allow_private=False,
            )
            results["discord"] = status
            if not ok:
                logger.error("NIDS Discord webhook dispatch failed: %s", status)

        if self.telegram_bot_token and self.telegram_chat_id:
            url = f"https://api.telegram.org/bot{self.telegram_bot_token}/sendMessage"
            ok, status = self.post_json(
                url,
                {"chat_id": self.telegram_chat_id, "text": message},
                allow_private=False,
            )
            results["telegram"] = status
            if not ok:
                logger.error("NIDS Telegram dispatch failed: %s", status)

        return results
