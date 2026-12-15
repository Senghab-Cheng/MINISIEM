"""Telegram notification integration for Mini SIEM alerts."""

from __future__ import annotations

from typing import Any
import requests


def send_telegram_alert(bot_token: str, chat_id: str, alert: dict[str, Any]) -> tuple[bool, str]:
    """Send a clean formatted Markdown alert to Telegram without AI emojis."""
    if not bot_token or not chat_id:
        return False, "Bot token and chat ID must be provided."

    severity = alert.get("severity", "UNKNOWN").upper()
    icon_map = {
        "HIGH": "[X]",
        "MEDIUM": "[!]",
        "LOW": "[i]",
    }
    icon = icon_map.get(severity, "[*]")

    message = (
        f"{icon} MINI SIEM SECURITY ALERT {icon}\n\n"
        f"Type: {alert.get('alert_type', 'N/A')}\n"
        f"Severity: `{severity}`\n"
        f"Time: {alert.get('timestamp', 'N/A')}\n"
        f"User: `{alert.get('username', 'N/A')}`\n"
        f"Source IP: `{alert.get('source_ip', 'N/A')}`\n\n"
        f"Details:\n{alert.get('details', 'N/A')}\n\n"
        f"Recommendation:\n{alert.get('recommendation', 'N/A')}"
    )

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "Markdown",
    }

    try:
        response = requests.post(url, json=payload, timeout=10)
        data = response.json()
        if response.status_code == 200 and data.get("ok"):
            return True, "Success"
        error_desc = data.get("description", response.text)
        return False, f"Telegram API error ({response.status_code}): {error_desc}"
    except requests.RequestException as exc:
        return False, f"Network error connecting to Telegram: {exc}"


def send_test_alert(bot_token: str, chat_id: str) -> tuple[bool, str]:
    """Verify Telegram connection by sending a test message without emojis."""
    if not bot_token or not chat_id:
        return False, "Bot token and chat ID must be provided."

    test_msg = (
        "[✓] MINI SIEM CONNECTION TEST\n\n"
        "Your Telegram alert integration has been successfully configured and tested."
    )
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": test_msg,
        "parse_mode": "Markdown",
    }

    try:
        response = requests.post(url, json=payload, timeout=10)
        data = response.json()
        if response.status_code == 200 and data.get("ok"):
            return True, "Success"
        error_desc = data.get("description", response.text)
        return False, f"Telegram API error ({response.status_code}): {error_desc}"
    except requests.RequestException as exc:
        return False, f"Network error connecting to Telegram: {exc}"
