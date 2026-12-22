"""Poll Windows Security events and forward new incidents to Telegram."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, tzinfo
import os
from pathlib import Path
import platform
import time

from dotenv import load_dotenv

from database import get_unnotified_alerts, init_db, mark_as_notified, save_alerts
from detector import analyze_events
from log_collector import fetch_logs
from telegram_alerter import send_test_alert, send_telegram_alert

POLL_INTERVAL_SECONDS = 30
MAX_EVENTS = 1000
TELEGRAM_ALERT_TYPES = {
    "Repeated Failed Logins",
    "Brute-Force Compromise",
}


def _parse_alert_time(value: object, local_timezone: tzinfo) -> datetime | None:
    try:
        alert_time = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return alert_time.astimezone(local_timezone)


def _send_pending_alerts(bot_token: str, chat_id: str) -> None:
    now = datetime.now().astimezone()
    eligible_alerts: list[tuple[dict, datetime]] = []
    for alert in get_unnotified_alerts():
        if alert.get("alert_type") not in TELEGRAM_ALERT_TYPES:
            continue
        alert_time = _parse_alert_time(alert.get("timestamp"), now.tzinfo)
        if alert_time is None or alert_time.date() != now.date():
            continue
        eligible_alerts.append((alert, alert_time))

    eligible_alerts.sort(key=lambda item: item[1])
    groups: list[dict] = []
    latest_group_by_key: dict[tuple[str, str, str], int] = {}
    for alert, alert_time in eligible_alerts:
        group_key = (
            str(alert.get("alert_type", "")),
            str(alert.get("username", "")),
            str(alert.get("source_ip", "")),
        )
        interval = timedelta(
            minutes=5
            if alert.get("alert_type") == "Repeated Failed Logins"
            else 10
        )
        group_index = latest_group_by_key.get(group_key)
        if (
            group_index is not None
            and alert_time - groups[group_index]["last_time"] <= interval
        ):
            groups[group_index]["alerts"].append(alert)
            groups[group_index]["last_time"] = alert_time
        else:
            groups.append(
                {
                    "first_time": alert_time,
                    "last_time": alert_time,
                    "alerts": [alert],
                }
            )
            latest_group_by_key[group_key] = len(groups) - 1

    for group in sorted(groups, key=lambda item: item["first_time"]):
        alert = group["alerts"][-1]
        success, message = send_telegram_alert(bot_token, chat_id, alert)
        if success:
            for grouped_alert in group["alerts"]:
                mark_as_notified(grouped_alert["id"])
            print(f"Sent login alert: {alert['alert_type']}")
        else:
            print(f"Could not send login alert: {message}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--test-telegram",
        action="store_true",
        help="send a test message and exit",
    )
    args = parser.parse_args()

    env_path = Path(__file__).with_name(".env")
    load_dotenv(env_path)
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()

    placeholder_tokens = {"", "replace_with_token_from_BotFather", "your_bot_token_here"}
    placeholder_chats = {"", "replace_with_your_chat_id", "your_chat_id_here"}

    if args.test_telegram:
        if not bot_token or not chat_id or bot_token in placeholder_tokens or chat_id in placeholder_chats:
            raise SystemExit("Telegram credentials missing in .env.")
        success, message = send_test_alert(bot_token, chat_id)
        print(message)
        if not success:
            raise SystemExit(1)
        return

    if platform.system() != "Windows":
        raise SystemExit(
            "This monitor reads Windows Security logs and must run on Windows."
        )

    init_db()
    print("Monitoring Windows Security events. Press Ctrl+C to stop.")
    if not bot_token or not chat_id:
        print("Telegram alerts are disabled: set both Telegram values in .env.")
    while True:
        logs = fetch_logs(mode="live", max_events=MAX_EVENTS)
        save_alerts(analyze_events(logs))
        if bot_token and chat_id:
            _send_pending_alerts(bot_token, chat_id)
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nMonitor stopped.")