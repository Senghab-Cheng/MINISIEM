"""Poll Windows Security events and forward new incidents to Telegram."""

from __future__ import annotations

import argparse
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


def _send_pending_alerts(bot_token: str, chat_id: str) -> None:
    for alert in get_unnotified_alerts():
        success, message = send_telegram_alert(bot_token, chat_id, alert)
        if success:
            mark_as_notified(alert["id"])
            print(f"Sent {alert['severity']} alert: {alert['alert_type']}")
        else:
            print(f"Could not send alert {alert['id']}: {message}")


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
    while True:
        logs = fetch_logs(mode="live", max_events=MAX_EVENTS)
        save_alerts(analyze_events(logs))
        _send_pending_alerts(bot_token, chat_id)
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nMonitor stopped.")