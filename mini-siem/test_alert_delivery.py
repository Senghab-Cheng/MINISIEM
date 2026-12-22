"""Tests for concise Telegram notification delivery."""

from datetime import datetime, timedelta
import unittest
from unittest.mock import patch

import app


class AlertDeliveryTests(unittest.TestCase):
    def test_one_failure_summary_and_one_compromise_message(self) -> None:
        now = datetime.now().astimezone()
        same_burst = [
            {
                "id": "failure-3",
                "alert_type": "Repeated Failed Logins",
                "timestamp": (now - timedelta(minutes=2)).isoformat(),
                "username": "alice",
                "source_ip": "192.0.2.10",
                "details": "Detected 3 failed login attempts within 5 minutes.",
            },
            {
                "id": "failure-5",
                "alert_type": "Repeated Failed Logins",
                "timestamp": (now - timedelta(minutes=1)).isoformat(),
                "username": "alice",
                "source_ip": "192.0.2.10",
                "details": "Detected 5 failed login attempts within 5 minutes.",
            },
            {
                "id": "success",
                "alert_type": "Brute-Force Compromise",
                "timestamp": now.isoformat(),
                "username": "alice",
                "source_ip": "192.0.2.10",
                "details": "Successful login after failed attempts.",
            },
        ]

        with (
            patch.object(app, "get_unnotified_alerts", return_value=same_burst),
            patch.object(app, "send_telegram_alert", return_value=(True, "OK")) as send,
            patch.object(app, "mark_as_notified") as mark,
        ):
            app._send_pending_alerts("token", "chat")

        self.assertEqual(send.call_count, 2)
        self.assertIn("5 failed login attempts", send.call_args_list[0].args[2]["details"])
        self.assertEqual(send.call_args_list[1].args[2]["id"], "success")
        self.assertEqual(
            {call.args[0] for call in mark.call_args_list},
            {"failure-3", "failure-5", "success"},
        )

    def test_ignores_previous_day_and_routine_alerts(self) -> None:
        now = datetime.now().astimezone()
        alerts = [
            {
                "id": "old",
                "alert_type": "Repeated Failed Logins",
                "timestamp": (now - timedelta(days=1)).isoformat(),
                "username": "alice",
                "source_ip": "192.0.2.10",
            },
            {
                "id": "account",
                "alert_type": "New Local Account Created",
                "timestamp": now.isoformat(),
            },
            {
                "id": "privileges",
                "alert_type": "Special Admin Privileges Assigned",
                "timestamp": now.isoformat(),
            },
            {
                "id": "five-failures",
                "alert_type": "Brute-Force Attack Detected",
                "timestamp": now.isoformat(),
            },
        ]

        with (
            patch.object(app, "get_unnotified_alerts", return_value=alerts),
            patch.object(app, "send_telegram_alert") as send,
            patch.object(app, "mark_as_notified"),
        ):
            app._send_pending_alerts("token", "chat")

        send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
