"""Focused tests for Windows security-event detection."""

from datetime import datetime, timedelta, timezone
import unittest

import pandas as pd

from detector import analyze_events


def _events(
    event_ids: list[int],
    usernames: list[str] | None = None,
    source_ips: list[str] | None = None,
) -> pd.DataFrame:
    start = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
    usernames = usernames or ["alice"] * len(event_ids)
    source_ips = source_ips or ["192.0.2.10"] * len(event_ids)
    return pd.DataFrame(
        [
            {
                "timestamp": (
                    start + timedelta(seconds=30 * index)
                ).isoformat(),
                "event_id": event_id,
                "username": usernames[index],
                "source_ip": source_ips[index],
                "message": "Windows security event",
            }
            for index, event_id in enumerate(event_ids)
        ]
    )


class AnalyzeEventsTests(unittest.TestCase):
    def test_successful_logon_alone_does_not_alert(self) -> None:
        self.assertEqual(analyze_events(_events([4624])), [])

    def test_account_and_privilege_event_severities(self) -> None:
        alerts = analyze_events(_events([4720, 4672]))
        self.assertEqual(
            {alert["alert_type"]: alert["severity"] for alert in alerts},
            {
                "New Local Account Created": "MEDIUM",
                "Special Admin Privileges Assigned": "LOW",
            },
        )

    def test_three_failures_warn_once_and_five_raise_dashboard_high(self) -> None:
        alerts_at_three = analyze_events(_events([4625] * 3))
        alerts_at_five = analyze_events(_events([4625] * 5))
        warning_at_three = next(
            alert
            for alert in alerts_at_three
            if alert["alert_type"] == "Repeated Failed Logins"
        )
        warning_at_five = next(
            alert
            for alert in alerts_at_five
            if alert["alert_type"] == "Repeated Failed Logins"
        )

        self.assertEqual(warning_at_three["id"], warning_at_five["id"])
        self.assertIn("3 failed login attempts", warning_at_three["details"])
        self.assertIn(
            ("Brute-Force Attack Detected", "HIGH"),
            {(alert["alert_type"], alert["severity"]) for alert in alerts_at_five},
        )

    def test_ip_threshold_counts_failures_across_users(self) -> None:
        alerts = analyze_events(
            _events([4625] * 3, ["alice", "bob", "alice"])
        )
        self.assertIn(
            "Repeated Failed Logins",
            {alert["alert_type"] for alert in alerts},
        )

    def test_three_failures_then_success_is_a_compromise(self) -> None:
        alerts = analyze_events(_events([4625, 4625, 4625, 4624]))
        self.assertIn(
            ("Brute-Force Compromise", "HIGH"),
            {(alert["alert_type"], alert["severity"]) for alert in alerts},
        )

    def test_failures_outside_five_minutes_do_not_alert(self) -> None:
        events = _events([4625] * 3)
        start = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
        events["timestamp"] = [
            (start + timedelta(minutes=6 * index)).isoformat()
            for index in range(3)
        ]
        self.assertFalse(
            any(
                alert["alert_type"] == "Repeated Failed Logins"
                for alert in analyze_events(events)
            )
        )


if __name__ == "__main__":
    unittest.main()
