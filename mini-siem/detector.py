"""SIEM detection engine for analyzing event logs and generating security alerts."""

from __future__ import annotations

from datetime import datetime, timedelta
import hashlib
import json
from typing import Any

import pandas as pd

FAILED_LOGIN_WARNING_THRESHOLD = 3
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW = timedelta(minutes=5)


def _generate_alert_id(timestamp: str, alert_type: str, username: str) -> str:
    identity = json.dumps(
        [timestamp, alert_type, username],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def analyze_events(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Analyze event DataFrame and return a list of detected incidents."""
    if df is None or df.empty:
        return []

    required_cols = {"timestamp", "event_id", "username", "source_ip", "message"}
    if not required_cols.issubset(df.columns):
        return []

    # Make a copy and parse timestamps
    df_work = df.copy()
    df_work["parsed_time"] = pd.to_datetime(df_work["timestamp"], errors="coerce")
    df_work = df_work.sort_values("parsed_time").reset_index(drop=True)

    alerts: list[dict[str, Any]] = []
    seen_alert_keys = set()

    def add_alert(
        timestamp: str,
        alert_type: str,
        severity: str,
        username: str,
        source_ip: str,
        details: str,
        recommendation: str,
    ) -> None:
        key = (timestamp, alert_type, username)
        if key in seen_alert_keys:
            return
        seen_alert_keys.add(key)
        alert_id = _generate_alert_id(timestamp, alert_type, username)
        alerts.append(
            {
                "id": alert_id,
                "timestamp": timestamp,
                "alert_type": alert_type,
                "severity": severity,
                "username": username,
                "source_ip": source_ip,
                "details": details,
                "recommendation": recommendation,
            }
        )

    # 1. New Local Account Created (Event ID 4720) - MEDIUM
    new_accounts = df_work[df_work["event_id"] == 4720]
    for _, row in new_accounts.iterrows():
        ts = str(row["timestamp"])
        user = str(row["username"] or "Unknown")
        ip = str(row["source_ip"] or "Unknown")
        msg = str(row["message"] or "A new local account was created.")
        add_alert(
            timestamp=ts,
            alert_type="New Local Account Created",
            severity="MEDIUM",
            username=user,
            source_ip=ip,
            details=msg,
            recommendation=(
                "Verify if this account creation was authorized. "
                "Review administrative privilege assignments and ensure proper change management."
            ),
        )

    # 2. Special Admin Privileges Assigned (Event ID 4672) - LOW
    admin_privs = df_work[df_work["event_id"] == 4672]
    for _, row in admin_privs.iterrows():
        ts = str(row["timestamp"])
        user = str(row["username"] or "Unknown")
        ip = str(row["source_ip"] or "Unknown")
        msg = str(row["message"] or "Special privileges assigned to new logon.")
        add_alert(
            timestamp=ts,
            alert_type="Special Admin Privileges Assigned",
            severity="LOW",
            username=user,
            source_ip=ip,
            details=msg,
            recommendation=(
                "Audit administrative access to verify that the user requires "
                "these high-level privileges for their current tasks."
            ),
        )

    # 3. Failed logins for brute-force detection (Event ID 4625)
    failed_logins = df_work[df_work["event_id"] == 4625].dropna(subset=["parsed_time"])
    success_logins = df_work[df_work["event_id"] == 4624].dropna(subset=["parsed_time"])

    def check_failed_login_thresholds(
        group: pd.DataFrame,
        group_value: str,
        *,
        grouped_by_ip: bool,
    ) -> None:
        group = group.sort_values("parsed_time").reset_index(drop=True)
        times = group["parsed_time"].tolist()
        thresholds = (
            (
                FAILED_LOGIN_WARNING_THRESHOLD,
                "Repeated Failed Logins",
                "MEDIUM",
            ),
            (FAILED_LOGIN_THRESHOLD, "Brute-Force Attack Detected", "HIGH"),
        )
        for threshold, alert_type, severity in thresholds:
            start_index = 0
            while start_index < len(times):
                window_start = times[start_index]
                end_index = start_index
                while (
                    end_index < len(times)
                    and times[end_index] <= window_start + FAILED_LOGIN_WINDOW
                ):
                    end_index += 1

                matching_rows = group.iloc[start_index:end_index]
                if len(matching_rows) >= threshold:
                    username = (
                        str(matching_rows["username"].iloc[0])
                        if grouped_by_ip
                        else group_value
                    )
                    source_ip = (
                        group_value
                        if grouped_by_ip
                        else str(matching_rows["source_ip"].iloc[0])
                    )
                    threshold_event = matching_rows.iloc[threshold - 1]
                    timestamp = str(threshold_event["timestamp"])
                    scope = (
                        f"source IP '{group_value}'"
                        if grouped_by_ip
                        else f"user '{group_value}'"
                    )
                    add_alert(
                        timestamp=timestamp,
                        alert_type=alert_type,
                        severity=severity,
                        username=username,
                        source_ip=source_ip,
                        details=(
                            f"Detected {len(matching_rows)} failed login attempts "
                            f"within 5 minutes for {scope}."
                        ),
                        recommendation=(
                            "Investigate the failed logins, verify the activity with "
                            "the account owner, and review the source IP for suspicious access."
                        ),
                    )
                    start_index = end_index
                else:
                    start_index += 1

    # Group failed logins by username and source IP.
    for username, group in failed_logins.groupby("username"):
        if username in {"", "Unknown", "-"}:
            continue
        check_failed_login_thresholds(group, str(username), grouped_by_ip=False)
        times = group["parsed_time"].tolist()

        # Alert if three or more failures are followed by a successful logon.
        if len(times) >= 3:
            account_successes = success_logins[success_logins["username"] == username]
            for _, succ_row in account_successes.iterrows():
                succ_time = succ_row["parsed_time"]
                recent_fails = [
                    timestamp
                    for timestamp in times
                    if timestamp <= succ_time
                    and (succ_time - timestamp) <= timedelta(minutes=10)
                ]
                if len(recent_fails) >= 3:
                    ts_str = str(succ_row["timestamp"])
                    ip_str = str(succ_row["source_ip"] or "Unknown")
                    add_alert(
                        timestamp=ts_str,
                        alert_type="Brute-Force Compromise",
                        severity="HIGH",
                        username=str(username),
                        source_ip=ip_str,
                        details=f"Successful login after {len(recent_fails)} failed attempts for user '{username}'.",
                        recommendation=(
                            "CRITICAL: Immediate account suspension required. Reset credentials, "
                            "revoke active sessions, and perform forensic analysis on source IP "
                            f"{ip_str}."
                        ),
                    )
                    break

    # Also detect password spraying across usernames from one source IP.
    for source_ip, group in failed_logins.groupby("source_ip"):
        if source_ip in {"", "Unknown", "-", "None"}:
            continue
        check_failed_login_thresholds(group, str(source_ip), grouped_by_ip=True)

    return alerts
