"""SIEM detection engine for analyzing event logs and generating security alerts."""

from __future__ import annotations

from datetime import datetime, timedelta
import hashlib
import json
from typing import Any

import pandas as pd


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

    # 3. Failed logins for Brute-Force detection (Event ID 4625)
    failed_logins = df_work[df_work["event_id"] == 4625].dropna(subset=["parsed_time"])
    success_logins = df_work[df_work["event_id"] == 4624].dropna(subset=["parsed_time"])

    # Group failed logins by username and source_ip
    for username, group in failed_logins.groupby("username"):
        if username in {"", "Unknown", "-"}:
            continue
        group = group.sort_values("parsed_time")
        times = group["parsed_time"].tolist()
        ips = group["source_ip"].tolist()

        # Check 5-minute rolling window for >= 5 failed logins
        for i in range(len(times)):
            window_start = times[i]
            window_end = window_start + timedelta(minutes=5)
            window_failures = [t for t in times if window_start <= t <= window_end]
            if len(window_failures) >= 5:
                # Find corresponding source IP(s)
                matching_rows = group[group["parsed_time"].isin(window_failures)]
                source_ip = str(matching_rows["source_ip"].iloc[0] if not matching_rows.empty else ips[i])
                ts_str = str(matching_rows["timestamp"].iloc[-1] if not matching_rows.empty else group["timestamp"].iloc[i])
                add_alert(
                    timestamp=ts_str,
                    alert_type="Brute-Force Attack Detected",
                    severity="HIGH",
                    username=str(username),
                    source_ip=source_ip,
                    details=f"Detected {len(window_failures)} failed login attempts within 5 minutes for user '{username}'.",
                    recommendation=(
                        "Temporarily block the source IP address, enforce account lockout policies, "
                        "and investigate potential credential stuffing or brute-force activity."
                    ),
                )
                break

        # Check Brute-Force Compromise: 3+ failed logins followed by successful login within 10 minutes
        if len(times) >= 3:
            last_failures = times[-1]
            account_successes = success_logins[success_logins["username"] == username]
            for _, succ_row in account_successes.iterrows():
                succ_time = succ_row["parsed_time"]
                # If success happened after failed logins and within 10 minutes of any recent failure
                recent_fails = [t for t in times if t <= succ_time and (succ_time - t) <= timedelta(minutes=10)]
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

    # Also check source_ip based brute force (Event ID 4625)
    for source_ip, group in failed_logins.groupby("source_ip"):
        if source_ip in {"", "Unknown", "-", "None"}:
            continue
        group = group.sort_values("parsed_time")
        times = group["parsed_time"].tolist()
        usernames = group["username"].tolist()

        for i in range(len(times)):
            window_start = times[i]
            window_end = window_start + timedelta(minutes=5)
            window_failures = [t for t in times if window_start <= t <= window_end]
            if len(window_failures) >= 5:
                matching_rows = group[group["parsed_time"].isin(window_failures)]
                sample_user = str(matching_rows["username"].iloc[0] if not matching_rows.empty else usernames[i])
                ts_str = str(matching_rows["timestamp"].iloc[-1] if not matching_rows.empty else group["timestamp"].iloc[i])
                add_alert(
                    timestamp=ts_str,
                    alert_type="Brute-Force Attack Detected",
                    severity="HIGH",
                    username=sample_user,
                    source_ip=str(source_ip),
                    details=f"Detected {len(window_failures)} failed login attempts from IP '{source_ip}' within 5 minutes.",
                    recommendation=(
                        "Block source IP address at firewall/WAF level and inspect system logs "
                        "for wider scanning or exploitation activity."
                    ),
                )
                break

    return alerts
