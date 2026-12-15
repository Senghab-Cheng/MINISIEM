"""Cross-platform collection of Windows Security events or demo events."""

from __future__ import annotations

import json
import platform
import subprocess
from pathlib import Path
from typing import Any

import pandas as pd

LOG_COLUMNS = ["timestamp", "event_id", "username", "source_ip", "message"]
SAMPLE_PATH = Path(__file__).with_name("sample_events.json")
SUPPORTED_EVENT_IDS = (4624, 4625, 4672, 4720)


def _empty_logs() -> pd.DataFrame:
    return pd.DataFrame(columns=LOG_COLUMNS)


def _load_demo_logs(max_events: int) -> pd.DataFrame:
    try:
        with SAMPLE_PATH.open("r", encoding="utf-8") as sample_file:
            events = json.load(sample_file)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Unable to load demo events from {SAMPLE_PATH}: {exc}") from exc

    if not isinstance(events, list):
        raise ValueError(f"Demo events in {SAMPLE_PATH} must be a JSON array.")
    rows = []
    for index, event in enumerate(events):
        if not isinstance(event, dict) or not all(column in event for column in LOG_COLUMNS):
            raise ValueError(f"Demo event {index + 1} is missing required fields.")
        rows.append({column: event[column] for column in LOG_COLUMNS})
    return pd.DataFrame(rows, columns=LOG_COLUMNS).head(max_events).reset_index(drop=True)


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try {
  $events = @(
    Get-WinEvent -FilterHashtable @{
      LogName = 'Security'
      Id = @(4624, 4625, 4672, 4720)
      StartTime = (Get-Date).AddHours(-24)
    } -MaxEvents __MAX_EVENTS__ -ErrorAction Stop | ForEach-Object {
      $record = $_
      $xml = [xml]$record.ToXml()
      $data = @{}
      foreach ($item in $xml.Event.EventData.Data) {
        if ($item.Name) { $data[$item.Name] = [string]$item.'#text' }
      }
      $username = $data['TargetUserName']
      if (-not $username -or $username -eq '-') {
        $username = $data['SubjectUserName']
      }
      $ip = $data['IpAddress']
      if (-not $ip -or $ip -eq '-') {
        $ip = $data['WorkstationName']
      }
      [pscustomobject]@{
        TimeCreated = $record.TimeCreated.ToString('o')
        Id = [int]$record.Id
        TargetUserName = [string]$username
        IpAddress = [string]$ip
        Message = [string]$record.Message
      }
    }
  )
  ConvertTo-Json -InputObject $events -Depth 4 -Compress
} catch {
  if ($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*') {
    '[]'
  } else {
    throw
  }
}
"""


def _collect_live_logs(max_events: int) -> pd.DataFrame:
    script = _POWERSHELL_SCRIPT.replace("__MAX_EVENTS__", str(max_events))
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Timed out while querying the Windows Security log.") from exc
    except OSError as exc:
        raise RuntimeError(f"Could not start PowerShell to query event logs: {exc}") from exc

    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "unknown PowerShell error"
        lowered_detail = detail.lower()
        if any(
            phrase in lowered_detail
            for phrase in ("access is denied", "unauthorized", "privilege", "permission")
        ):
            raise PermissionError(
                "Access to the Windows Security log was denied. Run this application "
                f"as Administrator. PowerShell details: {detail}"
            )
        raise RuntimeError(f"Windows Security log query failed: {detail}")

    if not result.stdout.strip():
        return _empty_logs()
    try:
        records: Any = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"PowerShell returned invalid event JSON: {exc}") from exc
    if isinstance(records, dict):
        records = [records]
    if not isinstance(records, list):
        raise RuntimeError("PowerShell returned an unexpected event-log response.")

    rows = []
    for record in records:
        if not isinstance(record, dict):
            continue
        try:
            event_id = int(record.get("Id"))
        except (TypeError, ValueError):
            continue
        ip_address = str(record.get("IpAddress") or "").strip()
        if ip_address == "-":
            ip_address = ""
        username = str(record.get("TargetUserName") or "").strip()
        if username == "-":
            username = ""
        rows.append(
            {
                "timestamp": str(record.get("TimeCreated") or ""),
                "event_id": event_id,
                "username": username or "Unknown",
                "source_ip": ip_address or "Unknown",
                "message": str(record.get("Message") or ""),
            }
        )
    return pd.DataFrame(rows, columns=LOG_COLUMNS).head(max_events).reset_index(drop=True)


def fetch_logs(mode: str = "auto", max_events: int = 100) -> pd.DataFrame:
    """Return supported event records as a DataFrame with the standard columns."""
    if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
        raise ValueError("max_events must be a positive integer.")
    normalized_mode = mode.lower()
    if normalized_mode not in {"auto", "demo", "live"}:
        raise ValueError("mode must be 'auto', 'demo', or 'live'.")
    if normalized_mode == "demo" or platform.system() != "Windows":
        return _load_demo_logs(max_events)
    if normalized_mode in {"auto", "live"}:
        return _collect_live_logs(max_events)
    return _empty_logs()