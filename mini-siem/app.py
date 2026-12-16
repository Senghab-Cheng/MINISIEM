"""Streamlit dashboard for the Aegis SIEM project."""

from __future__ import annotations

from datetime import datetime
import html
import os
from pathlib import Path
import platform
import sys

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components
from dotenv import load_dotenv
from streamlit.errors import StreamlitSecretNotFoundError

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))
load_dotenv(APP_DIR / ".env")

from database import (
    get_unnotified_alerts,
    init_db,
    load_all_alerts,
    mark_as_notified,
    save_alerts,
)
from detector import analyze_events
from log_collector import LOG_COLUMNS, fetch_logs
from report_generator import generate_html_report
from telegram_alerter import send_telegram_alert, send_test_alert


HOST_OS = platform.system()
IS_WINDOWS = HOST_OS == "Windows"
HOST_ENVIRONMENT = {
    "Windows": "Local Windows",
    "Darwin": "Local macOS",
    "Linux": "Cloud Linux",
}.get(HOST_OS, f"{HOST_OS} / Demo")

st.set_page_config(
    page_title="Aegis SIEM | Security Overview",
    page_icon=None,
    layout="wide",
    initial_sidebar_state="expanded",
)

THEMES = {
    "Light": {
        "page": "#f7f8fc",
        "surface": "#ffffff",
        "surface_alt": "#f5f6fb",
        "text": "#172033",
        "muted": "#788197",
        "border": "#e8eaf1",
        "accent": "#6559dc",
        "accent_soft": "#f0efff",
        "high": "#e95d72",
        "medium": "#eba83b",
        "low": "#27a98c",
        "plot_template": "plotly_white",
    },
    "Dark": {
        "page": "#11131b",
        "surface": "#1a1d28",
        "surface_alt": "#222633",
        "text": "#edf0f7",
        "muted": "#9ba3b7",
        "border": "#303545",
        "accent": "#9a90ff",
        "accent_soft": "#292640",
        "high": "#ff7186",
        "medium": "#ffc15c",
        "low": "#49c7a8",
        "plot_template": "plotly_dark",
    },
}


def _get_credential(name: str) -> str:
    """Prefer deployed Streamlit secrets, then local environment variables."""
    try:
        secret_value = st.secrets.get(name, "")
    except (StreamlitSecretNotFoundError, KeyError):
        secret_value = ""
    return str(secret_value or os.getenv(name, "")).strip()


def _inject_telegram_webview() -> None:
    components.html(
        """
        <script src="https://telegram.org/js/telegram-web-app.js"></script>
        <script>
          function prepareTelegramWebApp() {
            if (window.Telegram && window.Telegram.WebApp) {
              window.Telegram.WebApp.ready();
              window.Telegram.WebApp.expand();
            }
          }
          if (document.readyState === "complete") {
            prepareTelegramWebApp();
          } else {
            window.addEventListener("load", prepareTelegramWebApp);
          }
        </script>
        """,
        height=0,
        width=0,
        scrolling=False,
    )


def _apply_theme(theme_name: str) -> dict[str, str]:
    theme = THEMES[theme_name]
    st.markdown(
        f"""
        <style>
          @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');
          :root {{
            --page: {theme["page"]};
            --surface: {theme["surface"]};
            --surface-alt: {theme["surface_alt"]};
            --text: {theme["text"]};
            --muted: {theme["muted"]};
            --border: {theme["border"]};
            --accent: {theme["accent"]};
            --accent-soft: {theme["accent_soft"]};
            --high: {theme["high"]};
            --medium: {theme["medium"]};
            --low: {theme["low"]};
          }}
          html, body, [class*="css"], [data-testid="stAppViewContainer"] {{
            font-family: 'Inter', sans-serif;
          }}
          .stApp, [data-testid="stAppViewContainer"] {{
            background: var(--page);
            color: var(--text);
          }}
          [data-testid="stHeader"] {{ background: transparent; }}
          [data-testid="stSidebar"] {{
            background: var(--surface);
            border-right: 1px solid var(--border);
          }}
          [data-testid="stSidebar"] [data-testid="stVerticalBlock"] {{
            gap: .75rem;
          }}
          .block-container {{
            max-width: 1540px;
            padding: 1.5rem 2rem 3rem;
          }}
          h1, h2, h3, h4, p, label, .stCaption {{
            color: var(--text);
          }}
          [data-testid="stMetric"] {{
            min-height: 122px;
            padding: 18px 20px;
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            box-shadow: 0 2px 8px rgba(20, 28, 50, .035);
          }}
          [data-testid="stMetricLabel"] p {{
            color: var(--muted);
            font-size: .82rem;
            font-weight: 600;
          }}
          [data-testid="stMetricValue"] {{
            color: var(--text);
            font-size: 1.8rem;
            font-weight: 700;
          }}
          [data-testid="stSegmentedControl"] {{
            background: var(--surface-alt);
            border: 1px solid var(--border);
            border-radius: 9px;
          }}
          [data-testid="stSegmentedControl"] label {{
            color: var(--muted);
          }}
          [data-testid="stTabs"] [role="tablist"] {{
            border-bottom: 1px solid var(--border);
          }}
          [data-testid="stTabs"] button[role="tab"] {{
            color: var(--muted);
          }}
          [data-testid="stTabs"] button[aria-selected="true"] {{
            color: var(--accent);
            border-bottom-color: var(--accent);
          }}
          [data-testid="stDataFrame"], [data-testid="stTable"] {{
            border: 1px solid var(--border);
            border-radius: 10px;
            overflow: hidden;
          }}
          [data-testid="stTextInput"] input,
          [data-testid="stSelectbox"] [data-baseweb="select"],
          [data-testid="stMultiSelect"] [data-baseweb="select"] {{
            border-color: var(--border);
          }}
          .eyebrow {{
            color: var(--muted);
            font-size: .72rem;
            font-weight: 700;
            letter-spacing: .12em;
            text-transform: uppercase;
          }}
          .environment-badge {{
            display: inline-block;
            padding: 4px 8px;
            border: 1px solid var(--border);
            border-radius: 6px;
            background: var(--surface-alt);
            color: var(--muted);
            font-size: .68rem;
            font-weight: 600;
          }}
          .page-title {{
            margin: 0;
            color: var(--text);
            font-size: 1.8rem;
            font-weight: 700;
            letter-spacing: -.035em;
          }}
          .sync-copy {{
            margin-top: .35rem;
            color: var(--muted);
            font-size: .82rem;
          }}
          .status-banner {{
            display: flex;
            align-items: flex-start;
            gap: 14px;
            margin: 1.3rem 0 1.35rem;
            padding: 15px 18px;
            border: 1px solid;
            border-radius: 11px;
          }}
          .status-banner strong {{
            display: block;
            margin-bottom: 3px;
            font-size: .94rem;
          }}
          .status-banner span {{
            display: block;
            font-size: .8rem;
            line-height: 1.5;
          }}
          .status-banner.critical {{
            color: {theme["high"]};
            background: {"#fff1f3" if theme_name == "Light" else "#351f29"};
            border-color: {"#f6d2d9" if theme_name == "Light" else "#5a303d"};
          }}
          .status-banner.safe {{
            color: {theme["low"]};
            background: {"#eaf8f3" if theme_name == "Light" else "#1c342f"};
            border-color: {"#caeade" if theme_name == "Light" else "#2b5146"};
          }}
          .status-mark {{
            flex: 0 0 30px;
            width: 30px;
            height: 30px;
            border: 1px solid currentColor;
            border-radius: 8px;
            text-align: center;
            line-height: 28px;
            font-family: 'JetBrains Mono', monospace;
            font-size: .84rem;
            font-weight: 600;
          }}
          .chart-heading {{
            padding: 2px 2px 0;
          }}
          .chart-heading h3 {{
            margin: 0 0 3px;
            font-size: 1rem;
            font-weight: 650;
          }}
          .chart-heading p {{
            margin: 0;
            color: var(--muted);
            font-size: .76rem;
          }}
          [data-testid="stVerticalBlockBorderWrapper"] {{
            background: var(--surface);
            border-color: var(--border);
            border-radius: 12px;
          }}
          .incident-card {{
            margin: 12px 0;
            padding: 17px 18px;
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 11px;
            box-shadow: 0 2px 7px rgba(20, 28, 50, .025);
          }}
          .incident-heading {{
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 9px;
            margin-bottom: 12px;
            color: var(--text);
            font-size: .91rem;
            font-weight: 650;
          }}
          .severity-pill {{
            display: inline-block;
            padding: 4px 8px;
            border-radius: 5px;
            font-size: .64rem;
            font-weight: 700;
            letter-spacing: .07em;
          }}
          .severity-high {{ color: {theme["high"]}; background: {"#fff0f2" if theme_name == "Light" else "#3c202a"}; }}
          .severity-medium {{ color: {theme["medium"]}; background: {"#fff6e6" if theme_name == "Light" else "#392f1c"}; }}
          .severity-low {{ color: {theme["low"]}; background: {"#e8f7f2" if theme_name == "Light" else "#1d342e"}; }}
          .incident-time {{
            color: var(--muted);
            font-family: 'JetBrains Mono', monospace;
            font-size: .69rem;
            font-weight: 400;
          }}
          .incident-meta {{
            display: flex;
            flex-wrap: wrap;
            gap: 8px 18px;
            margin-bottom: 13px;
            color: var(--muted);
            font-family: 'JetBrains Mono', monospace;
            font-size: .7rem;
          }}
          .incident-meta strong {{
            color: var(--text);
            font-family: 'Inter', sans-serif;
            font-weight: 600;
          }}
          .incident-explanation {{
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 12px;
          }}
          .incident-detail {{
            min-width: 0;
            padding: 11px 12px;
            background: var(--surface-alt);
            border: 1px solid var(--border);
            border-radius: 8px;
            color: var(--muted);
            font-size: .76rem;
            line-height: 1.55;
            overflow-wrap: anywhere;
          }}
          .incident-detail strong {{
            display: block;
            margin-bottom: 4px;
            color: var(--text);
            font-size: .75rem;
          }}
          .mono {{
            font-family: 'JetBrains Mono', monospace;
          }}
          @media (max-width: 768px) {{
            .block-container {{ padding: 1rem 1rem 2rem; }}
            [data-testid="stHorizontalBlock"]:has([data-testid="stMetric"]) {{
              display: grid;
              grid-template-columns: repeat(2, minmax(0, 1fr));
              gap: 10px;
            }}
            [data-testid="stHorizontalBlock"]:has([data-testid="stMetric"]) > [data-testid="column"] {{
              width: auto !important;
              min-width: 0;
              flex: initial;
            }}
            [data-testid="stMetric"] {{ min-height: 98px; padding: 13px; }}
            [data-testid="stMetricValue"] {{ font-size: 1.45rem; }}
            .incident-explanation {{ grid-template-columns: 1fr; }}
            .incident-card {{ padding: 14px; }}
            .page-title {{ font-size: 1.5rem; }}
            .chart-heading {{ min-height: 0; }}
          }}
        </style>
        """,
        unsafe_allow_html=True,
    )
    return theme


def _escape(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _render_status_banner(alerts: list[dict], theme_name: str) -> None:
    high_count = sum(
        str(alert.get("severity", "")).upper() == "HIGH" for alert in alerts
    )
    if high_count:
        title = f"Attention Needed: {high_count} High-Priority Security Threats Detected"
        body = (
            "Review the high-priority incidents below and follow the recommended "
            "steps to protect affected accounts and systems."
        )
        class_name, mark = "critical", "!"
    else:
        title = "No Critical Threats Detected"
        body = (
            "No high-priority incidents were found in the latest scan. "
            "Continue monitoring and review any medium- or low-priority alerts."
            if alerts
            else "Your latest scan did not identify any security incidents."
        )
        class_name, mark = "safe", "OK"

    st.markdown(
        f"""
        <div class="status-banner {class_name}">
          <div class="status-mark">{mark}</div>
          <div><strong>{_escape(title)}</strong><span>{_escape(body)}</span></div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _login_activity_chart(logs: pd.DataFrame, theme: dict[str, str]) -> go.Figure:
    login_logs = logs.copy()
    if login_logs.empty or "event_id" not in login_logs or "timestamp" not in login_logs:
        grouped = pd.DataFrame(
            columns=["hour", "Normal Logins (4624)", "Failed Logins (4625)"]
        )
    else:
        login_logs["event_id"] = pd.to_numeric(login_logs["event_id"], errors="coerce")
        login_logs["hour"] = pd.to_datetime(
            login_logs["timestamp"], errors="coerce"
        ).dt.floor("h")
        login_logs = login_logs[
            login_logs["event_id"].isin([4624, 4625]) & login_logs["hour"].notna()
        ]
        login_logs["activity"] = login_logs["event_id"].map(
            {4624: "Normal Logins (4624)", 4625: "Failed Logins (4625)"}
        )
        grouped = (
            login_logs.groupby(["hour", "activity"])
            .size()
            .unstack(fill_value=0)
            .reindex(
                columns=["Normal Logins (4624)", "Failed Logins (4625)"],
                fill_value=0,
            )
            .reset_index()
        )

    figure = px.bar(
        grouped,
        x="hour",
        y=["Normal Logins (4624)", "Failed Logins (4625)"],
        barmode="group",
        labels={"hour": "Time", "value": "Number of events", "variable": "Activity"},
        color_discrete_map={
            "Normal Logins (4624)": theme["low"],
            "Failed Logins (4625)": theme["high"],
        },
    )
    figure.update_layout(
        template=theme["plot_template"],
        height=230,
        margin=dict(l=8, r=8, t=18, b=8),
        legend=dict(orientation="h", y=1.15, x=0),
        font=dict(family="Inter, sans-serif", color=theme["text"], size=11),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        bargap=0.28,
    )
    figure.update_xaxes(showgrid=False, tickformat="%H:%M")
    figure.update_yaxes(
        rangemode="tozero",
        gridcolor=theme["border"],
        title_text="Number of events",
        zeroline=False,
    )
    return figure


def _risk_level_chart(alerts: list[dict], theme: dict[str, str]) -> go.Figure:
    counts = {
        "High": sum(str(a.get("severity", "")).upper() == "HIGH" for a in alerts),
        "Medium": sum(str(a.get("severity", "")).upper() == "MEDIUM" for a in alerts),
        "Low": sum(str(a.get("severity", "")).upper() == "LOW" for a in alerts),
    }
    figure = go.Figure(
        go.Pie(
            labels=list(counts),
            values=list(counts.values()),
            hole=0.7,
            sort=False,
            textinfo="none",
            marker=dict(
                colors=[theme["high"], theme["medium"], theme["low"]],
                line=dict(color=theme["surface"], width=3),
            ),
            hovertemplate="%{label}: %{value}<extra></extra>",
        )
    )
    figure.update_layout(
        template=theme["plot_template"],
        height=230,
        margin=dict(l=8, r=8, t=10, b=8),
        showlegend=True,
        legend=dict(orientation="v", x=1, y=0.5),
        font=dict(family="Inter, sans-serif", color=theme["text"], size=11),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        annotations=[
            dict(
                text=f"<b>{sum(counts.values())}</b><br><span style='font-size:10px'>total alerts</span>",
                x=0.39,
                y=0.5,
                showarrow=False,
                font=dict(color=theme["text"], size=17),
            )
        ],
    )
    return figure


def _alert_card(alert: dict) -> str:
    severity = str(alert.get("severity", "LOW")).upper()
    severity_class = severity.lower() if severity in {"HIGH", "MEDIUM", "LOW"} else "low"
    timestamp = _escape(alert.get("timestamp", "Unknown time"))
    username = _escape(alert.get("username", "Unknown"))
    source_ip = _escape(alert.get("source_ip", "Unknown"))
    alert_type = _escape(alert.get("alert_type", "Security event"))
    happened = _escape(alert.get("details", "A security event requires review."))
    remediation = _escape(
        alert.get("recommendation", "Investigate the event and follow security policy.")
    )
    return f"""
      <article class="incident-card">
        <div class="incident-heading">
          <span class="severity-pill severity-{severity_class}">{_escape(severity)}</span>
          <span>{alert_type}</span>
          <span class="incident-time">{timestamp}</span>
        </div>
        <div class="incident-meta">
          <span><strong>User</strong> {username}</span>
          <span><strong>Source IP</strong> {source_ip}</span>
        </div>
        <div class="incident-explanation">
          <div class="incident-detail"><strong>What Happened</strong>{happened}</div>
          <div class="incident-detail"><strong>How to Fix It</strong>{remediation}</div>
        </div>
      </article>
    """


def _send_pending_high_alerts(bot_token: str, chat_id: str) -> list[str]:
    if not bot_token or not chat_id:
        return []

    messages = []
    for alert in get_unnotified_alerts():
        if str(alert.get("severity", "")).upper() != "HIGH":
            continue
        success, message = send_telegram_alert(bot_token, chat_id, alert)
        if success:
            mark_as_notified(alert["id"])
        else:
            messages.append(message)
    return messages


def _safe_empty_logs() -> pd.DataFrame:
    return pd.DataFrame(columns=LOG_COLUMNS)


def main() -> None:
    _inject_telegram_webview()
    init_db()

    if "aegis_theme" not in st.session_state:
        st.session_state.aegis_theme = "Light"

    theme_name = st.session_state.aegis_theme
    theme = _apply_theme(theme_name)

    with st.sidebar:
        st.markdown(
            """
            <div style="padding: 4px 0 8px">
              <div style="font-size: 1.2rem; font-weight: 700; letter-spacing: -.03em">Aegis SIEM</div>
              <div class="eyebrow" style="margin-top: 4px; letter-spacing: .04em; text-transform: none">Windows Security Monitor</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.caption(HOST_ENVIRONMENT)
        if not IS_WINDOWS:
            st.markdown(
                '<span class="environment-badge">Cloud / Demo Environment</span>',
                unsafe_allow_html=True,
            )
        st.markdown('<div class="eyebrow">Log Source</div>', unsafe_allow_html=True)
        source_label = st.radio(
            "Data Source",
            ["Auto / Live Windows Logs", "Simulated Attack Demo"],
            index=0 if IS_WINDOWS else 1,
            label_visibility="collapsed",
        )
        source_mode = "live" if source_label == "Auto / Live Windows Logs" else "demo"

        st.markdown('<div class="eyebrow">Severity Filter</div>', unsafe_allow_html=True)
        selected_severities = st.multiselect(
            "Choose alert severities",
            ["High", "Medium", "Low"],
            default=["High", "Medium", "Low"],
            label_visibility="collapsed",
        )

        with st.expander("Telegram Alert Settings", expanded=True):
            token_default = _get_credential("TELEGRAM_BOT_TOKEN")
            chat_default = _get_credential("TELEGRAM_CHAT_ID")
            bot_token = st.text_input(
                "Bot Token",
                value=token_default,
                type="password",
                key="telegram_bot_token",
            )
            chat_id = st.text_input(
                "Chat ID",
                value=chat_default,
                key="telegram_chat_id",
            )
            auto_send = st.toggle(
                "Auto-send High Severity Alerts",
                value=False,
                key="auto_send_high_alerts",
            )
            test_alert_clicked = st.button(
                "Send Test Alert",
                use_container_width=True,
            )
            if test_alert_clicked:
                success, message = send_test_alert(bot_token.strip(), chat_id.strip())
                if success:
                    st.success("Test alert sent successfully.")
                else:
                    st.error(message)

        refresh_clicked = st.button(
            "Refresh Logs",
            type="primary",
            use_container_width=True,
        )
        if refresh_clicked:
            st.toast("Refreshing security events.")

    header_title, theme_control = st.columns([5, 1.3], vertical_alignment="center")
    with header_title:
        st.markdown('<p class="eyebrow">Aegis SIEM</p>', unsafe_allow_html=True)
        st.markdown('<h1 class="page-title">Security Overview</h1>', unsafe_allow_html=True)
        st.markdown(
            f'<p class="sync-copy">Last synced: <span class="mono">{datetime.now().astimezone().strftime("%d %b %Y, %H:%M:%S %Z")}</span></p>',
            unsafe_allow_html=True,
        )
    with theme_control:
        selected_theme = st.segmented_control(
            "Theme",
            ["Light", "Dark"],
            default=theme_name,
            label_visibility="collapsed",
            key="theme_picker",
        )
    if selected_theme and selected_theme != theme_name:
        st.session_state.aegis_theme = selected_theme
        st.rerun()

    logs = _safe_empty_logs()
    alerts: list[dict] = []
    try:
        logs = fetch_logs(mode=source_mode)
        alerts = analyze_events(logs)
        save_alerts(alerts)
    except (OSError, PermissionError, RuntimeError, ValueError) as exc:
        st.error(f"Could not load or analyze security events: {exc}")

    if auto_send:
        if not bot_token.strip() or not chat_id.strip():
            st.warning(
                "Auto-send is enabled. Add the Telegram bot token and chat ID to send alerts."
            )
        else:
            notification_errors = _send_pending_high_alerts(
                bot_token.strip(), chat_id.strip()
            )
            for error in notification_errors:
                st.error(f"Telegram notification failed: {error}")

    high_alerts = sum(
        str(alert.get("severity", "")).upper() == "HIGH" for alert in alerts
    )
    medium_alerts = sum(
        str(alert.get("severity", "")).upper() == "MEDIUM" for alert in alerts
    )
    failed_logins = 0
    if "event_id" in logs:
        failed_logins = int(
            pd.to_numeric(logs["event_id"], errors="coerce").eq(4625).sum()
        )

    _render_status_banner(alerts, theme_name)

    metric_columns = st.columns(4)
    metric_columns[0].metric("Total Logs Scanned", f"{len(logs):,}")
    metric_columns[1].metric("High-Severity Alerts", f"{high_alerts:,}")
    metric_columns[2].metric("Medium-Severity Alerts", f"{medium_alerts:,}")
    metric_columns[3].metric("Failed Logins (4625)", f"{failed_logins:,}")

    visual_left, visual_right = st.columns([1.55, 1], gap="medium")
    with visual_left:
        with st.container(border=True):
            st.markdown(
                """
                <div class="chart-heading">
                  <h3>Login Activity Over Time</h3>
                  <p>Compare successful sign-ins with failed attempts.</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.plotly_chart(
                _login_activity_chart(logs, theme),
                use_container_width=True,
                config={"displayModeBar": False, "responsive": True},
            )
    with visual_right:
        with st.container(border=True):
            st.markdown(
                """
                <div class="chart-heading">
                  <h3>Alerts by Risk Level</h3>
                  <p>Review how detected incidents are distributed.</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.plotly_chart(
                _risk_level_chart(alerts, theme),
                use_container_width=True,
                config={"displayModeBar": False, "responsive": True},
            )

    st.markdown('<div style="height: 8px"></div>', unsafe_allow_html=True)
    active_tab, raw_tab, history_tab = st.tabs(
        [
            f"Active Security Alerts ({len(alerts)})",
            "Raw Security Logs",
            "Alert History Backup",
        ]
    )

    with active_tab:
        filtered_alerts = [
            alert
            for alert in alerts
            if str(alert.get("severity", "")).title() in selected_severities
        ]
        ordered_alerts = sorted(
            filtered_alerts,
            key=lambda alert: (
                {"HIGH": 0, "MEDIUM": 1, "LOW": 2}.get(
                    str(alert.get("severity", "")).upper(), 3
                ),
                str(alert.get("timestamp", "")),
            ),
        )
        download_column, count_column = st.columns([1, 5], vertical_alignment="center")
        with download_column:
            st.download_button(
                "Download HTML Incident Report",
                data=generate_html_report(logs, alerts),
                file_name="SIEM_Incident_Report.html",
                mime="text/html",
                use_container_width=True,
            )
        with count_column:
            st.caption(f"Showing {len(ordered_alerts)} of {len(alerts)} detected incidents.")

        if ordered_alerts:
            for alert in ordered_alerts:
                st.markdown(_alert_card(alert), unsafe_allow_html=True)
        else:
            st.info("No active alerts match the selected severity filters.")

    with raw_tab:
        search_column, event_filter_column = st.columns([2, 1])
        with search_column:
            search_text = st.text_input(
                "Search raw security logs",
                placeholder="Search username, source IP, event ID, or message",
            )
        event_ids = (
            sorted(pd.to_numeric(logs["event_id"], errors="coerce").dropna().unique())
            if "event_id" in logs
            else []
        )
        with event_filter_column:
            selected_event_id = st.selectbox(
                "Filter by Event ID",
                ["All event IDs", *[str(int(event_id)) for event_id in event_ids]],
            )
        if logs.empty:
            st.info("No security log events are available for this scan.")
        else:
            visible_logs = logs.copy()
            if selected_event_id != "All event IDs":
                visible_logs = visible_logs[
                    pd.to_numeric(visible_logs["event_id"], errors="coerce")
                    == int(selected_event_id)
                ]
            if search_text.strip():
                matches = visible_logs.astype(str).apply(
                    lambda column: column.str.contains(
                        search_text.strip(), case=False, regex=False, na=False
                    )
                )
                visible_logs = visible_logs[matches.any(axis=1)]
            st.dataframe(
                visible_logs,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "timestamp": st.column_config.TextColumn(
                        "Timestamp", help="Time the Windows event was recorded."
                    ),
                    "event_id": st.column_config.NumberColumn(
                        "Event ID", format="%d"
                    ),
                    "username": "Username",
                    "source_ip": "Source IP",
                    "message": "Event Message",
                },
            )
            st.caption(f"{len(visible_logs)} matching events")

    with history_tab:
        historical_alerts = load_all_alerts()
        if historical_alerts:
            history_frame = pd.DataFrame(historical_alerts).drop(
                columns=["notified"], errors="ignore"
            )
            st.dataframe(
                history_frame,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "timestamp": st.column_config.TextColumn("Timestamp"),
                    "severity": st.column_config.TextColumn("Severity"),
                    "alert_type": st.column_config.TextColumn("Incident"),
                    "username": st.column_config.TextColumn("Username"),
                    "source_ip": st.column_config.TextColumn("Source IP"),
                    "details": st.column_config.TextColumn("Details"),
                    "recommendation": st.column_config.TextColumn("Remediation"),
                },
            )
        else:
            st.info("No historical alerts have been saved yet.")


if __name__ == "__main__":
    main()
