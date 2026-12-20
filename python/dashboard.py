"""
dashboard.py - live Streamlit dashboard + autonomous agent control panel.

Run:  streamlit run python/dashboard.py
"""
from __future__ import annotations

import inspect
import os
import sys
import threading
import time
from collections import deque
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agent import IncidentCoordinator, GeminiAgent, leaky_argv  # noqa: E402
from analytics_report import generate_analytics_report  # noqa: E402
from bridge import Monitor, capture_call_stack  # noqa: E402
from function_analytics import analyze_function_log, build_ai_report_summary  # noqa: E402
from gemini_config import get_gemini_api_key  # noqa: E402
from network_metrics import SystemMetricsSampler  # noqa: E402
from tools import ROOT, ToolBox  # noqa: E402

st.set_page_config(page_title="AppMon DevSecOps", page_icon="📡", layout="wide")

# Streamlit >=1.50 prefers width="stretch"; older releases only know use_container_width.
STRETCH = ({"width": "stretch"} if "width" in inspect.signature(st.altair_chart).parameters
           else {"use_container_width": True})

COLORS = {"memory_spike": "#e45756", "memory_growth": "#f58518", "cpu_spike": "#b279a2"}


class AppState:
    """Process-wide state; survives Streamlit reruns via st.cache_resource."""

    def __init__(self):
        self.monitor: Monitor | None = None
        self.toolbox: ToolBox | None = None
        self.coord: IncidentCoordinator | None = None
        self.label = ""
        self.system_sampler = SystemMetricsSampler()
        self.system_history: deque[dict] = deque(maxlen=300)
        self.system_lock = threading.Lock()

    @property
    def running(self) -> bool:
        return self.monitor is not None

    def start(self, target: str, pid_text: str, mode: str, api_key: str, interval: float):
        self.stop()
        toolbox = ToolBox(mode=mode)
        monitor = Monitor(interval=interval)
        try:
            if target == "Launch leaky demo target":
                pid = toolbox.launch_target(
                    leaky_argv(), {"DEMO_DB_PASSWORD": "demo-not-a-real-secret"}, "leaky")
            else:
                pid = int(pid_text)
                toolbox.register_target(pid)
            monitor.attach(pid)
            agent = GeminiAgent(toolbox, api_key=api_key)
            coordinator = IncidentCoordinator(monitor, toolbox, agent, cooldown_s=45)
            monitor.start()
        except Exception:
            monitor.stop()
            toolbox.shutdown_targets()
            raise
        self.toolbox = toolbox
        self.monitor = monitor
        self.coord = coordinator
        self.label = f"pid {pid}"

    def stop(self):
        if self.monitor:
            self.monitor.stop(kill_child=False)
        if self.toolbox:
            self.toolbox.shutdown_targets()
        self.monitor = self.toolbox = self.coord = None

    def sample_system(self) -> dict:
        row = self.system_sampler.sample()
        with self.system_lock:
            self.system_history.append(row)
        return row

    def get_system_history(self) -> list[dict]:
        with self.system_lock:
            return list(self.system_history)


@st.cache_resource
def get_state() -> AppState:
    return AppState()


S = get_state()

# ---- sidebar ---------------------------------------------------------------
with st.sidebar:
    st.title("📡 AppMon")
    target = st.radio("Target", ["Launch leaky demo target", "Attach to PID"])
    pid_text = st.text_input("PID", "", disabled=target != "Attach to PID")
    api_key = get_gemini_api_key()
    if not api_key:
        st.info("Set GEMINI_API_KEY in your local .env file, environment, or Streamlit Cloud secrets.")
    else:
        st.caption("Gemini API key loaded from the configured environment or Streamlit secret.")
    mode = st.radio("Remediation mode", ["sandbox", "live"],
                    help="sandbox = simulated, nothing is touched. live = really throttles/restarts/freezes "
                         "the monitored process (only ever the monitored PID).")
    interval = st.slider("Poll interval (s)", 0.2, 2.0, 0.5, 0.1)
    c1, c2 = st.columns(2)
    if c1.button("▶ Start", type="primary", disabled=S.running or not api_key.strip(), **STRETCH):
        try:
            S.start(target, pid_text, mode, api_key.strip(), interval)
        except Exception as exc:
            st.error(f"{type(exc).__name__}: {exc}")
        else:
            st.rerun()
    if c2.button("■ Stop", disabled=not S.running, **STRETCH):
        S.stop()
        st.rerun()

st.title("Application Observability & Autonomous DevSecOps")
live_tab, call_tab = st.tabs(["Live monitoring", "Function Call Analytics"])


def anomaly_frames():
    hist = pd.DataFrame(S.monitor.history())
    if hist.empty:
        return hist, pd.DataFrame()
    hist["time"] = pd.to_datetime(hist["timestamp"])
    an = pd.DataFrame(S.monitor.anomalies())
    if not an.empty:
        an = an.merge(hist[["timestamp", "time", "rss_mb", "cpu_percent"]], on="timestamp", how="left").dropna(subset=["time"])
    return hist, an


def chart(hist, an, y, title):
    base = alt.Chart(hist).mark_line(color="#4c78a8").encode(
        x=alt.X("time:T", title=None), y=alt.Y(f"{y}:Q", title=title))
    layers = [base]
    if not an.empty:
        pts = alt.Chart(an).mark_point(filled=True, size=140).encode(
            x="time:T", y=f"{y}:Q",
            color=alt.Color("type:N", scale=alt.Scale(domain=list(COLORS), range=list(COLORS.values()))),
            tooltip=["timestamp", "type", "severity", "message"])
        layers.append(pts)
    return alt.layer(*layers).properties(height=240)


@st.fragment(run_every=1.0)
def live_view():
    mon = S.monitor
    if not mon:
        st.info("Choose a target in the sidebar and press **Start**. "
                "The demo target leaks memory ~6 s after launch.")
        return
    hist, an = anomaly_frames()
    if hist.empty:
        if mon.last_error:
            st.error(f"Telemetry sampling failed: {mon.last_error}")
        elif mon.exited:
            st.error("The target exited before the first telemetry sample.")
        else:
            st.info(f"Collecting the first live sample from PID {mon.pid}…")
        return
    last = hist.iloc[-1]
    state = "🔴 target exited" if mon.exited else "🟢 monitoring"
    a, b, c, d, e = st.columns(5)
    a.metric("Status", state)
    b.metric("PID", int(last["pid"]))
    c.metric("RSS (MB)", f"{last['rss_mb']:.1f}")
    d.metric("CPU %", f"{last['cpu_percent']:.1f}")
    e.metric("Threads / handles", f"{int(last['threads'])} / {int(last['handles'])}")
    st.caption(f"Last sample: {last['timestamp']}   |   mode: {S.toolbox.mode}")

    left, right = st.columns(2)
    left.subheader("Resident memory (MB)")
    left.altair_chart(chart(hist, an, "rss_mb", "RSS MB"), **STRETCH)
    right.subheader("CPU utilisation (%)")
    right.altair_chart(chart(hist, an, "cpu_percent", "CPU %"), **STRETCH)

    st.subheader(f"Anomalies ({len(mon.anomalies())})")
    if mon.anomalies():
        df = pd.DataFrame(mon.anomalies()).iloc[::-1]
        st.dataframe(df[["timestamp", "type", "severity", "zscore", "value", "message"]],
                     **STRETCH, hide_index=True)
    else:
        st.caption("None yet.")

    if S.coord:
        st.subheader("Autonomous agent" + ("  ⏳ investigating…" if S.coord.busy else ""))
        for ev in list(S.coord.events)[-30:]:
            icon = {"incident": "🚨", "tool_call": "🔧", "tool_result": "↳", "assistant": "🤖",
                    "done": "✅", "error": "❌", "note": "ℹ️"}.get(ev["kind"], "•")
            st.text(f"{ev['t']} {icon} {ev['text'][:260]}")
        done = [r for r in S.coord.results if r.get("report_path")]
        if done:
            with st.expander("📄 Latest incident report", expanded=True):
                pdf_path = done[-1].get("report_pdf_path")
                if pdf_path and Path(pdf_path).exists():
                    pdf = Path(pdf_path)
                    st.download_button(
                        "Download PDF report", data=pdf.read_bytes(),
                        file_name=pdf.name, mime="application/pdf",
                    )
                st.markdown(Path(done[-1]["report_path"]).read_text())


with live_tab:
    live_view()

    @st.fragment(run_every=2.0)
    def system_metrics_view():
        row = S.sample_system()
        st.subheader("Machine-wide telemetry")
        a, b, c = st.columns(3)
        a.metric("System CPU", f"{row['cpu_percent']:.1f}%")
        b.metric("System memory", f"{row['memory_percent']:.1f}%")
        c.metric("Used / total memory",
                 f"{row['memory_used_mb']:.0f} / {row['memory_total_mb']:.0f} MB")
        history = pd.DataFrame(S.get_system_history())
        if not history.empty:
            history["time"] = pd.to_datetime(history["timestamp"])
            cpu_chart = alt.Chart(history).mark_line(color="#4c78a8").encode(
                x=alt.X("time:T", title=None), y=alt.Y("cpu_percent:Q", title="CPU %"))
            mem_chart = alt.Chart(history).mark_line(color="#f58518").encode(
                x=alt.X("time:T", title=None), y=alt.Y("memory_percent:Q", title="Memory %"))
            left, right = st.columns(2)
            left.altair_chart(cpu_chart.properties(height=180), **STRETCH)
            right.altair_chart(mem_chart.properties(height=180), **STRETCH)
    system_metrics_view()

with call_tab:
    st.subheader("Function Execution Analysis")
    st.caption(
        "Upload a CSV containing individual function execution records. Required columns: "
        "timestamp, function_name, parent_function, execution_time_ms, and status "
        "(success, failed, or error). Leave parent_function blank for root-level invocations. "
        "Optional columns: trace_id, thread_id, error_type, and error_message."
    )
    function_file = st.file_uploader(
        "Function execution CSV", type=["csv"], key="function_execution_upload",
        max_upload_size=20,
    )
    if function_file is None:
        st.session_state.pop("appmon_function_result", None)
    if function_file is not None:
        try:
            function_text = function_file.getvalue().decode("utf-8-sig")
            function_result = analyze_function_log(function_text)
        except (UnicodeDecodeError, ValueError) as exc:
            st.session_state.pop("appmon_function_result", None)
            st.error(f"Could not analyze function execution log: {exc}")
        else:
            st.session_state["appmon_function_result"] = function_result

    function_result = st.session_state.get("appmon_function_result")
    if function_result:
        st.caption(
            "This analyzes uploaded execution logs only; AppMon does not instrument or trace "
            "functions inside the monitored process."
        )
        metrics = st.columns(6)
        metrics[0].metric("Invocations", function_result["total_invocations"])
        metrics[1].metric("Successful", function_result["successful_executions"])
        metrics[2].metric("Failed / error", function_result["failed_executions"])
        metrics[3].metric(
            "Success rate", f"{function_result['execution_success_rate_percent']:.2f}%")
        metrics[4].metric(
            "Average time", f"{function_result['average_execution_time_ms']:.2f} ms")
        metrics[5].metric(
            "Maximum time", f"{function_result['maximum_execution_time_ms']:.2f} ms")

        st.markdown("#### Function activity over time")
        hourly = pd.DataFrame(function_result["hourly_invocations"])
        if not hourly.empty:
            hourly["hour_utc"] = pd.to_datetime(hourly["hour_utc"], utc=True)
            hourly_chart = alt.Chart(hourly).mark_bar(color="#4c78a8").encode(
                x=alt.X("hour_utc:T", title="Hour (UTC)"),
                y=alt.Y("invocations:Q", title="Function invocations"),
                tooltip=["hour_utc:T", "invocations:Q"],
            ).properties(height=240)
            st.altair_chart(hourly_chart, **STRETCH)
            st.dataframe(pd.DataFrame(function_result["hourly_invocations"]),
                         **STRETCH, hide_index=True)

        st.markdown("#### Execution status")
        status_data = pd.DataFrame([
            {"status": status, "executions": count}
            for status, count in function_result["status_counts"].items()
        ])
        status_chart = alt.Chart(status_data).mark_bar().encode(
            x=alt.X("status:N", title=None, sort=["success", "failed", "error"]),
            y=alt.Y("executions:Q", title="Executions"),
            color=alt.Color("status:N", scale=alt.Scale(
                domain=["success", "failed", "error"],
                range=["#54a24b", "#e45756", "#f58518"],
            ), legend=None),
            tooltip=["status:N", "executions:Q"],
        ).properties(height=220)
        st.altair_chart(status_chart, **STRETCH)

        st.markdown("#### Function performance")
        performance = pd.DataFrame(function_result["function_performance"])
        st.dataframe(performance, **STRETCH, hide_index=True)
        slow_col, frequent_col = st.columns(2)
        slow_col.markdown("##### Slowest functions (by average execution time)")
        slow_col.dataframe(pd.DataFrame(function_result["slowest_functions"]),
                           **STRETCH, hide_index=True)
        frequent_col.markdown("##### Most frequently executed")
        frequent_col.dataframe(
            pd.DataFrame(function_result["most_frequently_executed_functions"]),
            **STRETCH, hide_index=True)

        st.markdown("#### Error analysis")
        if function_result["failed_executions"]:
            error_type_col, error_function_col = st.columns(2)
            error_type_col.markdown("##### Common error types")
            if function_result["error_type_counts"]:
                error_type_col.dataframe(
                    pd.DataFrame(function_result["error_type_counts"]),
                    **STRETCH, hide_index=True)
            else:
                error_type_col.caption("No error-type details were provided.")
            error_function_col.markdown("##### Functions associated with failures")
            error_function_col.dataframe(
                pd.DataFrame(function_result["errors_by_function"]),
                **STRETCH, hide_index=True)
            if function_result["error_message_counts"]:
                st.markdown("##### Error messages (local display)")
                st.dataframe(pd.DataFrame(function_result["error_message_counts"]),
                             **STRETCH, hide_index=True)
            else:
                st.caption("Failed executions did not include error messages.")
        else:
            st.caption("No failed or errored function executions were recorded.")

        api_key = get_gemini_api_key()
        if not api_key:
            st.info("Set GEMINI_API_KEY to generate an AI analytics report.")
        if st.button("Generate AI function analytics report", disabled=not api_key,
                     key="function_report_button"):
            safe_aggregates = build_ai_report_summary(function_result)
            try:
                report, path = generate_analytics_report(
                    "Function execution analytics", safe_aggregates, api_key)
            except Exception as exc:
                st.error(f"AI report generation failed: {type(exc).__name__}: {exc}")
            else:
                st.markdown(report)
                st.download_button("Download function analytics report",
                                   data=path.read_bytes(), file_name=path.name,
                                   mime="text/markdown", key="download_function_report")

with st.expander("Previous reports"):
    reps = sorted((ROOT / "reports").glob("incident-*.pdf"), reverse=True)
    for p in reps[:10]:
        st.download_button(
            p.name, data=p.read_bytes(), file_name=p.name,
            mime="application/pdf", key=f"previous_report_{p.name}",
        )
    if not reps:
        st.caption("No reports yet.")
