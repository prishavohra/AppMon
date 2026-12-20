import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
import analytics_report
import function_analytics
import network_metrics
import tools as tools_mod


FUNCTION_CSV = (
    "timestamp,function_name,parent_function,execution_time_ms,status,"
    "trace_id,thread_id,error_type,error_message\n"
    "2026-12-18T10:00:00Z,login,request,10,success,trace-a,thread-a,,\n"
    "2026-12-18T10:10:00Z,fetch_user,login,100,error,trace-a,thread-a,"
    "TimeoutError,request timed out for user@example.com token=secretvalue "
    "customer_id=abc123\n"
    "2026-12-18T11:00:00Z,login,request,30,failed,trace-b,thread-b,"
    "DatabaseError,connection pool exhausted\n"
    "2026-12-18T11:20:00Z,fetch_user,login,300,success,trace-c,thread-c,,\n"
    "2026-12-18T11:30:00Z,root_task,,20,success,trace-d,thread-d,,\n"
)


def test_valid_function_execution_csv_aggregates_all_required_metrics():
    result = function_analytics.analyze_function_log(FUNCTION_CSV)

    assert result["total_invocations"] == 5
    assert result["successful_executions"] == 3
    assert result["failed_executions"] == 2
    assert result["execution_success_rate_percent"] == 60.0
    assert result["average_execution_time_ms"] == 92.0
    assert result["maximum_execution_time_ms"] == 300.0
    assert result["status_counts"] == {"error": 1, "failed": 1, "success": 3}
    assert [row["invocations"] for row in result["hourly_invocations"]] == [2, 3]
    assert result["slowest_functions"][0]["function_name"] == "fetch_user"
    assert result["most_frequently_executed_functions"][0]["function_name"] == "fetch_user"


def test_function_performance_failure_and_error_aggregations():
    result = function_analytics.analyze_function_log(FUNCTION_CSV)
    functions = {row["function_name"]: row for row in result["function_performance"]}
    assert functions["fetch_user"] == {
        "function_name": "fetch_user",
        "invocation_count": 2,
        "average_execution_time_ms": 200.0,
        "maximum_execution_time_ms": 300.0,
        "minimum_execution_time_ms": 100.0,
        "failure_count": 1,
        "failure_rate_percent": 50.0,
    }
    assert result["error_type_counts"] == [
        {"error_type": "TimeoutError", "count": 1},
        {"error_type": "DatabaseError", "count": 1},
    ]
    assert result["errors_by_function"] == [
        {"function_name": "fetch_user", "failure_count": 1},
        {"function_name": "login", "failure_count": 1},
    ]
    assert result["error_message_counts"][0]["error_message"].startswith(
        "request timed out")


def test_optional_columns_can_be_absent_and_parent_can_be_empty():
    csv_text = (
        "timestamp,function_name,parent_function,execution_time_ms,status\n"
        "2026-12-18T10:00:00Z,main,,1.5,success\n"
    )
    result = function_analytics.analyze_function_log(csv_text)
    assert result["total_invocations"] == 1
    assert result["error_type_counts"] == []
    assert result["error_message_counts"] == []


@pytest.mark.parametrize(
    ("csv_text", "expected"),
    [
        ("timestamp,function_name,status\n", "missing required"),
        (
            "timestamp,function_name,parent_function,execution_time_ms,status\n"
            "not-a-time,f,root,1,success\n",
            "row 2: invalid ISO 8601 timestamp",
        ),
        (
            "timestamp,function_name,parent_function,execution_time_ms,status\n"
            "2026-12-18T10:00:00Z,f,root,-1,success\n",
            "row 2: execution_time_ms must be a finite",
        ),
        (
            "timestamp,function_name,parent_function,execution_time_ms,status\n"
            "2026-12-18T10:00:00Z,f,root,1,queued\n",
            "row 2: status must be one of",
        ),
        (
            "timestamp,function_name,parent_function,execution_time_ms,status\n"
            "2026-12-18T10:00:00Z,f,root,nan,success\n",
            "row 2: execution_time_ms must be a finite",
        ),
        (
            "timestamp,function_name,parent_function,execution_time_ms,status\n"
            "2026-12-18T10:00:00Z,f,root,1,success,unexpected\n",
            "row 2: record has more values",
        ),
    ],
)
def test_function_csv_validation_errors_identify_problem(csv_text, expected):
    with pytest.raises(ValueError, match=expected):
        function_analytics.analyze_function_log(csv_text)


def test_empty_function_dataset_is_rejected():
    csv_text = "timestamp,function_name,parent_function,execution_time_ms,status\n"
    with pytest.raises(ValueError, match="no function execution records"):
        function_analytics.analyze_function_log(csv_text)


def test_ai_summary_excludes_trace_and_thread_ids_and_redacts_messages():
    analytics = function_analytics.analyze_function_log(FUNCTION_CSV)
    summary = function_analytics.build_ai_report_summary(analytics)
    serialized = str(summary)

    assert "trace-a" not in serialized
    assert "thread-a" not in serialized
    assert "user@example.com" not in serialized
    assert "secretvalue" not in serialized
    assert "customer_id=abc123" not in serialized
    assert "request timed out" not in serialized
    assert summary["function_performance"][0]["function_name"] == "fetch_user"


def test_call_sample_file_uses_function_execution_schema():
    sample_path = Path(__file__).resolve().parent.parent / "data" / "sample_function_execution.csv"
    result = function_analytics.analyze_function_log(sample_path.read_text(encoding="utf-8"))
    assert result["total_invocations"] == 11
    assert result["failed_executions"] == 2


def test_machine_sampler_returns_cpu_and_memory_telemetry_only():
    sampler = network_metrics.SystemMetricsSampler()
    first = sampler.sample()
    second = sampler.sample()
    assert 0 <= first["cpu_percent"] <= 100
    assert first["memory_total_mb"] > 0
    assert 0 <= second["memory_percent"] <= 100
    assert "timestamp" in second
    assert "interfaces" not in second


def test_ai_report_sends_function_aggregate_summary_and_writes_report(tmp_path, monkeypatch):
    seen = {}

    class FakeModels:
        def generate_content(self, **kwargs):
            seen.update(kwargs)
            return SimpleNamespace(text="## Findings\nMetrics show measured results.")

    monkeypatch.setattr(analytics_report.genai, "Client",
                        lambda **kwargs: SimpleNamespace(models=FakeModels()))
    analytics = function_analytics.analyze_function_log(FUNCTION_CSV)
    summary = function_analytics.build_ai_report_summary(analytics)
    report, path = analytics_report.generate_analytics_report(
        "Function execution analytics", summary, "test-key", tmp_path)

    assert report.startswith("## Findings")
    assert path.read_text(encoding="utf-8").endswith(report + "\n")
    prompt = seen["contents"]
    assert "failure rates" in prompt
    assert '"total_invocations": 5' in prompt
    assert "trace-a" not in prompt
    assert "user@example.com" not in prompt
    assert "request timed out" not in prompt


def test_toolbox_dispatch_remains_limited_to_incident_tools(tmp_path):
    toolbox = tools_mod.ToolBox(mode="sandbox", reports_dir=tmp_path / "r",
                                logs_dir=tmp_path / "l")
    assert {schema["name"] for schema in toolbox.schemas()} == {
        "inspect_process_logs", "run_devsecops_audit", "remediate_process",
        "generate_incident_report",
    }
