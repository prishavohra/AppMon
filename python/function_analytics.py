"""Local analytics for uploaded function execution log CSV files."""
from __future__ import annotations

import csv
import datetime as dt
import io
import math
import re
from collections import Counter, defaultdict
from typing import Any


REQUIRED_COLUMNS = {
    "timestamp", "function_name", "parent_function", "execution_time_ms", "status",
}
OPTIONAL_COLUMNS = {"trace_id", "thread_id", "error_type", "error_message"}
VALID_STATUSES = {"success", "failed", "error"}
FUNCTION_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.$:<>\[\]-]{0,127}$")
ERROR_TYPE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,127}$")


def _column_map(headers: list[str]) -> dict[str, str]:
    cleaned = [header.strip().lower() if header else "" for header in headers]
    if any(not header for header in cleaned):
        raise ValueError("CSV contains an empty column name")
    duplicates = sorted({header for header in cleaned if cleaned.count(header) > 1})
    if duplicates:
        raise ValueError(f"CSV contains duplicate column names: {', '.join(duplicates)}")
    missing = REQUIRED_COLUMNS - set(cleaned)
    if missing:
        raise ValueError(
            "CSV is missing required function execution columns: "
            + ", ".join(sorted(missing))
        )
    return dict(zip(cleaned, headers))


def _timestamp(value: str) -> dt.datetime:
    text = value.strip()
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid ISO 8601 timestamp: {text!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _error_rate(failures: int, total: int) -> float:
    return round(100.0 * failures / total, 2) if total else 0.0


def analyze_function_log(text: str) -> dict[str, Any]:
    """Validate function invocation CSV and return privacy-conscious aggregates.

    All nonblank records are validated. Any malformed record rejects the upload
    with row-specific errors instead of quietly analyzing a partial dataset.
    """
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
        if not reader.fieldnames:
            raise ValueError("CSV must have a header row")
        columns = _column_map(reader.fieldnames)
        records: list[dict[str, Any]] = []
        errors: list[str] = []
        error_count = 0

        for row_number, row in enumerate(reader, start=2):
            if not row or not any(value and value.strip() for value in row.values()
                                  if isinstance(value, str)):
                continue
            row_errors: list[str] = []
            if None in row:
                row_errors.append("record has more values than the header")
            for name in REQUIRED_COLUMNS:
                if row.get(columns[name]) is None:
                    row_errors.append(f"missing value for {name}")

            timestamp = None
            try:
                timestamp = _timestamp(row.get(columns["timestamp"]) or "")
            except ValueError as exc:
                row_errors.append(str(exc))

            function_name = (row.get(columns["function_name"]) or "").strip()
            if not function_name:
                row_errors.append("function_name cannot be empty")

            execution_time: float | None = None
            try:
                execution_time = float(row.get(columns["execution_time_ms"]) or "")
                if not math.isfinite(execution_time) or execution_time < 0:
                    raise ValueError
            except ValueError:
                row_errors.append("execution_time_ms must be a finite, non-negative number")

            status = (row.get(columns["status"]) or "").strip().lower()
            if status not in VALID_STATUSES:
                row_errors.append(
                    "status must be one of: success, failed, error"
                )

            if row_errors:
                error_count += len(row_errors)
                if len(errors) < 50:
                    errors.append(f"CSV row {row_number}: " + "; ".join(row_errors))
                continue

            records.append({
                "timestamp": timestamp,
                "function_name": function_name,
                "parent_function": (row.get(columns["parent_function"]) or "").strip(),
                "execution_time_ms": execution_time,
                "status": status,
                "error_type": ((row.get(columns["error_type"]) or "").strip()
                               if "error_type" in columns else ""),
                "error_message": ((row.get(columns["error_message"]) or "").strip()
                                  if "error_message" in columns else ""),
            })
    except csv.Error as exc:
        raise ValueError(f"CSV could not be parsed: {exc}") from exc

    if error_count:
        suffix = (f"\nAdditional validation errors not shown: {error_count - len(errors)}"
                  if error_count > len(errors) else "")
        raise ValueError(
            f"Found {error_count} validation problem(s):\n"
            + "\n".join(errors) + suffix
        )
    if not records:
        raise ValueError("CSV contains no function execution records")

    function_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    hours: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    error_types: Counter[str] = Counter()
    error_messages: Counter[str] = Counter()
    errors_by_function: Counter[str] = Counter()
    successful = 0
    execution_times: list[float] = []

    for record in records:
        function_rows[record["function_name"]].append(record)
        hours[record["timestamp"].strftime("%Y-%m-%d %H:00 UTC")] += 1
        statuses[record["status"]] += 1
        execution_times.append(record["execution_time_ms"])
        if record["status"] == "success":
            successful += 1
            continue
        errors_by_function[record["function_name"]] += 1
        error_types[record["error_type"] or "unspecified"] += 1
        if record["error_message"]:
            error_messages[record["error_message"]] += 1

    performance = []
    for name, calls in function_rows.items():
        durations = [call["execution_time_ms"] for call in calls]
        failures = sum(call["status"] != "success" for call in calls)
        performance.append({
            "function_name": name,
            "invocation_count": len(calls),
            "average_execution_time_ms": round(sum(durations) / len(durations), 3),
            "maximum_execution_time_ms": round(max(durations), 3),
            "minimum_execution_time_ms": round(min(durations), 3),
            "failure_count": failures,
            "failure_rate_percent": _error_rate(failures, len(calls)),
        })

    performance.sort(key=lambda row: row["function_name"].casefold())
    slowest = sorted(performance, key=lambda row: (
        -row["average_execution_time_ms"], -row["maximum_execution_time_ms"],
        row["function_name"].casefold(),
    ))[:10]
    frequent = sorted(performance, key=lambda row: (
        -row["invocation_count"], row["function_name"].casefold(),
    ))[:10]
    overall_average = sum(execution_times) / len(execution_times)
    failures = len(records) - successful

    return {
        "total_invocations": len(records),
        "successful_executions": successful,
        "failed_executions": failures,
        "execution_success_rate_percent": _error_rate(successful, len(records)),
        "average_execution_time_ms": round(overall_average, 3),
        "maximum_execution_time_ms": round(max(execution_times), 3),
        "hourly_invocations": [
            {"hour_utc": hour, "invocations": count}
            for hour, count in sorted(hours.items())
        ],
        "status_counts": {status: statuses[status] for status in sorted(VALID_STATUSES)},
        "function_performance": performance,
        "slowest_functions": slowest,
        "most_frequently_executed_functions": frequent,
        "error_type_counts": [
            {"error_type": name, "count": count}
            for name, count in error_types.most_common()
        ],
        "errors_by_function": [
            {"function_name": name, "failure_count": count}
            for name, count in errors_by_function.most_common()
        ],
        "error_message_counts": [
            {"error_message": message, "count": count}
            for message, count in error_messages.most_common(20)
        ],
    }


def build_ai_report_summary(analytics: dict[str, Any]) -> dict[str, Any]:
    """Select aggregate-only report data and exclude high-risk identifiers/messages."""
    def safe_label(value: str, pattern: re.Pattern[str]) -> str:
        return value if pattern.fullmatch(value) else "[redacted label]"

    selected_performance = sorted(
        analytics["function_performance"],
        key=lambda row: (
            -row["failure_rate_percent"], -row["failure_count"],
            -row["invocation_count"], row["function_name"].casefold(),
        ),
    )[:50]
    function_rows = []
    for row in selected_performance:
        function_rows.append({
            **row,
            "function_name": safe_label(row["function_name"], FUNCTION_NAME_RE),
        })

    slowest = [
        {**row, "function_name": safe_label(row["function_name"], FUNCTION_NAME_RE)}
        for row in analytics["slowest_functions"]
    ]
    frequent = [
        {**row, "function_name": safe_label(row["function_name"], FUNCTION_NAME_RE)}
        for row in analytics["most_frequently_executed_functions"]
    ]
    errors_by_function = [
        {**row, "function_name": safe_label(row["function_name"], FUNCTION_NAME_RE)}
        for row in analytics["errors_by_function"]
    ]
    error_types = [
        {"error_type": safe_label(row["error_type"], ERROR_TYPE_RE), "count": row["count"]}
        for row in analytics["error_type_counts"]
    ]
    return {
        "total_invocations": analytics["total_invocations"],
        "successful_executions": analytics["successful_executions"],
        "failed_executions": analytics["failed_executions"],
        "execution_success_rate_percent": analytics["execution_success_rate_percent"],
        "average_execution_time_ms": analytics["average_execution_time_ms"],
        "maximum_execution_time_ms": analytics["maximum_execution_time_ms"],
        "hourly_invocations": analytics["hourly_invocations"],
        "status_counts": analytics["status_counts"],
        "function_count": len(analytics["function_performance"]),
        "function_performance": function_rows,
        "function_performance_truncated": (
            len(function_rows) < len(analytics["function_performance"])
        ),
        "slowest_functions": slowest,
        "most_frequently_executed_functions": frequent,
        "error_type_counts": error_types,
        "errors_by_function": errors_by_function,
    }
