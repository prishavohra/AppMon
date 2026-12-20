# Mini-project requirements checklist

Status reflects the current implementation, not a claim that every brief item is complete.

## 1. C telemetry library and investigation

- [x] Export a reusable C library and load it from Python with `ctypes`.
- [x] Attach to a running PID or launch a child process.
- [x] Collect timestamped process metrics and detect memory/CPU anomalies.
- [x] Pass anomaly and process-log evidence to Gemini tools for investigation.
- [x] Analyze uploaded function-invocation CSV logs for invocation counts, success rates, hourly activity, per-function latency/failure rates, and error summaries. This is separate from process stdout/stderr inspection and does not instrument the target.
- [x] Expose a C call-stack capture API for the calling thread. It returns instruction addresses only, not symbolized frames or a remote process's stack.
- [ ] **Partial:** Explicitly register and unregister application allocations through the C ABI and report live/peak bytes. This is opt-in bookkeeping, not malloc/free interception, and cannot identify local variables or allocations the caller does not register.
- [x] Document the public API so an integrating program can call the library without adopting AppMon's dashboard/business logic.

## 2. Metrics and reports

- [x] Show live, timestamped charts and anomaly details for the monitored process.
- [x] Include process RSS, virtual memory, CPU, threads, and handles where available.
- [x] Generate AI-assisted incident reports in PDF and Markdown.
- [x] Show machine-wide CPU and memory telemetry using read-only psutil sampling.
- [x] Generate optional AI analytics reports from aggregate-only function execution data; incident reports remain separate.

## 3. DevSecOps agent

- [x] Use Gemini function calls for log inspection, security audit, remediation, and incident reporting.
- [x] Restrict agent tools to registered monitored PIDs.
- [x] Offer sandbox remediation and an explicit live mode.
- [x] Include automated tests, Bandit, dependency auditing, and CI checks.

## Follow-up work to meet the full brief

1. Rebuild and validate the native SDK on Windows and Linux so the new stack/allocation exports are available in the DLL/shared library.
2. If line-numbered/symbolized stacks are required, add an opt-in symbol-resolution layer; the portable ABI currently returns addresses only.
3. Allocation visibility requires the embedding application to call the explicit registration APIs at allocation/free sites; automatic interception is intentionally not enabled.
