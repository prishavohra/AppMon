# AppMon DevSecOps

AppMon is an application-monitoring and AI-assisted DevSecOps project. It combines a C telemetry SDK with a Python/Streamlit dashboard, rolling-window anomaly detection, bounded investigation and remediation tools, and Function Call Analytics for uploaded execution-log CSV files.

> **IMPORTANT: PLEASE READ THE README BEFORE USING APPMON**
>
> This guide explains the project, prerequisites, setup, configuration, and limitations. To run AppMon locally, start by cloning the GitHub repository and follow the steps below in order. Do not start from an extracted package or skip dependency installation, SDK build, or configuration; doing so may prevent the dashboard or some features from working.

## Architecture

![AppMon System Architecture](docs/AppMon_Architecture_Diagram.png)

The target process is sampled by the C SDK. Python accesses the SDK through `ctypes`; the dashboard shows live metrics, while the incident coordinator can pass anomalies to the AI agent. Function Call Analytics is a separate workflow that analyzes uploaded CSV data and does not instrument the target process.

For a detailed project explanation, see the [AppMon explanation PDF](docs/AppMon.pdf).

## Live Application

**Deployment URL:** [ADD LIVE DEPLOYED APPLICATION LINK HERE]

[Open AppMon Live Application](ADD_LIVE_DEPLOYED_APPLICATION_LINK_HERE)

Replace the placeholders when a deployment URL is available. You may be able to access the hosted application without local setup, but available features depend on its credentials, configuration, and hosting environment.

## Deployment options

AppMon can be used in either of these deployment models:

### Option 1: Streamlit Community Cloud

- Users access the dashboard online.
- Function Call Analytics works with uploaded CSV files.
- Gemini-powered analysis and report generation can work when a Gemini key is configured in Streamlit Cloud secrets.
- Live Monitoring can monitor processes running inside the cloud environment.
- It cannot attach to or monitor processes running on users' personal computers.

### Option 2: Run AppMon locally on Windows

- Users launch AppMon on their own computers.
- The Windows C monitoring DLL can attach to local processes.
- Live CPU, memory, and process monitoring runs locally.
- Function Call Analytics and Gemini features remain available when configured.

## Contents

1. [Deployment options](#deployment-options)
2. [Step 1: Clone the project from GitHub](#step-1-clone-the-project-from-github)
3. [Step 2: Check requirements and understand the project](#step-2-check-requirements-and-understand-the-project)
4. [Step 3: Set up Python](#step-3-set-up-python)
5. [Step 4: Configure Gemini](#step-4-configure-gemini)
6. [Step 5: Build the C SDK](#step-5-build-the-c-sdk)
   - [Streamlit Community Cloud deployment](#streamlit-community-cloud-deployment)
7. [Step 6: Verify the build and run tests](#step-6-verify-the-build-and-run-tests)
8. [Step 7: Launch the dashboard](#step-7-launch-the-dashboard)
9. [Step 8: Monitor a process](#step-8-monitor-a-process)
10. [Step 9: Analyze function execution logs](#step-9-analyze-function-execution-logs)
11. [Step 10: Use the C SDK from another application](#step-10-use-the-c-sdk-from-another-application)
12. [Step 11: Understand the AI agent and remediation](#step-11-understand-the-ai-agent-and-remediation)
13. [Step 12: Find reports and generated files](#step-12-find-reports-and-generated-files)
14. [Step 13: Review CI, project files, and contribute](#step-13-review-ci-project-files-and-contribute)
15. [Step 14: Troubleshoot and understand limitations](#step-14-troubleshoot-and-understand-limitations)

## Step 1: Clone the project from GitHub

Install Git if it is not already available, then open a terminal in the folder where you want the project to live. Clone the GitHub repository:

```bash
git clone https://github.com/OWNER/REPOSITORY.git
cd REPOSITORY
```

Replace `OWNER` and `REPOSITORY` with the actual GitHub organization/user and repository name before running the commands. The repository URL is not available in this checkout, so do not guess it. If the project owner supplies a different clone URL, use that URL.

All commands in the remaining steps should be run from this cloned repository's root folder. Confirm you are in the right folder:

```bash
git status
```

You should see project files such as `Makefile`, `requirements.txt`, `python/dashboard.py`, and `sdk/include/appmon.h`.

## Step 2: Check requirements and understand the project

### What AppMon does

Application monitoring helps developers see how a process behaves while it runs, so they can investigate unusual memory or CPU usage instead of relying only on a later crash or user report.

AppMon can attach to a process or launch a demo target. Its C SDK collects process-level measurements such as resident and virtual memory, CPU use, thread count, and (where available) handle count. A rolling-window detector looks for memory spikes, sustained memory growth, and CPU spikes. The Python bridge polls the SDK, and the dashboard displays measurements and anomalies.

The AI agent can investigate a detected anomaly using a limited set of locally validated tools. Separately, **Function Call Analytics** analyzes function execution records provided by the user as a CSV file. It does not instrument the monitored process.

### Technology stack

| Technology | Role |
|---|---|
| C | Process telemetry SDK, rolling-window anomaly detection, and example target programs |
| Python | Dashboard, SDK bridge, agent, investigation tools, and uploaded-data analytics |
| `ctypes` | Calls the compiled C SDK from Python and checks C/Python structure sizes |
| Streamlit | Local web dashboard |
| Google Gemini (`google-genai`) | Optional agent tool use and user-triggered analytics reports |
| `psutil` | Read-only machine-wide CPU and memory measurements shown in Live Monitoring |
| pandas / Altair | Dashboard tables and charts |
| ReportLab | PDF incident reports |
| GNU Make | Builds the C SDK, example app, and demo target |
| pytest | Python unit and integration tests |
| cppcheck | C static analysis |
| Bandit | Python security linting in CI |
| pip-audit | Dependency vulnerability checks in CI |
| GitHub Actions | Builds, analyzes, tests, and uploads CI artifacts |

### Requirements for this GitHub clone

- Linux or Windows. macOS is not listed as a supported build target.
- Python 3.10 or later.
- GNU Make 3.82 or later.
- A C compiler compatible with the GCC-style flags in the Makefile.
- Python packages from `requirements.txt`; development and test tools are in `requirements-dev.txt`.
- A Gemini API key for the dashboard's Start control and Gemini-backed reports.
- `cppcheck` and `readelf` (from binutils) are useful optional tools; CI installs them for C analysis.

Runtime packages are `google-genai`, `python-dotenv`, `reportlab`, `streamlit`, `pandas`, `altair`, `httpx`, and `psutil`. The development requirements add `pytest`, `bandit`, and `pip-audit`.

## Step 3: Set up Python

Create a virtual environment and install the development requirements from the root of the repository you cloned in Step 1.

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

If PowerShell cannot find `py`, install Python 3.10 or later and use `python -m venv .venv` instead. If activation is restricted by your organization's policy, do not change that policy; run the environment's executable directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

### Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

Use `requirements.txt` instead of `requirements-dev.txt` if you only need to run the application and do not need test/security tools. Leave the environment with:

```text
deactivate
```

## Step 4: Configure Gemini

Gemini features need a valid API key and network access. Create a key at [Google AI Studio](https://aistudio.google.com/app/apikey).

From the root of the cloned repository, run the command for your terminal below. It creates a ready-to-use `.env` template; you do not need to create or type the file yourself.

**Windows PowerShell:**

```powershell
@'
GEMINI_API_KEY=PASTE_YOUR_GEMINI_API_KEY_HERE
APPMON_MODEL=gemini-3.5-flash-lite
APPMON_REMEDIATION=sandbox
'@ | Set-Content -LiteralPath .env -Encoding ascii
```

**Linux/macOS shell:**

```bash
cat > .env <<'EOF'
GEMINI_API_KEY=PASTE_YOUR_GEMINI_API_KEY_HERE
APPMON_MODEL=gemini-3.5-flash-lite
APPMON_REMEDIATION=sandbox
EOF
```

Then open `.env` in a text editor and replace `PASTE_YOUR_GEMINI_API_KEY_HERE` with your actual key. Do not include quotation marks unless they are part of the key. Save the file before starting AppMon. The dashboard does not display a key-entry field.

`.env` is excluded by `.gitignore`. Never commit, upload, publish, or include your actual key in a shared package. If a key is exposed, revoke it and create a replacement.

### Environment variables used by the project

| Variable | Behavior |
|---|---|
| `GEMINI_API_KEY` | Read from the process environment first, then Streamlit secrets. The dashboard's Start button is disabled if the key is empty. The headless agent uses a scripted policy when no key is configured; optional Gemini analytics reports require a key. |
| `APPMON_MODEL` | Gemini model name; defaults to `gemini-3.5-flash-lite`. |
| `APPMON_REMEDIATION` | `ToolBox` fallback mode when a caller does not specify a mode; defaults to `sandbox`. The dashboard exposes an explicit mode selector, and the headless demo's `--mode` defaults to `live`. |
| `APPMON_LIB` | Optional path to the C library. If unset, the bridge looks for `build/appmon.dll` on Windows or `build/libappmon.so` on Linux. |
| `APPMON_REPORTS` | Optional output directory used by the end-to-end test for incident reports. |

## Step 5: Build the C SDK

The Python bridge loads the native library at runtime. From the project root, build the SDK and its example programs:

```bash
make all
```

The build produces:

- `build/libappmon.so` on Linux or `build/appmon.dll` on Windows.
- `build/example_app` and `build/leaky_target` on Linux; corresponding `.exe` files on Windows.

The `build/` directory is generated and is not included in source control. On Windows, use GNU Make and a C compiler setup that supports the flags in `Makefile`.

To build only the shared library, run `make lib`. To remove generated build outputs, run `make clean`.

### Streamlit Community Cloud deployment

The root-level `packages.txt` installs Ubuntu's `build-essential` toolchain, including the C compiler and GNU Make. When Live Monitoring first initializes the native bridge on Linux, AppMon runs the existing `make all` target if either required output is missing, then verifies both outputs. Existing outputs are reused rather than rebuilt on Streamlit reruns. The Linux demo target is also ensured before it is launched. Expected paths are `build/libappmon.so` and `build/leaky_target`; a configured `APPMON_LIB` still selects the shared library to load.

Set `GEMINI_API_KEY` in the app's Streamlit Cloud **Settings → Secrets** using TOML syntax, for example `GEMINI_API_KEY = "your-key"`. Never commit the key. Cloud monitoring runs inside the Streamlit Cloud instance: it can only monitor processes available in that cloud environment, not processes running on your personal computer. Cloud deployment must still be tested in Streamlit Community Cloud; local and CI checks do not prove a successful hosted deployment.

## Step 6: Verify the build and run tests

Run these commands from the project root with the virtual environment active.

### Run the C SDK smoke test

```bash
make test
```

This runs the example app against itself, injects a bounded memory leak, and checks that the SDK reports an anomaly.

### Run Python tests

```bash
python -m pytest tests -q
```

The test files cover:

- `tests/test_bridge.py`: C/Python ABI sizes, sampling, snapshots, invalid PIDs, leak detection, and optional stack/allocation APIs when those exports exist in the built library.
- `tests/test_agent.py`: agent tool flow and PID restrictions using a fake Gemini client.
- `tests/test_analytics.py`: function CSV validation and aggregation, machine CPU/memory telemetry, aggregate-only reports, and tool registration.
- `tests/test_dashboard.py`: dashboard rendering and API-key-dependent UI behavior.
- `tests/e2e_agent_test.py`: an end-to-end demo target, anomaly detection, remediation, and report creation.

The end-to-end test is a separate script and runs in **live mode against its own demo process**. It uses real Gemini only when `GEMINI_API_KEY` is set; otherwise, it reports and uses the scripted policy. Run it explicitly when you are ready:

```bash
python tests/e2e_agent_test.py
```

### Run static and dependency checks

```bash
make analyze
bandit -r python -ll
pip-audit -r requirements.txt
```

`make analyze` requires `cppcheck`. CI installs `cppcheck` and `binutils` before running the build and analysis stages.

### Optional: run a headless sandbox demo

After building the SDK, exercise the agent workflow without applying real remediation:

```bash
python python/agent.py demo --mode sandbox --mock --timeout 120
```

The demo still launches and monitors its synthetic target. `--mock` selects the scripted policy; `--mode sandbox` makes remediation actions simulated.

## Step 7: Launch the dashboard

1. Open a terminal in the project root.
2. Activate the virtual environment created in Step 3 (or use its Python executable directly).
3. Confirm that the `.env` file from Step 4 exists.
4. Confirm that the C SDK from Step 5 is built. The dashboard can render without the library, but Live Monitoring cannot attach to or launch a target until the shared library can be loaded.
5. Run:

```bash
python -m streamlit run python/dashboard.py
```

On Windows PowerShell, if the virtual environment is not activated, use:

```powershell
.\.venv\Scripts\python.exe -m streamlit run .\python\dashboard.py
```

Streamlit prints a local URL, normally `http://localhost:8501`; open it in a browser. Keep the terminal open while using the app. Press `Ctrl+C` in that terminal to stop it.

Cloning the repository and running Streamlit alone may not be enough: install the Python packages, build the C SDK for source-based process monitoring, and configure the API key before relying on the dashboard's full feature set. If startup fails, check the terminal output and [Step 14: Troubleshoot and understand limitations](#step-14-troubleshoot-and-understand-limitations).

## Step 8: Monitor a process

The dashboard currently has two tabs: **Live monitoring** and **Function Call Analytics**. Use the sidebar to select a target:

- **Launch leaky demo target** starts AppMon's synthetic workload.
- **Attach to PID** monitors a PID you provide. The process must exist, and operating-system permissions may restrict what can be read.

Choose **sandbox** or **live** remediation mode, set the polling interval, and press **Start**. The dashboard's Start button is disabled until a Gemini API key is configured. Press **Stop** to stop monitoring and clean up AppMon-launched targets.

### Understand process and machine telemetry

Process charts show resident memory (RSS) and CPU use. The metrics include PID, RSS, CPU, threads, and handles where available. The C SDK timestamps samples and reports:

| Anomaly | Meaning |
|---|---|
| `memory_spike` | RSS rises sharply compared with the rolling baseline. |
| `memory_growth` | RSS grows over consecutive samples, consistent with sustained growth. |
| `cpu_spike` | CPU use is unusually high relative to the rolling baseline and configured floor. |

The live tab also displays **machine-wide CPU and memory** measurements from `psutil`. These describe the whole machine, not just the selected process.

The demo is intentionally bounded. It waits about six seconds, then allocates approximately 12 MB every 0.5 seconds until it reaches its configured cap. After a successful live restart, the replacement demo process receives `APPMON_RESTARTED=1` and runs with the leak disabled. On Windows the dashboard launches a Python demo target; on Linux it launches the built C target.

### Windows Security

Reading CPU or memory statistics through operating-system interfaces does not, by itself, require disabling antivirus protection. Windows Security or an organization's endpoint-security policy may separately block or quarantine an unsigned native DLL or executable.

If a project file is blocked:

1. Open **Windows Security → Virus & threat protection → Protection history** and identify the exact file and reason.
2. Verify that the project and file came from the expected, trusted source. Do not blindly restore a quarantined file.
3. If the file is confirmed legitimate, follow your organization's security policy or ask an administrator to approve the narrowest appropriate exception.
4. If the component remains blocked, stop and ask the project distributor or administrator for help. AppMon may not work correctly while a required native component is unavailable.

Do not disable virus protection or create broad exclusions as a workaround. Diagnose the specific blocked file and follow the device's security policy.

## Step 9: Analyze function execution logs

Function Call Analytics processes **software function execution logs that you upload as CSV**. It does not instrument an application or automatically trace functions in an attached PID. The C stack-capture and allocation-registration APIs in Step 10 are separate and do not provide automatic function tracing.

Upload a UTF-8 CSV with one function invocation per row. Required columns:

| Column | Meaning |
|---|---|
| `timestamp` | ISO 8601 time of invocation. A timestamp without a time zone is treated as UTC. |
| `function_name` | Name of the executed function; it cannot be empty. |
| `parent_function` | Calling function, or blank for a root-level invocation. |
| `execution_time_ms` | Finite, non-negative execution duration in milliseconds. |
| `status` | `success`, `failed`, or `error`, ignoring case and surrounding whitespace. |

Optional columns are `trace_id`, `thread_id`, `error_type`, and `error_message`. They may be omitted. Empty lines are ignored, but invalid records are not silently discarded: the upload is rejected with row-specific validation details. A header-only CSV is treated as an empty dataset.

The dashboard reports invocation totals, successful and unsuccessful counts, success rate, average and maximum execution time, hourly activity (UTC), status distribution, and per-function invocation, duration, and failure statistics. It also lists the slowest and most frequently called functions and available error information. Success rate is successful invocations divided by all valid invocations.

Try [`data/sample_function_execution.csv`](./data/sample_function_execution.csv), a synthetic example. Add one function execution per row and use the exact required headers when preparing your own file.

The optional **Generate AI function analytics report** button requires `GEMINI_API_KEY`. Gemini receives aggregate statistics and sanitized function/error-type labels. Raw CSV rows, error messages, trace IDs, and thread IDs are excluded. The report should be based on the uploaded measurements; it is saved as Markdown in `reports/`.

## Step 10: Use the C SDK from another application

The public C API is declared in [`sdk/include/appmon.h`](./sdk/include/appmon.h). A consumer can link against the SDK without using the dashboard:

| API | Purpose |
|---|---|
| `appmon_config_defaults` | Fill a configuration structure with defaults. |
| `init_monitor` | Create a monitor handle. Pass `NULL` to use defaults. |
| `attach_pid` | Attach to an existing process. |
| `launch_process` | Launch a child process and monitor it. |
| `appmon_get_pid` | Read the currently monitored PID. |
| `collect_metrics` | Collect one timestamped process sample. |
| `get_anomalies` | Retrieve queued anomaly records. |
| `export_json_snapshot` | Write the current monitor snapshot into a caller-provided buffer. |
| `stop_monitor` | Release the handle; its `kill_child` argument controls whether an SDK-launched child is terminated. |

Minimal attach-and-sample example:

```c
#include "appmon.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: monitor PID\n");
        return 2;
    }

    appmon_monitor_t *monitor = init_monitor(NULL);
    if (!monitor) {
        fprintf(stderr, "could not initialize AppMon\n");
        return 1;
    }

    int pid = atoi(argv[1]);
    int rc = attach_pid(monitor, pid);
    if (rc != APPMON_OK) {
        fprintf(stderr, "attach failed: %s\n", appmon_strerror(rc));
        stop_monitor(monitor, 0);
        return 1;
    }

    appmon_metrics_t sample;
    rc = collect_metrics(monitor, &sample);
    if (rc == APPMON_OK) {
        printf("pid=%d rss=%.1f MB cpu=%.1f%%\n",
               sample.pid, sample.rss_mb, sample.cpu_percent);
    } else {
        fprintf(stderr, "sample failed: %s\n", appmon_strerror(rc));
    }

    stop_monitor(monitor, 0);
    return rc == APPMON_OK ? 0 : 1;
}
```

The example consumer supports these modes:

```bash
./build/example_app --self --samples 40
./build/example_app --pid 1234
./build/example_app --launch -- sleep 30
```

On Windows, use the corresponding `.exe` path and Windows command-line syntax. For a GCC-compatible toolchain on Linux, a typical link command is:

```bash
cc app.c -Isdk/include -Lbuild -lappmon -Wl,-rpath,'$ORIGIN' -o app
```

The library exports additional opt-in APIs:

- `appmon_capture_call_stack` returns instruction addresses for the **calling thread**. It does not inspect a remote process's stack or resolve addresses to function names.
- `appmon_track_allocation`, `appmon_untrack_allocation`, and `appmon_get_allocation_stats` let an embedding program register allocations itself and query live/peak totals. This is bookkeeping only: it does not hook `malloc`/`free`, track local variables, or discover unregistered allocations.

## Step 11: Understand the AI agent and remediation

When the C SDK reports an anomaly, the incident coordinator starts an investigation using one of four tools:

1. `inspect_process_logs` — inspect available recent output and process information.
2. `run_devsecops_audit` — run implemented read-only checks, including permissions and selected process exposure details.
3. `remediate_process` — request `throttle`, `restart`, or `isolate`.
4. `generate_incident_report` — write the incident summary and evidence trail.

Tool arguments are validated locally, and tools only accept PIDs registered as monitored targets. PID 1 and the agent's own PID are protected. The agent is not given unrestricted operating-system command execution.

**Sandbox** records what a remediation would do without changing the process. **Live** mode performs the selected supported action:

- `throttle` lowers process priority.
- `restart` terminates and relaunches a target only when AppMon has a launch command for it. Attaching to an arbitrary PID does not provide a relaunch command.
- `isolate` suspends the process with `SIGSTOP` on supported non-Windows platforms; this action is not supported on Windows.

Live remediation changes a real process. Use it only with a process you own and understand. A restart is not a general rollback mechanism; the demo recognizes `APPMON_RESTARTED=1` to simulate its leak being fixed.

The detailed process security audit relies on Linux `/proc` interfaces. On Windows, process monitoring and selected remediation paths are implemented, but the `/proc`-based audit is not available in the same way.

## Step 12: Find reports and generated files

| Output | Location and format |
|---|---|
| Incident reports | `reports/incident-*.md` and `reports/incident-*.pdf`; the dashboard shows the latest report and offers its PDF for download. |
| Function analytics reports | `reports/analytics-*.md`; generated only when a user requests an AI report. |
| Launched target logs | `logs/`; used by investigation tools when output was captured. |

Function analytics reports use aggregate statistics and sanitized labels rather than raw uploaded rows, error messages, or trace/thread identifiers. Incident reports include the anomaly, telemetry snapshot, tool-call evidence, and remediation results. Keep secrets out of reports and shared project files.

## Step 13: Review CI, project files, and contribute

### Understand the CI/CD workflow

The workflow in `.github/workflows/devsecops.yml` runs on pushes to `main` and pull requests. It uses Ubuntu and Python 3.12 and performs these steps:

1. Install Python dependencies and C analysis tools.
2. Build the SDK, example app, and demo target with `make all`.
3. Run C static analysis with cppcheck.
4. Run Bandit and `pip-audit`.
5. Run the SDK smoke test and Python tests.
6. Run the end-to-end demo and upload incident-report artifacts.

The workflow reads the `GEMINI_API_KEY` GitHub Actions secret for the end-to-end step. On forked pull requests where secrets are unavailable, the test falls back to the scripted policy. Do not put secrets directly in workflow files.

### Find the important project files

```text
.
├── .github/workflows/devsecops.yml  GitHub Actions build and checks
├── data/
│   └── sample_function_execution.csv  Synthetic function-log input
├── docs/
│   ├── AppMon_Architecture_Diagram.png  Architecture diagram
│   └── AppMon.pdf                       Detailed project explanation
├── python/
│   ├── dashboard.py          Streamlit UI
│   ├── bridge.py             ctypes wrapper and polling monitor
│   ├── network_metrics.py    Machine-wide CPU and memory sampling
│   ├── agent.py              Gemini and scripted agent workflows
│   ├── tools.py              Investigation, audit, remediation, reports
│   ├── function_analytics.py Function CSV validation and aggregation
│   ├── analytics_report.py   Optional aggregate-based Gemini report writer
│   └── demo_target.py        Bounded Windows demo workload
├── sdk/
│   ├── include/appmon.h      Public C SDK API
│   ├── src/appmon.c          SDK and anomaly detection
│   └── examples/example_app.c SDK example consumer
├── targets/
│   └── leaky_target.c        Bounded C demo workload
├── tests/                    Python and end-to-end tests
├── Makefile                  C build, smoke test, and analysis targets
├── requirements.txt          Runtime Python dependencies
├── requirements-dev.txt      Runtime dependencies plus dev tools
├── MINI-PROJECT-CHECKLIST.md Project-scope status notes
└── .gitignore                Excludes local keys and generated outputs
```

`build/`, `logs/`, and generated reports are runtime outputs. Do not place API keys or other secrets in tracked files.

### Contribute a change

1. Fork the repository and create a focused branch.
2. Make a change with tests or documentation updates appropriate to its scope.
3. Run the relevant Python tests and, for C changes, `make all`, `make test`, and `make analyze`.
4. Open a pull request describing the change, validation performed, and any limitations.

The repository URL and a named contributor/acknowledgements list are not present in this checkout. Add those details when the project owner provides them.

## Step 14: Troubleshoot and understand limitations

### Troubleshooting

| Problem | Check | Safe next step |
|---|---|---|
| Python package installation fails | Confirm Python is 3.10+ and the virtual environment is active; read the first pip error. | Upgrade pip inside the venv and retry `python -m pip install -r requirements-dev.txt`. Follow your organization's proxy or package-index configuration if applicable. |
| `streamlit` is not found | The active interpreter may not be the venv interpreter. | Activate `.venv`, or run `.venv`'s Python directly with `-m streamlit`. |
| `make` or C compilation fails | Check that GNU Make and a GCC-compatible compiler are installed and on `PATH`. | Run `make all` from the project root. Resolve the specific compiler/toolchain error; the Makefile is not an MSVC project file. |
| `appmon.dll` or `libappmon.so` is not found | The C build may not have run, or the library is not in the expected `build/` path. | Run `make all`, confirm the platform-specific library exists, or set `APPMON_LIB` to its full path. |
| Dashboard does not start | Read the terminal traceback; check dependency installation and that the command was run from the project root. | Reinstall the declared requirements in the intended environment and retry `python -m streamlit run python/dashboard.py`. |
| Dashboard Start is disabled | The sidebar requires `GEMINI_API_KEY`. | Add a valid key to the root `.env` and restart the dashboard. For a no-key automated demo, use the headless scripted fallback. |
| Gemini reports fail | Check key validity, API access, network connectivity, and the error shown in the dashboard. | Correct or rotate the key; do not paste it into source code or issue reports. |
| Attach to PID fails | The process may have exited, the PID may be wrong, or the OS may deny access. | Confirm the PID and use a process you are authorized to monitor. Do not elevate privileges unless permitted by your administrator. |
| Windows Security blocks a native file | Inspect Protection History for the exact path and reason. | Verify the file's origin, then consult your administrator or package distributor. Do not disable protection or restore files blindly. |
| No process telemetry appears | The target may have exited, the shared library may be missing, or sampling may be failing. | Check the Live Monitoring status and terminal output, confirm the target is still running, and rebuild the SDK if needed. |
| CSV upload is rejected | The file may have missing headers, malformed timestamps, invalid durations/statuses, or malformed rows. | Compare it with the required schema and synthetic sample; correct the indicated row instead of deleting records without review. |
| No report is generated | Gemini reports need a configured key; incident reports require a completed investigation. | Check the displayed error, key, API connectivity, and that the project can write to `reports/`. |

### Known limitations

- The documented build targets are Linux and Windows; macOS is not listed as supported.
- The detailed process audit uses Linux `/proc`. Windows does not provide that same audit path.
- Windows does not support `isolate` remediation. Restarting an attached process also requires a launch command, which is not available for a process attached by PID.
- Process anomalies are rolling-window statistical signals, not proof of a defect or security incident.
- Function Call Analytics only processes uploaded CSV execution records. AppMon does not automatically instrument arbitrary programs or trace every invocation.
- Call-stack capture returns addresses from the calling thread only; it does not capture another process's stack or symbolize frames.
- Allocation tracking is opt-in registration by the host application. It does not intercept allocator operations or track local variables and unregistered memory.
- The built-in end-of-life library advisory list is illustrative and offline. Use a maintained software-composition-analysis tool for authoritative dependency vulnerability results.
- Dashboard AI investigation requires a Gemini API key. The headless agent has a scripted policy fallback; it is not equivalent to Gemini analysis.
