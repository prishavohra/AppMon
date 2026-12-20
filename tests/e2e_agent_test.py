"""
End-to-end CI test: leaky C target -> libappmon detects -> agent diagnoses and
remediates (live mode, real process) -> incident report written.

Uses real Gemini when GEMINI_API_KEY is set; otherwise falls back to the
scripted policy so the pipeline still verifies the C SDK + tools + remediation
path (e.g. on forked PRs where secrets are unavailable). The mode used is printed.
"""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
import agent  # noqa: E402


def main() -> int:
    use_gemini = bool(os.environ.get("GEMINI_API_KEY"))
    print(f"e2e agent: {'REAL GEMINI (' + agent.DEFAULT_MODEL + ')' if use_gemini else 'scripted policy (no API key)'}")
    reports = Path(os.environ.get("APPMON_REPORTS", tempfile.mkdtemp(prefix="appmon-reports-")))
    rc = agent.run_demo(mode="live", mock=not use_gemini, timeout=120, reports_dir=reports)
    print("reports in:", reports, [p.name for p in reports.glob("*.md")])
    return rc


if __name__ == "__main__":
    sys.exit(main())
