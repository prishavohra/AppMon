"""GeminiAgent loop tests using a fake Gemini client (no network, no API key)."""
import sys
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
import agent as agent_mod  # noqa: E402
import tools as tools_mod  # noqa: E402


def function_call(name, args):
    return NS(name=name, args=args)


def reply(*parts):
    return NS(candidates=[NS(content=NS(parts=list(parts)))])


class FakeModels:
    def __init__(self, script):
        self.script, self.calls = list(script), []

    def generate_content(self, **kwargs):
        self.calls.append({**kwargs, "contents": list(kwargs["contents"])})
        return self.script.pop(0)


@pytest.fixture
def box(tmp_path):
    tb = tools_mod.ToolBox(mode="sandbox", reports_dir=tmp_path / "r", logs_dir=tmp_path / "l")
    tb.register_target(__import__("os").getppid() or 2)  # any live pid != self
    return tb


def anomaly(tb):
    pid = next(iter(tb.targets))
    return {"pid": pid, "type": "memory_growth", "severity": 2, "message": "leak", "timestamp": "t",
            "value": 1, "baseline_mean": 1, "zscore": 0}


def test_loop_runs_tools_and_files_report(box):
    pid = next(iter(box.targets))
    script = [
        reply(NS(function_call=function_call("inspect_process_logs", {"pid": pid, "tail_lines": 5}))),
        reply(NS(function_call=function_call("remediate_process", {"pid": pid, "action": "restart"}))),
        reply(NS(function_call=function_call(
            "generate_incident_report",
            {"summary": "s", "root_cause": "rc <untrusted>", "actions_taken": ["a"]}))),
        reply(NS(text="done")),
    ]
    models = FakeModels(script)
    client = NS(models=models)
    box.set_incident({"pid": pid}, anomaly(box))
    res = agent_mod.GeminiAgent(box, client=client).investigate({"pid": pid}, anomaly(box))
    assert res["report_path"] and Path(res["report_path"]).exists()
    assert res["report_pdf_path"]
    assert Path(res["report_pdf_path"]).read_bytes().startswith(b"%PDF-")
    assert [c["tool"] for c in res["tool_calls"]] == ["inspect_process_logs", "remediate_process",
                                                       "generate_incident_report"]
    assert res["remediations"][0]["simulated"] is True
    declaration = models.calls[0]["config"]["tools"][0]["function_declarations"][0]
    assert declaration["name"] == "inspect_process_logs"
    assert "additionalProperties" not in declaration["parameters"]
    assert models.calls[1]["contents"][-1]["parts"][0]["function_response"]["name"] == \
        "inspect_process_logs"


def test_report_is_requested_when_model_finishes_without_one(box):
    pid = next(iter(box.targets))
    models = FakeModels([reply(NS(text="nothing to do")), reply(NS(text="report not available"))])
    ag = agent_mod.GeminiAgent(box, client=NS(models=models), max_turns=3)
    box.set_incident({"pid": pid}, anomaly(box))
    ag.investigate({"pid": pid}, anomaly(box))
    assert len(models.calls) == 2
    assert models.calls[1]["contents"][-1]["parts"][0]["text"].startswith(
        "You have not filed the incident report yet")


def test_explicit_api_key_is_passed_to_gemini_client(box, monkeypatch):
    from google import genai

    seen = {}

    def fake_client(**kwargs):
        seen.update(kwargs)
        return object()

    monkeypatch.setattr(genai, "Client", fake_client)
    agent_mod.GeminiAgent(box, api_key="test-key")
    assert seen == {"api_key": "test-key"}


def test_headless_agent_uses_gemini_key(box, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(agent_mod, "GeminiAgent", lambda toolbox: "gemini-agent")
    assert agent_mod.build_agent(box, mock=False) == "gemini-agent"


def test_tools_reject_unregistered_and_protected_pids(box):
    assert "error" in box.dispatch("remediate_process", {"pid": 1, "action": "isolate"})
    assert "error" in box.dispatch("inspect_process_logs", {"pid": 424242, "tail_lines": 3})
    assert "error" in box.dispatch("remediate_process", {"pid": True, "action": "isolate"})
    assert "error" in box.dispatch("nope", {})
