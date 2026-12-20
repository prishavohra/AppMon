from pathlib import Path

from streamlit.testing.v1 import AppTest


DASHBOARD = Path(__file__).resolve().parent.parent / "python" / "dashboard.py"


def test_dashboard_hides_key_box_and_disables_start_without_environment_key(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")

    app = AppTest.from_file(str(DASHBOARD)).run(timeout=30)

    assert not app.exception
    assert all(widget.label != "Gemini API key" for widget in app.text_input)
    assert any(element.value == "Function Execution Analysis" for element in app.subheader)
    start = next(button for button in app.button if "Start" in button.label)
    assert start.disabled
    assert any("GEMINI_API_KEY" in message.value for message in app.info)


def test_dashboard_uses_environment_key_without_showing_key_box(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-only-placeholder")

    app = AppTest.from_file(str(DASHBOARD)).run(timeout=30)

    assert not app.exception
    assert all(widget.label != "Gemini API key" for widget in app.text_input)
    start = next(button for button in app.button if "Start" in button.label)
    assert not start.disabled
