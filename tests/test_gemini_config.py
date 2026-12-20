"""Tests for Gemini key lookup in local and Streamlit Cloud environments."""
import sys
from pathlib import Path
from types import SimpleNamespace

from streamlit.errors import StreamlitSecretNotFoundError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
import gemini_config  # noqa: E402


def test_environment_key_takes_precedence_over_streamlit_secrets(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", " environment-key ")
    monkeypatch.setattr(gemini_config.st, "secrets", {"GEMINI_API_KEY": "cloud-key"})

    assert gemini_config.get_gemini_api_key() == "environment-key"


def test_streamlit_secret_is_used_when_environment_key_is_empty(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setattr(gemini_config.st, "secrets", {"GEMINI_API_KEY": " cloud-key "})

    assert gemini_config.get_gemini_api_key() == "cloud-key"


def test_missing_local_secrets_file_returns_empty_key(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")

    class MissingSecrets:
        def get(self, key, default):
            raise StreamlitSecretNotFoundError("No secrets configured")

    monkeypatch.setattr(gemini_config, "st", SimpleNamespace(secrets=MissingSecrets()))

    assert gemini_config.get_gemini_api_key() == ""
