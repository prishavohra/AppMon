"""Resolve the dashboard's Gemini key from environment variables or Streamlit secrets."""
from __future__ import annotations

import os

import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError


def get_gemini_api_key() -> str:
    """Prefer the environment key, then try the configured Streamlit secret."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if api_key:
        return api_key

    try:
        return str(st.secrets.get("GEMINI_API_KEY", "")).strip()
    except StreamlitSecretNotFoundError:
        return ""
