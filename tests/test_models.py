import pytest

import config
from ai_agents import models


def test_ollama_provider_uses_local_model(monkeypatch):
    monkeypatch.setattr(config, "MODEL_PROVIDER", "ollama")
    model, settings = models.writer_model()
    assert model.model == f"ollama_chat/{config.OLLAMA_MODEL}"
    assert settings.extra_body == {"think": False}


def test_gemini_provider_needs_a_key(monkeypatch):
    monkeypatch.setattr(config, "MODEL_PROVIDER", "gemini")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "your-gemini-api-key-here")
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        models.writer_model()


def test_gemini_provider_with_key(monkeypatch):
    monkeypatch.setattr(config, "MODEL_PROVIDER", "gemini")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    model, _ = models.writer_model()
    assert model.model == config.GEMINI_MODEL


def test_unknown_provider(monkeypatch):
    monkeypatch.setattr(config, "MODEL_PROVIDER", "other")
    with pytest.raises(RuntimeError, match="Unknown MODEL_PROVIDER"):
        models.writer_model()


def test_personal_data_hiding_is_always_local(monkeypatch):
    monkeypatch.setattr(config, "MODEL_PROVIDER", "gemini")
    assert models.local_model().model.startswith("ollama_chat/")
