"""Tests for the ANTHROPIC_API_KEY env seeding path (src/anthropic_seed.py).

Uses the real in-memory DB (DATABASE_URL=sqlite:///:memory:, set by conftest)
and an in-memory settings dict so no repo files are written.
"""
import pytest

from src import anthropic_seed
from src.llm_core import ANTHROPIC_MODELS
from core.database import SessionLocal, ModelEndpoint


@pytest.fixture(autouse=True)
def clean_endpoints():
    """Remove any seeded endpoints before/after each test for isolation."""
    def _wipe():
        db = SessionLocal()
        try:
            db.query(ModelEndpoint).delete()
            db.commit()
        finally:
            db.close()
    _wipe()
    yield
    _wipe()


@pytest.fixture
def fake_settings(monkeypatch):
    """Back load_settings/save_settings with an in-memory dict."""
    store = {}
    monkeypatch.setattr("src.settings.load_settings", lambda: dict(store))
    monkeypatch.setattr("src.settings.save_settings", lambda s: store.update(s))
    return store


# ── pure helpers ────────────────────────────────────────────────────────────

def test_env_base_url_default(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    assert anthropic_seed._env_base_url() == "https://api.anthropic.com"


def test_env_base_url_normalizes_messages_suffix(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1/messages/")
    # normalize_base strips the /v1/messages suffix so it dedupes with a UI row.
    assert anthropic_seed._env_base_url() == "https://api.anthropic.com"


def test_env_model_default(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_MODEL", raising=False)
    assert anthropic_seed._env_model() == anthropic_seed.ANTHROPIC_DEFAULT_MODEL


def test_seed_model_list_includes_builtin(monkeypatch):
    models = anthropic_seed._seed_model_list(anthropic_seed.ANTHROPIC_DEFAULT_MODEL)
    assert set(ANTHROPIC_MODELS).issubset(set(models))


def test_seed_model_list_prepends_custom_model():
    models = anthropic_seed._seed_model_list("claude-future-9")
    assert models[0] == "claude-future-9"
    assert set(ANTHROPIC_MODELS).issubset(set(models))


def test_seed_model_list_no_duplicate_for_known_model():
    known = ANTHROPIC_MODELS[0]
    models = anthropic_seed._seed_model_list(known)
    assert models.count(known) == 1


# ── adopt-as-default ─────────────────────────────────────────────────────────

def test_adopt_as_default_when_unset(fake_settings):
    assert anthropic_seed._adopt_as_default("ep123", "claude-sonnet-4-5") is True
    assert fake_settings["default_endpoint_id"] == "ep123"
    assert fake_settings["default_model"] == "claude-sonnet-4-5"


def test_adopt_as_default_respects_existing(fake_settings):
    fake_settings["default_endpoint_id"] = "preexisting"
    fake_settings["default_model"] = "gpt-4o"
    assert anthropic_seed._adopt_as_default("ep123", "claude-sonnet-4-5") is False
    assert fake_settings["default_endpoint_id"] == "preexisting"
    assert fake_settings["default_model"] == "gpt-4o"


# ── orchestrator ─────────────────────────────────────────────────────────────

def test_seed_noop_without_key(monkeypatch, fake_settings):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert anthropic_seed.seed_anthropic_endpoint() is None
    db = SessionLocal()
    try:
        assert db.query(ModelEndpoint).count() == 0
    finally:
        db.close()
    assert "default_endpoint_id" not in fake_settings


def test_seed_creates_endpoint_and_adopts_default(monkeypatch, fake_settings):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-key")
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    monkeypatch.delenv("ANTHROPIC_MODEL", raising=False)

    ep_id = anthropic_seed.seed_anthropic_endpoint()
    assert ep_id

    db = SessionLocal()
    try:
        rows = db.query(ModelEndpoint).all()
        assert len(rows) == 1
        ep = rows[0]
        assert ep.base_url == "https://api.anthropic.com"
        assert ep.api_key == "sk-ant-test-key"
        assert ep.is_enabled is True
        assert ep.supports_tools is True
        assert ep.owner is None
        assert ep.endpoint_kind == "api"
    finally:
        db.close()

    assert fake_settings["default_endpoint_id"] == ep_id
    assert fake_settings["default_model"] == anthropic_seed.ANTHROPIC_DEFAULT_MODEL


def test_seed_is_idempotent_and_refreshes_key(monkeypatch, fake_settings):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-first")
    first_id = anthropic_seed.seed_anthropic_endpoint()

    # A rotated key on a second boot updates the same row, not a new one.
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-rotated")
    second_id = anthropic_seed.seed_anthropic_endpoint()

    assert second_id == first_id
    db = SessionLocal()
    try:
        rows = db.query(ModelEndpoint).all()
        assert len(rows) == 1
        assert rows[0].api_key == "sk-ant-rotated"
    finally:
        db.close()


def test_seed_honors_custom_base_and_model(monkeypatch, fake_settings):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://anthropic-proxy.internal")
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-opus-4")

    ep_id = anthropic_seed.seed_anthropic_endpoint()
    db = SessionLocal()
    try:
        ep = db.query(ModelEndpoint).filter(ModelEndpoint.id == ep_id).one()
        assert ep.base_url == "https://anthropic-proxy.internal"
    finally:
        db.close()
    assert fake_settings["default_model"] == "claude-opus-4"
