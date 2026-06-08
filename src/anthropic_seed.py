# src/anthropic_seed.py
"""Seed an Anthropic model endpoint from the ``ANTHROPIC_API_KEY`` env var.

This mirrors the existing OpenAI env convenience (``OPENAI_API_KEY``): when an
``ANTHROPIC_API_KEY`` is present in the environment, ensure a shared, enabled
``ModelEndpoint`` pointing at Anthropic's native API exists with that key, and
adopt it as the default chat model when none is configured yet. The env var is
treated as the source of truth — the key is refreshed onto the endpoint on every
boot — so headless/Docker deploys can provision Claude purely via environment,
without touching the admin UI.

All the actual provider plumbing (``x-api-key`` headers, OpenAI↔Anthropic
payload conversion, streaming, model listing) already lives in
``src/endpoint_resolver.py`` + ``src/llm_core.py`` and keys off the endpoint's
base URL — this module only creates the row that points at it.
"""
import os
import json
import uuid
import logging

logger = logging.getLogger(__name__)

# Anthropic's native API root. ``_detect_provider`` matches the ``anthropic.com``
# host, ``build_chat_url`` appends ``/v1/messages``, and ``build_models_url``
# appends ``/v1/models`` — so this bare root is all we need to store.
ANTHROPIC_DEFAULT_BASE_URL = "https://api.anthropic.com"

# Balanced default when ``ANTHROPIC_MODEL`` isn't set. Must be a member of (or be
# merged into) the seeded model list so the picker can select it without a probe.
ANTHROPIC_DEFAULT_MODEL = "claude-sonnet-4-5"

ENDPOINT_NAME = "Anthropic"


def _env_api_key() -> str:
    return (os.getenv("ANTHROPIC_API_KEY") or "").strip()


def _env_base_url() -> str:
    raw = (os.getenv("ANTHROPIC_BASE_URL") or ANTHROPIC_DEFAULT_BASE_URL).strip()
    # Normalize the same way the admin "add endpoint" route does so an
    # env-provided ``.../v1/messages`` collapses to the bare root and dedupes
    # against any UI-added Anthropic row.
    from src.endpoint_resolver import normalize_base
    return normalize_base(raw)


def _env_model() -> str:
    return (os.getenv("ANTHROPIC_MODEL") or "").strip() or ANTHROPIC_DEFAULT_MODEL


def _seed_model_list(model: str) -> list:
    """The model IDs to cache on the endpoint so the picker is populated without
    a live probe. Always includes the built-in Claude list; prepends a custom
    ``ANTHROPIC_MODEL`` when the user picked one not already in that list."""
    from src.llm_core import ANTHROPIC_MODELS
    models = list(ANTHROPIC_MODELS)
    if model and model not in models:
        models.insert(0, model)
    return models


def _upsert_anthropic_endpoint(db, ModelEndpoint, base_url: str, api_key: str, model: str):
    """Create or update the shared Anthropic endpoint row. Returns the row.

    Matches an existing shared (null-owner) endpoint by base URL so repeated
    boots reuse the same row instead of stacking duplicates. The env key wins:
    it's written onto the row every time.
    """
    ep = (
        db.query(ModelEndpoint)
        .filter(ModelEndpoint.base_url == base_url)
        .filter(ModelEndpoint.owner.is_(None))
        .first()
    )
    created = ep is None
    if created:
        ep = ModelEndpoint(
            id=str(uuid.uuid4())[:8],
            name=ENDPOINT_NAME,
            base_url=base_url,
            model_type="llm",
            # External native API even though it's reached over the public
            # internet — mark it explicitly so it isn't misclassified as local.
            endpoint_kind="api",
            owner=None,
        )
        db.add(ep)
    ep.api_key = api_key
    ep.is_enabled = True
    # Claude models accept OpenAI-style function schemas (converted in
    # llm_core) and emit tool calls, so advertise tool support up front.
    ep.supports_tools = True
    ep.cached_models = json.dumps(_seed_model_list(model))
    return ep, created


def _adopt_as_default(ep_id: str, model: str) -> bool:
    """Point the global default chat model at the seeded endpoint when no
    default is configured yet. Never overrides an admin's existing choice.
    Returns True if it adopted the endpoint."""
    from src.settings import load_settings, save_settings
    settings = load_settings()
    if (settings.get("default_endpoint_id") or "").strip():
        return False
    settings["default_endpoint_id"] = ep_id
    settings["default_model"] = model
    save_settings(settings)
    return True


def seed_anthropic_endpoint():
    """Provision the Anthropic endpoint from env, if ``ANTHROPIC_API_KEY`` is set.

    Returns the endpoint id on success, or ``None`` when the key is absent or
    seeding failed (failures are logged, never raised — must not block startup).
    """
    api_key = _env_api_key()
    if not api_key:
        return None

    base_url = _env_base_url()
    model = _env_model()

    try:
        from core.database import SessionLocal, ModelEndpoint
    except Exception:
        logger.exception("ANTHROPIC_API_KEY set but database unavailable; skipping seed")
        return None

    db = SessionLocal()
    try:
        ep, created = _upsert_anthropic_endpoint(db, ModelEndpoint, base_url, api_key, model)
        ep_id = ep.id
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Failed to seed Anthropic endpoint from ANTHROPIC_API_KEY")
        return None
    finally:
        db.close()

    logger.info(
        "%s Anthropic endpoint %s (%s) from ANTHROPIC_API_KEY",
        "Created" if created else "Updated", ep_id, base_url,
    )

    try:
        if _adopt_as_default(ep_id, model):
            logger.info("Set default chat model to %s via Anthropic endpoint %s", model, ep_id)
    except Exception:
        logger.exception("Seeded Anthropic endpoint but could not set it as default")

    # Make the new endpoint visible to the model picker immediately.
    try:
        from routes.model_routes import _invalidate_models_cache
        _invalidate_models_cache()
    except Exception:
        pass

    return ep_id
