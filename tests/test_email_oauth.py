"""Tests for Microsoft 365 OAuth2 (XOAUTH2) email auth.

Covers the src/email_oauth.py flow (PKCE, token refresh, SASL string), the
DB migration, and the IMAP/SMTP auth-mode branching in routes/email_helpers.py.
Uses the real in-memory DB (DATABASE_URL=sqlite:///:memory:, set by conftest).
"""
import base64
import hashlib
import json
import time
from urllib.parse import urlparse, parse_qs

import pytest

import src.email_oauth as eo
from core.database import SessionLocal, EmailAccount, Base, engine


@pytest.fixture(autouse=True)
def clean_accounts():
    # The shared in-memory SQLite DB can lose its tables when an earlier test in
    # the full suite disposes/resets the engine (closing the single :memory:
    # connection drops its contents). Recreate tables idempotently so this file
    # is order-independent, then start from an empty email_accounts.
    Base.metadata.create_all(bind=engine)

    def _wipe():
        db = SessionLocal()
        try:
            db.query(EmailAccount).delete()
            db.commit()
        finally:
            db.close()
    _wipe()
    eo._pending.clear()
    yield
    _wipe()
    eo._pending.clear()


def _make_account(**kw):
    db = SessionLocal()
    try:
        row = EmailAccount(id=kw.pop("id", "acct1"), name=kw.pop("name", "Work"), **kw)
        db.add(row)
        db.commit()
        return row.id
    finally:
        db.close()


def _set_tokens(account_id, blob):
    from src.secret_storage import encrypt
    db = SessionLocal()
    try:
        row = db.get(EmailAccount, account_id)
        row.oauth_tokens = encrypt(json.dumps(blob))
        db.commit()
    finally:
        db.close()


def _get_tokens(account_id):
    db = SessionLocal()
    try:
        return eo._load_tokens(db.get(EmailAccount, account_id))
    finally:
        db.close()


# ── SASL string ──────────────────────────────────────────────────────────────

def test_xoauth2_string_exact_format():
    assert eo.xoauth2_string("me@x.com", "TKN") == "user=me@x.com\x01auth=Bearer TKN\x01\x01"


# ── begin_auth / PKCE ────────────────────────────────────────────────────────

def test_begin_auth_url_and_pkce():
    url = eo.begin_auth("acct1", "client-123", "mytenant", login_hint="me@x.com")
    parsed = urlparse(url)
    assert parsed.netloc == "login.microsoftonline.com"
    assert parsed.path == "/mytenant/oauth2/v2.0/authorize"
    q = parse_qs(parsed.query)
    assert q["client_id"] == ["client-123"]
    assert q["code_challenge_method"] == ["S256"]
    assert q["redirect_uri"] == [eo.REDIRECT_URI]
    assert q["login_hint"] == ["me@x.com"]
    assert "IMAP.AccessAsUser.All" in q["scope"][0]
    assert "offline_access" in q["scope"][0]
    # state registered; challenge == base64url(sha256(verifier))
    state = q["state"][0]
    assert state in eo._pending
    verifier = eo._pending[state]["verifier"]
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert q["code_challenge"] == [expected]


def test_begin_auth_defaults_tenant_to_common():
    url = eo.begin_auth("acct1", "client-123", "")
    assert "/common/oauth2/v2.0/authorize" in url


def test_begin_auth_requires_client_id():
    with pytest.raises(ValueError):
        eo.begin_auth("acct1", "", "common")


# ── complete_auth ────────────────────────────────────────────────────────────

def test_complete_auth_persists_tokens(monkeypatch):
    _make_account(id="acct1", auth_type="oauth2", oauth_client_id="cid", oauth_tenant="common")
    captured = {}
    def fake_post(tenant, data):
        captured["data"] = data
        return {"access_token": "AT", "refresh_token": "RT", "expires_in": 3600, "scope": "s"}
    monkeypatch.setattr(eo, "_token_post", fake_post)

    url = eo.begin_auth("acct1", "cid", "common")
    state = parse_qs(urlparse(url).query)["state"][0]
    returned = eo.complete_auth(state, "the-code")

    assert returned == "acct1"
    assert captured["data"]["grant_type"] == "authorization_code"
    assert captured["data"]["code"] == "the-code"
    assert "code_verifier" in captured["data"]
    tok = _get_tokens("acct1")
    assert tok["access_token"] == "AT" and tok["refresh_token"] == "RT"
    assert state not in eo._pending  # consumed


def test_complete_auth_unknown_state():
    with pytest.raises(RuntimeError):
        eo.complete_auth("nope", "code")


# ── get_valid_access_token / refresh ─────────────────────────────────────────

def test_valid_token_returned_without_refresh(monkeypatch):
    _make_account(id="acct1", auth_type="oauth2", oauth_client_id="cid", oauth_tenant="common")
    _set_tokens("acct1", {"access_token": "STILL_GOOD", "refresh_token": "RT",
                          "expires_at": time.time() + 600})
    monkeypatch.setattr(eo, "_token_post", lambda *a, **k: pytest.fail("should not refresh"))
    assert eo.get_valid_access_token("acct1") == "STILL_GOOD"


def test_expired_token_refreshes_and_preserves_refresh_token(monkeypatch):
    _make_account(id="acct1", auth_type="oauth2", oauth_client_id="cid", oauth_tenant="common")
    _set_tokens("acct1", {"access_token": "OLD", "refresh_token": "RT-keep",
                          "expires_at": time.time() - 10})
    # Microsoft sometimes omits a new refresh_token on refresh.
    monkeypatch.setattr(eo, "_token_post",
                        lambda tenant, data: {"access_token": "FRESH", "expires_in": 3600})
    token = eo.get_valid_access_token("acct1")
    assert token == "FRESH"
    stored = _get_tokens("acct1")
    assert stored["access_token"] == "FRESH"
    assert stored["refresh_token"] == "RT-keep"  # preserved


def test_refresh_without_refresh_token_raises(monkeypatch):
    _make_account(id="acct1", auth_type="oauth2", oauth_client_id="cid")
    _set_tokens("acct1", {"access_token": "OLD", "refresh_token": "", "expires_at": 0})
    with pytest.raises(RuntimeError):
        eo.get_valid_access_token("acct1")


def test_owner_mismatch_rejected():
    _make_account(id="acct1", auth_type="oauth2", oauth_client_id="cid", owner="alice")
    _set_tokens("acct1", {"access_token": "X", "refresh_token": "R", "expires_at": time.time() + 600})
    with pytest.raises(RuntimeError):
        eo.get_valid_access_token("acct1", owner="bob")


# ── migration idempotency ─────────────────────────────────────────────────────

def test_migration_adds_columns_idempotent(tmp_path, monkeypatch):
    import sqlite3
    import core.database as db
    dbfile = tmp_path / "mig.db"
    conn = sqlite3.connect(dbfile)
    # Minimal pre-OAuth email_accounts table.
    conn.execute("CREATE TABLE email_accounts (id TEXT PRIMARY KEY, name TEXT, smtp_security TEXT)")
    conn.commit()
    conn.close()
    monkeypatch.setattr(db, "DATABASE_URL", f"sqlite:///{dbfile}")

    db._migrate_add_email_oauth_columns()
    db._migrate_add_email_oauth_columns()  # second run must be a no-op

    conn = sqlite3.connect(dbfile)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(email_accounts)")]
    conn.close()
    for c in ("auth_type", "oauth_provider", "oauth_tenant", "oauth_client_id", "oauth_tokens"):
        assert c in cols
    assert cols.count("auth_type") == 1


# ── config + smtp readiness ───────────────────────────────────────────────────

def test_get_email_config_includes_auth_type():
    from routes.email_helpers import _get_email_config
    _make_account(id="acct1", auth_type="oauth2", oauth_provider="microsoft",
                  imap_host="outlook.office365.com", imap_user="me@x.com",
                  smtp_host="smtp.office365.com", smtp_user="me@x.com")
    cfg = _get_email_config("acct1")
    assert cfg["auth_type"] == "oauth2"
    assert cfg["oauth_provider"] == "microsoft"


def test_smtp_ready_oauth_without_password():
    from routes.email_routes import _smtp_ready
    assert _smtp_ready({"smtp_host": "smtp.office365.com", "smtp_user": "me@x.com",
                        "auth_type": "oauth2"}) is True
    # basic auth still requires a password
    assert _smtp_ready({"smtp_host": "h", "smtp_user": "u", "auth_type": "basic"}) is False
    assert _smtp_ready({"smtp_host": "h", "smtp_user": "u", "smtp_password": "p"}) is True


# ── IMAP connect auth branch ──────────────────────────────────────────────────

class _FakeImap:
    def __init__(self):
        self.calls = []
        self.sock = type("S", (), {"settimeout": lambda self, t: None})()
    def authenticate(self, mech, fn):
        self.calls.append(("authenticate", mech))
        fn(b"")  # exercise the callback
    def login(self, u, p):
        self.calls.append(("login", u))


def test_imap_connect_uses_xoauth2_for_oauth(monkeypatch):
    import routes.email_helpers as h
    fake = _FakeImap()
    monkeypatch.setattr(h, "_open_imap_connection", lambda *a, **k: fake)
    monkeypatch.setattr(h, "_get_email_config", lambda account_id=None, owner="": {
        "account_id": "acct1", "imap_host": "outlook.office365.com", "imap_port": 993,
        "imap_user": "me@x.com", "imap_password": "", "imap_starttls": False,
        "auth_type": "oauth2",
    })
    monkeypatch.setattr("src.email_oauth.get_valid_access_token", lambda account_id, owner="": "TKN")
    h._imap_connect("acct1")
    assert ("authenticate", "XOAUTH2") in fake.calls
    assert all(c[0] != "login" for c in fake.calls)


def test_imap_connect_uses_login_for_basic(monkeypatch):
    import routes.email_helpers as h
    fake = _FakeImap()
    monkeypatch.setattr(h, "_open_imap_connection", lambda *a, **k: fake)
    monkeypatch.setattr(h, "_get_email_config", lambda account_id=None, owner="": {
        "account_id": "acct1", "imap_host": "imap.example.com", "imap_port": 993,
        "imap_user": "me@x.com", "imap_password": "pw", "imap_starttls": False,
        "auth_type": "basic",
    })
    h._imap_connect("acct1")
    assert ("login", "me@x.com") in fake.calls
    assert all(c[0] != "authenticate" for c in fake.calls)
