"""OAuth (XOAUTH2) branching in the MCP email server (mcp_servers/email_server.py).

The agent's email tools run through this standalone server, which reads the same
DB email_accounts rows as the web app. These tests assert it picks XOAUTH2 vs
password auth from the account's auth_type — mirroring the route-layer tests.
"""
import pytest

import mcp_servers.email_server as es


@pytest.fixture(autouse=True)
def clear_cache():
    es._ACCOUNT_CACHE.clear()
    yield
    es._ACCOUNT_CACHE.clear()


# ── _smtp_ready ──────────────────────────────────────────────────────────────

def test_smtp_ready_oauth_without_password():
    assert es._smtp_ready({"smtp_host": "smtp.office365.com", "smtp_user": "me@x.com",
                           "auth_type": "oauth2"}) is True
    assert es._smtp_ready({"smtp_host": "h", "smtp_user": "u", "auth_type": "basic"}) is False
    assert es._smtp_ready({"smtp_host": "h", "smtp_user": "u", "smtp_password": "p"}) is True


# ── _load_config carries auth_type ───────────────────────────────────────────

def test_load_config_reads_auth_type(monkeypatch):
    row = {
        "id": "acct1", "name": "Work", "is_default": 1, "enabled": 1,
        "imap_host": "outlook.office365.com", "imap_port": 993, "imap_user": "me@x.com",
        "imap_password": "", "imap_starttls": 0,
        "smtp_host": "smtp.office365.com", "smtp_port": 587, "smtp_security": "starttls",
        "smtp_user": "me@x.com", "smtp_password": "", "from_address": "me@x.com",
        "auth_type": "oauth2",
    }
    monkeypatch.setattr(es, "_list_accounts_raw", lambda: [row])
    monkeypatch.setattr(es, "_resolve_account", lambda sel: row)
    cfg = es._load_config("acct1")
    assert cfg["auth_type"] == "oauth2"
    assert cfg["account_id"] == "acct1"


# ── IMAP / SMTP connect branches ──────────────────────────────────────────────

class _FakeImap:
    def __init__(self):
        self.calls = []
        self.sock = type("S", (), {"settimeout": lambda self, t: None})()
    def starttls(self): self.calls.append(("starttls",))
    def authenticate(self, mech, fn):
        self.calls.append(("authenticate", mech)); fn(b"")
    def login(self, u, p): self.calls.append(("login", u))


class _FakeSmtp:
    def __init__(self):
        self.calls = []
    def ehlo(self): self.calls.append(("ehlo",))
    def starttls(self): self.calls.append(("starttls",))
    def auth(self, mech, fn):
        self.calls.append(("auth", mech)); fn()
    def login(self, u, p): self.calls.append(("login", u))


_OAUTH_CFG = {
    "account_id": "acct1", "imap_host": "outlook.office365.com", "imap_port": 993,
    "imap_user": "me@x.com", "imap_password": "", "imap_starttls": False, "imap_ssl": True,
    "smtp_host": "smtp.office365.com", "smtp_port": 587, "smtp_security": "ssl",
    "smtp_user": "me@x.com", "smtp_password": "", "auth_type": "oauth2", "account_name": "Work",
}
_BASIC_CFG = {**_OAUTH_CFG, "auth_type": "basic", "imap_password": "pw", "smtp_password": "pw"}


def test_imap_connect_uses_xoauth2_for_oauth(monkeypatch):
    fake = _FakeImap()
    monkeypatch.setattr(es, "_load_config", lambda account=None: dict(_OAUTH_CFG))
    monkeypatch.setattr(es.imaplib, "IMAP4_SSL", lambda *a, **k: fake)
    monkeypatch.setattr("src.email_oauth.get_valid_access_token", lambda account_id, owner="": "TKN")
    es._imap_connect("acct1")
    assert ("authenticate", "XOAUTH2") in fake.calls
    assert all(c[0] != "login" for c in fake.calls)


def test_imap_connect_uses_login_for_basic(monkeypatch):
    fake = _FakeImap()
    monkeypatch.setattr(es, "_load_config", lambda account=None: dict(_BASIC_CFG))
    monkeypatch.setattr(es.imaplib, "IMAP4_SSL", lambda *a, **k: fake)
    es._imap_connect("acct1")
    assert ("login", "me@x.com") in fake.calls
    assert all(c[0] != "authenticate" for c in fake.calls)


def test_smtp_connect_uses_xoauth2_for_oauth(monkeypatch):
    fake = _FakeSmtp()
    monkeypatch.setattr(es, "_load_config", lambda account=None: dict(_OAUTH_CFG))
    monkeypatch.setattr(es.smtplib, "SMTP_SSL", lambda *a, **k: fake)
    monkeypatch.setattr("src.email_oauth.get_valid_access_token", lambda account_id, owner="": "TKN")
    es._smtp_connect("acct1")
    assert ("auth", "XOAUTH2") in fake.calls
    assert all(c[0] != "login" for c in fake.calls)


def test_smtp_connect_uses_login_for_basic(monkeypatch):
    fake = _FakeSmtp()
    monkeypatch.setattr(es, "_load_config", lambda account=None: dict(_BASIC_CFG))
    monkeypatch.setattr(es.smtplib, "SMTP_SSL", lambda *a, **k: fake)
    es._smtp_connect("acct1")
    assert ("login", "me@x.com") in fake.calls
    assert all(c[0] != "auth" for c in fake.calls)
