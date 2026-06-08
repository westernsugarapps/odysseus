"""src/email_oauth.py — Microsoft 365 (Entra ID) OAuth2 for IMAP/SMTP XOAUTH2.

Exchange Online / Microsoft 365 disabled Basic Authentication for IMAP and
SMTP, so accounts with MFA can no longer log in with a password. This module
implements the OAuth2 **authorization-code + PKCE** flow for a **public client**
(no client secret stored anywhere): the user registers their own Entra app and
supplies its Client ID + Tenant per account. Access/refresh tokens persist
Fernet-encrypted in EmailAccount.oauth_tokens and are refreshed on demand.

Modeled on the redirect-base / pending-state pattern in src/mcp_oauth.py, but
standalone — Microsoft Entra does not support the Dynamic Client Registration
the MCP SDK provider relies on. Uses the already-vendored httpx (no new deps).

The raw SASL string from xoauth2_string() is base64-encoded by imaplib /
smtplib themselves, so callers must NOT pre-encode it.
"""
import base64
import hashlib
import json
import logging
import os
import secrets
import time
from typing import Optional
from urllib.parse import urlencode

import httpx

logger = logging.getLogger(__name__)

PROVIDER_MICROSOFT = "microsoft"

# Delegated scopes for IMAP + SMTP access; offline_access yields a refresh token.
SCOPES = (
    "https://outlook.office.com/IMAP.AccessAsUser.All "
    "https://outlook.office.com/SMTP.Send "
    "offline_access"
)

# Microsoft 365 IMAP/SMTP endpoints — used to auto-fill a new OAuth account.
IMAP_HOST = "outlook.office365.com"
IMAP_PORT = 993
SMTP_HOST = "smtp.office365.com"
SMTP_PORT = 587

# Redirect base mirrors src/mcp_oauth.py: loopback default, overridable for
# custom ports / reverse proxies / public domains. The app always listens on
# 7000 inside the container; APP_PORT is only the Docker host port-map.
_REDIRECT_BASE = (
    os.environ.get("OAUTH_REDIRECT_BASE_URL")
    or os.environ.get("APP_PUBLIC_URL")
    or "http://localhost:7000"
).rstrip("/")
REDIRECT_URI = f"{_REDIRECT_BASE}/api/email/oauth/callback"

# How long a started flow stays valid before its pending state is pruned.
AUTH_WAIT_SECONDS = 600

# state -> {account_id, verifier, client_id, tenant, ts}
_pending: dict = {}


def _authorize_url(tenant: str) -> str:
    return f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize"


def _token_url(tenant: str) -> str:
    return f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"


def _b64url(raw: bytes) -> str:
    """Base64url without padding (PKCE / RFC 7636)."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _prune() -> None:
    now = time.time()
    for state in [s for s, v in _pending.items() if now - v.get("ts", 0) > AUTH_WAIT_SECONDS]:
        _pending.pop(state, None)


def begin_auth(account_id: str, client_id: str, tenant: str, login_hint: str = "") -> str:
    """Start a PKCE flow for an account and return the Microsoft consent URL.

    Registers a pending-state entry keyed by an unguessable `state`; the
    callback route resolves it in complete_auth().
    """
    _prune()
    client_id = (client_id or "").strip()
    if not client_id:
        raise ValueError("OAuth client_id is required")
    tenant = (tenant or "common").strip() or "common"

    verifier = _b64url(secrets.token_bytes(64))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    state = secrets.token_urlsafe(24)
    _pending[state] = {
        "account_id": account_id,
        "verifier": verifier,
        "client_id": client_id,
        "tenant": tenant,
        "ts": time.time(),
    }

    params = {
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": REDIRECT_URI,
        "response_mode": "query",
        "scope": SCOPES,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    if login_hint:
        params["login_hint"] = login_hint
    logger.info("Email OAuth: starting Microsoft flow for account %s (state=%s)", account_id, state)
    return f"{_authorize_url(tenant)}?{urlencode(params)}"


def _token_post(tenant: str, data: dict) -> dict:
    """POST to the Microsoft token endpoint. Raises on a non-200 response."""
    with httpx.Client(timeout=30) as client:
        resp = client.post(
            _token_url(tenant),
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
    if resp.status_code != 200:
        raise RuntimeError(f"Microsoft token endpoint {resp.status_code}: {resp.text[:300]}")
    return resp.json()


def _load_tokens(row) -> dict:
    from src.secret_storage import decrypt
    raw = decrypt(getattr(row, "oauth_tokens", "") or "")
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return {}


def _store_tokens(account_id: str, tok: dict) -> dict:
    """Persist a token response (encrypted) onto the EmailAccount row.

    Preserves the prior refresh_token when Microsoft omits one on refresh.
    Returns the stored blob.
    """
    from core.database import SessionLocal, EmailAccount
    from src.secret_storage import encrypt

    expires_at = time.time() + int(tok.get("expires_in", 3600) or 3600) - 60
    blob = {
        "access_token": tok.get("access_token", "") or "",
        "refresh_token": tok.get("refresh_token", "") or "",
        "expires_at": expires_at,
        "scope": tok.get("scope", "") or "",
    }
    db = SessionLocal()
    try:
        row = db.get(EmailAccount, account_id)
        if row is None:
            raise RuntimeError("account not found")
        if not blob["refresh_token"]:
            blob["refresh_token"] = _load_tokens(row).get("refresh_token", "")
        row.oauth_tokens = encrypt(json.dumps(blob))
        db.commit()
    finally:
        db.close()
    return blob


def complete_auth(state: str, code: str) -> str:
    """Exchange an authorization code for tokens. Returns the account_id."""
    entry = _pending.pop(state, None)
    if not entry:
        raise RuntimeError("Unknown or expired OAuth state")
    tok = _token_post(entry["tenant"], {
        "client_id": entry["client_id"],
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": entry["verifier"],
        "scope": SCOPES,
    })
    _store_tokens(entry["account_id"], tok)
    logger.info("Email OAuth: completed Microsoft flow for account %s", entry["account_id"])
    return entry["account_id"]


def get_valid_access_token(account_id: str, owner: str = "") -> str:
    """Return a non-expired access token for an OAuth account.

    Refreshes via the stored refresh token (and re-persists) when the cached
    access token is missing or expired. Raises if the account isn't
    OAuth-configured or has no usable refresh token.
    """
    from core.database import SessionLocal, EmailAccount

    db = SessionLocal()
    try:
        row = db.get(EmailAccount, account_id)
        if row is None:
            raise RuntimeError("account not found")
        # Defense in depth — callers already resolve account_id within the
        # owner's scope, but reject a cross-owner token fetch outright.
        if owner and row.owner and row.owner != owner:
            raise RuntimeError("account not owned by caller")
        tokens = _load_tokens(row)
        client_id = (row.oauth_client_id or "").strip()
        tenant = (row.oauth_tenant or "common").strip() or "common"
    finally:
        db.close()

    access_token = tokens.get("access_token", "")
    expires_at = float(tokens.get("expires_at", 0) or 0)
    if access_token and time.time() < expires_at:
        return access_token

    refresh_token = tokens.get("refresh_token", "")
    if not refresh_token:
        raise RuntimeError("No refresh token — re-authorize this account")
    tok = _token_post(tenant, {
        "client_id": client_id,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "redirect_uri": REDIRECT_URI,
        "scope": SCOPES,
    })
    return _store_tokens(account_id, tok)["access_token"]


def xoauth2_string(user: str, access_token: str) -> str:
    """Build the SASL XOAUTH2 initial-client-response (raw, NOT base64).

    imaplib.authenticate() and smtplib.auth() base64-encode the value returned
    by their auth callback, so this must stay un-encoded.
    """
    return f"user={user}\x01auth=Bearer {access_token}\x01\x01"
