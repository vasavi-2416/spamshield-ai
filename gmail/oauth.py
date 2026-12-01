import os
import json
import secrets
from pathlib import Path
from typing import Dict, Any, Optional, Tuple

import streamlit as st
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow

from database.database import (
    create_oauth_transaction,
    consume_oauth_transaction,
)

GMAIL_READONLY_SCOPE = ["https://www.googleapis.com/auth/gmail.readonly"]

PROJECT_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# OAuth configuration
# ---------------------------------------------------------------------------

def get_google_oauth_config() -> Dict[str, Any]:
    """
    Retrieves Google OAuth client_id and client_secret from:
    1. Streamlit secrets (.streamlit/secrets.toml)
    2. Environment variables (GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET)
    3. client_secret JSON files in the project root
    """
    client_id     = os.environ.get("GOOGLE_CLIENT_ID", "")
    client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "")
    redirect_uri  = os.environ.get("GOOGLE_REDIRECT_URI", "http://localhost:8501")

    # 1. Check Streamlit secrets
    try:
        if hasattr(st, "secrets") and "google" in st.secrets:
            g_sec = st.secrets["google"]
            client_id     = g_sec.get("client_id", client_id)
            client_secret = g_sec.get("client_secret", client_secret)
            redirect_uri  = g_sec.get("redirect_uri", redirect_uri)
    except Exception:
        pass

    # 2. Check .streamlit/secrets.toml directly if not populated
    if not client_id or not client_secret:
        secrets_path = PROJECT_ROOT / ".streamlit" / "secrets.toml"
        if secrets_path.exists():
            try:
                import tomllib
                with open(secrets_path, "rb") as f:
                    sec_data = tomllib.load(f)
                if "google" in sec_data:
                    g_sec = sec_data["google"]
                    client_id     = g_sec.get("client_id", client_id)
                    client_secret = g_sec.get("client_secret", client_secret)
                    redirect_uri  = g_sec.get("redirect_uri", redirect_uri)
            except Exception:
                pass

    # 3. Check local client_secret*.json if not found via env/secrets
    if not client_id or not client_secret:
        for fpath in (
            list(PROJECT_ROOT.glob("client_secret*.json"))
            + list((PROJECT_ROOT / ".streamlit").glob("client_secret*.json"))
        ):
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    web        = data.get("web") or data.get("installed", {})
                    client_id  = web.get("client_id", client_id)
                    client_secret = web.get("client_secret", client_secret)
                    uris       = web.get("redirect_uris", [])
                    if uris:
                        redirect_uri = uris[0]
                    break
            except Exception:
                pass

    return {
        "client_id":     client_id.strip()    if client_id    else "",
        "client_secret": client_secret.strip() if client_secret else "",
        "redirect_uri":  redirect_uri.strip()  if redirect_uri else "http://localhost:8501",
        "is_configured": bool(client_id and client_secret),
    }


def is_gmail_configured() -> bool:
    return get_google_oauth_config()["is_configured"]


# ---------------------------------------------------------------------------
# Flow factory
# ---------------------------------------------------------------------------

def _build_client_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Returns a Google client-secrets-format dict."""
    return {
        "web": {
            "client_id":    cfg["client_id"],
            "client_secret": cfg["client_secret"],
            "auth_uri":     "https://accounts.google.com/o/oauth2/auth",
            "token_uri":    "https://oauth2.googleapis.com/token",
            "redirect_uris": [cfg["redirect_uri"]],
        }
    }


def create_oauth_flow(redirect_uri: Optional[str] = None) -> Flow:
    """
    Creates a google_auth_oauthlib Flow configured as a confidential web client.
    PKCE is explicitly disabled (autogenerate_code_verifier=False, code_verifier=None)
    because this application uses a confidential client_secret.
    """
    cfg = get_google_oauth_config()
    if not cfg["is_configured"]:
        raise ValueError(
            "Google OAuth credentials are not configured. "
            "Please supply client_id and client_secret."
        )

    r_uri = redirect_uri or cfg["redirect_uri"]
    client_config = _build_client_config({**cfg, "redirect_uri": r_uri})

    flow = Flow.from_client_config(
        client_config=client_config,
        scopes=GMAIL_READONLY_SCOPE,
        redirect_uri=r_uri,
        code_verifier=None,
        autogenerate_code_verifier=False,
    )
    # Explicitly ensure code_verifier is None so no PKCE code_challenge is generated
    flow.code_verifier = None
    return flow


# ---------------------------------------------------------------------------
# Authorization URL generation
# ---------------------------------------------------------------------------

def get_authorization_url(
    redirect_uri: Optional[str] = None,
    prompt: str = "select_account consent",
) -> Tuple[str, str]:
    """
    Generates the Google OAuth authorization URL and records the state parameter
    in the server-side database (oauth_transactions) for CSRF protection.
    No PKCE parameters are included in the URL.

    Returns
    -------
    (auth_url, state) : Tuple[str, str]
    """
    cfg = get_google_oauth_config()
    r_uri = redirect_uri or cfg["redirect_uri"]

    # Generate a cryptographically secure, random state token
    state = secrets.token_urlsafe(32)

    # Persist the transaction server-side before redirecting
    create_oauth_transaction(state=state, redirect_uri=r_uri)

    flow = create_oauth_flow(redirect_uri=r_uri)

    # Generate auth URL with state for CSRF protection; no code_challenge
    auth_url, _ = flow.authorization_url(
        access_type="offline",
        prompt=prompt,
        include_granted_scopes="true",
        state=state,
    )

    return auth_url, state


# ---------------------------------------------------------------------------
# Token exchange
# ---------------------------------------------------------------------------

def exchange_code_for_credentials(
    auth_code: str,
    state: Optional[str] = None,
    redirect_uri: Optional[str] = None,
) -> Credentials:
    """
    Exchanges the authorization code for OAuth credentials using the client_secret.
    Validates and consumes the state token from the server-side database to protect
    against CSRF and prevent replay attacks.

    Parameters
    ----------
    auth_code : str
        The authorization code returned by Google.
    state : str, optional
        The state parameter returned by Google in the callback URL.
    redirect_uri : str, optional
        Override redirect URI (if omitted, retrieved from stored transaction).

    Raises
    ------
    ValueError
        If the state is missing, invalid, or expired, or if the token exchange fails.
    """
    # 1. Validate state parameter from callback
    if not state:
        raise ValueError(
            "OAuth state parameter is missing from the callback URL. "
            "Please click 'Connect Gmail' to start a new authorization session."
        )

    # 2. Consume one-time transaction from server-side database
    txn = consume_oauth_transaction(state)
    if txn is None:
        raise ValueError(
            "OAuth authorization session has expired or is invalid. "
            "Please click 'Connect Gmail' and authorize again."
        )

    r_uri = redirect_uri or txn.get("redirect_uri")

    # 3. Create flow with client_secret and NO PKCE
    flow = create_oauth_flow(redirect_uri=r_uri)

    # 4. Exchange code for credentials
    try:
        flow.fetch_token(code=auth_code)
    except Exception as exc:
        err_str = str(exc).lower()
        if "invalid_grant" in err_str:
            raise ValueError(
                f"OAuth token exchange failed (invalid_grant). "
                f"The authorization code may have expired or already been used. "
                f"Please click 'Connect Gmail' and authorize again. "
                f"(Detail: {exc})"
            ) from exc
        if "access_denied" in err_str or "cancelled" in err_str:
            raise ValueError(
                "Gmail authorization was cancelled. "
                "Click 'Connect Gmail' again if you wish to connect your account."
            ) from exc
        raise ValueError(f"Gmail OAuth token exchange failed: {exc}") from exc

    return flow.credentials


# ---------------------------------------------------------------------------
# Credential serialization helpers
# ---------------------------------------------------------------------------

def credentials_to_dict(credentials: Credentials) -> Dict[str, Any]:
    return {
        "token":         credentials.token,
        "refresh_token": credentials.refresh_token,
        "token_uri":     credentials.token_uri,
        "client_id":     credentials.client_id,
        "client_secret": credentials.client_secret,
        "scopes":        credentials.scopes,
    }


def credentials_from_dict(d: Dict[str, Any]) -> Credentials:
    return Credentials(
        token         = d.get("token"),
        refresh_token = d.get("refresh_token"),
        token_uri     = d.get("token_uri", "https://oauth2.googleapis.com/token"),
        client_id     = d.get("client_id"),
        client_secret = d.get("client_secret"),
        scopes        = d.get("scopes", GMAIL_READONLY_SCOPE),
    )
