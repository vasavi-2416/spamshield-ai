import os
import re
import html
import base64
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

import streamlit as st
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

# Minimum required Google OAuth Scope: Strictly READ-ONLY
GMAIL_READONLY_SCOPE = ["https://www.googleapis.com/auth/gmail.readonly"]

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def get_google_oauth_config() -> Dict[str, Any]:
    """
    Retrieves Google OAuth client_id and client_secret from:
    1. Streamlit secrets (st.secrets["google"])
    2. Environment variables (GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET)
    3. client_secret.json / credentials.json if present
    """
    client_id = os.environ.get("GOOGLE_CLIENT_ID", "")
    client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "")
    redirect_uri = os.environ.get("GOOGLE_REDIRECT_URI", "http://localhost:8501")

    # Check Streamlit secrets
    try:
        if hasattr(st, "secrets") and "google" in st.secrets:
            g_sec = st.secrets["google"]
            client_id = g_sec.get("client_id", client_id)
            client_secret = g_sec.get("client_secret", client_secret)
            redirect_uri = g_sec.get("redirect_uri", redirect_uri)
    except Exception:
        pass

    # Check local credentials JSON if env vars were not populated
    if not client_id or not client_secret:
        for fname in ["client_secret.json", "credentials.json", ".streamlit/client_secret.json"]:
            fpath = PROJECT_ROOT / fname
            if fpath.exists():
                try:
                    import json
                    with open(fpath, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        web_or_installed = data.get("web") or data.get("installed", {})
                        client_id = web_or_installed.get("client_id", client_id)
                        client_secret = web_or_installed.get("client_secret", client_secret)
                        uris = web_or_installed.get("redirect_uris", [])
                        if uris:
                            redirect_uri = uris[0]
                        break
                except Exception:
                    pass

    return {
        "client_id": client_id.strip() if client_id else "",
        "client_secret": client_secret.strip() if client_secret else "",
        "redirect_uri": redirect_uri.strip() if redirect_uri else "http://localhost:8501",
        "is_configured": bool(client_id and client_secret)
    }


def is_gmail_configured() -> bool:
    """Returns True if Google OAuth credentials are ready for authorization."""
    return get_google_oauth_config()["is_configured"]


def create_oauth_flow(redirect_uri: Optional[str] = None) -> Flow:
    """
    Constructs Google OAuth 2.0 Flow with strict read-only scope.
    """
    cfg = get_google_oauth_config()
    if not cfg["is_configured"]:
        raise ValueError("Google OAuth credentials are not configured.")

    r_uri = redirect_uri or cfg["redirect_uri"]

    client_config = {
        "web": {
            "client_id": cfg["client_id"],
            "client_secret": cfg["client_secret"],
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "redirect_uris": [r_uri]
        }
    }

    flow = Flow.from_client_config(
        client_config=client_config,
        scopes=GMAIL_READONLY_SCOPE,
        redirect_uri=r_uri
    )
    return flow


PKCE_STORAGE_FILE = PROJECT_ROOT / "data" / ".oauth_pkce.json"


def save_pkce_verifier(state: str, verifier: str) -> None:
    """Persists PKCE code_verifier keyed by OAuth state to survive browser redirects."""
    try:
        data = {}
        if PKCE_STORAGE_FILE.exists():
            import json
            with open(PKCE_STORAGE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        data[state] = verifier
        import json
        PKCE_STORAGE_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(PKCE_STORAGE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except Exception:
        pass


def get_pkce_verifier(state: str) -> Optional[str]:
    """Retrieves persisted PKCE code_verifier for given OAuth state."""
    try:
        if PKCE_STORAGE_FILE.exists():
            import json
            with open(PKCE_STORAGE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data.get(state)
    except Exception:
        pass
    return None


def clear_pkce_verifier(state: str) -> None:
    """Removes used PKCE code_verifier from local storage."""
    try:
        if PKCE_STORAGE_FILE.exists():
            import json
            with open(PKCE_STORAGE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if state in data:
                del data[state]
                with open(PKCE_STORAGE_FILE, "w", encoding="utf-8") as f:
                    json.dump(data, f)
    except Exception:
        pass


def get_authorization_url(redirect_uri: Optional[str] = None) -> Tuple[str, str, str]:
    """
    Generates authorization URL, state token, and PKCE code_verifier.
    The code_verifier is persisted in both memory and local storage keyed by state.
    Returns: (auth_url, state, code_verifier)
    """
    flow = create_oauth_flow(redirect_uri)
    auth_url, state = flow.authorization_url(
        access_type="offline",
        include_granted_scopes="true",
        prompt="consent"
    )
    code_verifier = flow.code_verifier
    if state and code_verifier:
        save_pkce_verifier(state, code_verifier)
    return auth_url, state, code_verifier


def exchange_code_for_credentials(
    code: str,
    code_verifier: Optional[str] = None,
    state: Optional[str] = None,
    redirect_uri: Optional[str] = None
) -> Credentials:
    """
    Exchanges OAuth authorization code for Google credentials.
    Retrieves the code_verifier from memory, session_state, or state-keyed store.
    """
    if not code_verifier and state:
        code_verifier = get_pkce_verifier(state)

    if not code_verifier:
        try:
            if hasattr(st, "session_state") and "gmail_code_verifier" in st.session_state:
                code_verifier = st.session_state.get("gmail_code_verifier")
        except Exception:
            pass

    flow = create_oauth_flow(redirect_uri)
    if code_verifier:
        flow.code_verifier = code_verifier
    flow.fetch_token(code=code, code_verifier=code_verifier)
    if state:
        clear_pkce_verifier(state)
    return flow.credentials


def credentials_to_dict(credentials: Credentials) -> Dict[str, Any]:
    """Safely converts credentials to serializable dictionary for session cache."""
    return {
        "token": credentials.token,
        "refresh_token": credentials.refresh_token,
        "token_uri": credentials.token_uri,
        "client_id": credentials.client_id,
        "client_secret": credentials.client_secret,
        "scopes": credentials.scopes
    }


def credentials_from_dict(data: Dict[str, Any]) -> Credentials:
    """Reconstructs Credentials object from cached dictionary."""
    return Credentials(
        token=data.get("token"),
        refresh_token=data.get("refresh_token"),
        token_uri=data.get("token_uri", "https://oauth2.googleapis.com/token"),
        client_id=data.get("client_id"),
        client_secret=data.get("client_secret"),
        scopes=data.get("scopes", GMAIL_READONLY_SCOPE)
    )


def build_gmail_client(credentials: Credentials) -> Any:
    """Instantiates the official Gmail API service client."""
    return build("gmail", "v1", credentials=credentials, cache_discovery=False)


def get_gmail_profile_email(service: Any) -> str:
    """Retrieves authenticated user's Gmail address."""
    try:
        profile = service.users().getProfile(userId="me").execute()
        return profile.get("emailAddress", "Connected User")
    except Exception:
        return "Connected User"


def html_to_clean_text(html_content: str) -> str:
    """
    Converts HTML email body into clean, readable text.
    Strips scripts, styles, and tags while preserving line breaks.
    """
    if not html_content:
        return ""

    # Remove script and style elements
    text = re.sub(r'<(script|style|head)[^>]*>.*?</\1>', '', html_content, flags=re.DOTALL | re.IGNORECASE)
    
    # Replace block breaks with newlines
    text = re.sub(r'<(br|p|div|tr)[^>]*>', '\n', text, flags=re.IGNORECASE)
    
    # Strip all remaining tags
    text = re.sub(r'<[^>]+>', ' ', text)
    
    # Unescape HTML entities
    text = html.unescape(text)
    
    # Collapse multiple spaces and blank lines
    text = re.sub(r'[ \t]+', ' ', text)
    text = re.sub(r'\n\s*\n', '\n\n', text)
    return text.strip()


def extract_payload_body(payload: Dict[str, Any]) -> str:
    """
    Recursively extracts plain text or HTML body from a Gmail message payload.
    Handles base64url decoding across multipart MIME types.
    """
    mime_type = payload.get("mimeType", "")
    body_data = payload.get("body", {}).get("data")

    # If direct text part
    if body_data and mime_type in ["text/plain", "text/html"]:
        try:
            decoded = base64.urlsafe_b64decode(body_data).decode("utf-8", errors="replace")
            if mime_type == "text/html":
                return html_to_clean_text(decoded)
            return decoded.strip()
        except Exception:
            return ""

    # If multipart, search parts recursively
    parts = payload.get("parts", [])
    plain_text_parts = []
    html_parts = []

    for part in parts:
        p_mime = part.get("mimeType", "")
        p_data = part.get("body", {}).get("data")

        if p_data:
            try:
                decoded = base64.urlsafe_b64decode(p_data).decode("utf-8", errors="replace")
                if p_mime == "text/plain":
                    plain_text_parts.append(decoded.strip())
                elif p_mime == "text/html":
                    html_parts.append(html_to_clean_text(decoded))
            except Exception:
                pass
        elif "parts" in part:
            sub_text = extract_payload_body(part)
            if sub_text:
                plain_text_parts.append(sub_text)

    if plain_text_parts:
        return "\n\n".join(plain_text_parts)
    elif html_parts:
        return "\n\n".join(html_parts)
    
    return ""


def list_recent_gmail_messages(service: Any, max_results: int = 20, query: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Lists recent message IDs and thread IDs from the user's Gmail inbox.
    """
    try:
        kwargs = {
            "userId": "me",
            "maxResults": min(100, max(1, max_results)),
            "labelIds": ["INBOX"]
        }
        if query and query.strip():
            kwargs["q"] = query.strip()
        response = service.users().messages().list(**kwargs).execute()
        return response.get("messages", [])
    except HttpError as e:
        raise RuntimeError(f"Gmail API error listing messages: {str(e)}")
    except Exception as e:
        raise RuntimeError(f"Failed to fetch Gmail messages: {str(e)}")


def get_gmail_message_details(service: Any, msg_id: str) -> Dict[str, Any]:
    """
    Fetches full metadata, sender, subject, date, and extracted text body for a message.
    """
    try:
        msg = service.users().messages().get(
            userId="me",
            id=msg_id,
            format="full"
        ).execute()

        payload = msg.get("payload", {})
        headers = payload.get("headers", [])

        header_map = {}
        for h in headers:
            header_map[h.get("name", "").lower()] = h.get("value", "")

        sender = header_map.get("from", "Unknown Sender")
        subject = header_map.get("subject", "(No Subject)")
        date_str = header_map.get("date", "Unknown Date")
        to_str = header_map.get("to", "")

        # Extract readable body
        body_text = extract_payload_body(payload)
        if not body_text:
            body_text = msg.get("snippet", "")
            if not body_text:
                body_text = "Email body could not be extracted."

        snippet = msg.get("snippet", "")
        if not snippet:
            snippet = body_text[:120] + "..." if len(body_text) > 120 else body_text

        return {
            "id": msg_id,
            "thread_id": msg.get("threadId", ""),
            "sender": sender,
            "to": to_str,
            "subject": subject,
            "date": date_str,
            "body": body_text,
            "snippet": snippet
        }
    except Exception as e:
        return {
            "id": msg_id,
            "thread_id": "",
            "sender": "Unknown Sender",
            "to": "",
            "subject": "(Error retrieving message)",
            "date": "Unknown Date",
            "body": f"Email body could not be extracted: {str(e)}",
            "snippet": f"Error: {str(e)}"
        }
