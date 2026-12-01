from typing import Optional, Dict, Any
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build, Resource
from googleapiclient.errors import HttpError

def build_gmail_client(credentials: Credentials) -> Resource:
    """Builds and returns the Gmail API client resource."""
    return build("gmail", "v1", credentials=credentials, cache_discovery=False)

def get_gmail_profile_email(credentials: Credentials) -> Optional[str]:
    """Retrieves the primary email address of the authenticated Gmail user."""
    try:
        service = build_gmail_client(credentials)
        profile = service.users().getProfile(userId="me").execute()
        return profile.get("emailAddress")
    except Exception:
        return None
