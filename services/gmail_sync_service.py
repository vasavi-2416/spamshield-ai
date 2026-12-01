"""
Gmail Background Synchronization Service Architecture (Level 2 Automatic Protection)
=====================================================================================

Architecture Flow:
1. Google Cloud Pub/Sub Topic configured (e.g. projects/YOUR_PROJECT/topics/spamshield-inbox-events)
2. Grant Gmail push permissions to Pub/Sub: serviceAccount:gmail-api-push@system.gserviceaccount.com
3. Streamlit / FastAPI endpoint subscribed to Pub/Sub notifications
4. On push notification:
   - Extract historyId
   - Query Gmail history.list(startHistoryId=...)
   - Fetch newly arrived messages.get(id=...)
   - Normalize, run ML inference (TF-IDF + Naive Bayes)
   - Run Threat Intelligence heuristic analysis
   - Persist to SQLite `gmail_scans`
   - Real-time Dashboard update via database queries
"""

import os
from datetime import datetime
from typing import Dict, Any, Optional

def get_background_sync_status() -> Dict[str, Any]:
    """
    Checks the deployment status of the Google Cloud Pub/Sub background daemon.
    Returns status, topic details, and user-facing explanation.
    """
    pubsub_topic = os.environ.get("GOOGLE_PUBSUB_TOPIC", "")
    webhook_secret = os.environ.get("SPAMSHIELD_WEBHOOK_SECRET", "")
    is_deployed = bool(pubsub_topic and webhook_secret)

    return {
        "is_deployed": is_deployed,
        "pubsub_topic": pubsub_topic,
        "mode": "Google Cloud Pub/Sub Push" if is_deployed else "Client Incremental Sync",
        "message": (
            "Google Cloud Pub/Sub background listener is active."
            if is_deployed
            else "Automatic protection requires the background Gmail synchronization service to be deployed. Using on-demand incremental synchronization."
        )
    }

def setup_gmail_watch(service: Any, topic_name: str) -> Dict[str, Any]:
    """
    Calls users.watch() on Gmail API to establish push notifications to a Pub/Sub topic.
    """
    try:
        request = {
            'labelIds': ['INBOX'],
            'topicName': topic_name
        }
        res = service.users().watch(userId='me', body=request).execute()
        return {
            "success": True,
            "historyId": res.get("historyId"),
            "expiration": res.get("expiration")
        }
    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }

def stop_gmail_watch(service: Any) -> bool:
    """Stops the push notification watch on the authenticated mailbox."""
    try:
        service.users().stop(userId='me').execute()
        return True
    except Exception:
        return False
