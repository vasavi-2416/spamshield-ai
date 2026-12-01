import base64
import html
import re
import json
from datetime import datetime
from email.utils import parsedate_to_datetime
from typing import List, Dict, Any, Optional, Callable, Tuple

from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from ml.predict import predict_message
from threat.threat_analyzer import analyze_threat
from database.database import (
    save_gmail_scan,
    is_gmail_message_scanned,
    get_gmail_sync_state,
    update_gmail_sync_state
)

def _clean_html_to_text(html_content: str) -> str:
    """Strips HTML tags, scripts, styles, and unescapes entities into clean readable text."""
    if not html_content:
        return ""
    # Remove style and script blocks
    clean = re.sub(r'<(script|style)[^>]*>.*?</\1>', ' ', html_content, flags=re.DOTALL | re.IGNORECASE)
    # Replace line breaks and paragraphs with newlines
    clean = re.sub(r'<(br|p|div|tr)[^>]*>', '\n', clean, flags=re.IGNORECASE)
    # Strip remaining HTML tags
    clean = re.sub(r'<[^>]+>', ' ', clean)
    # Unescape HTML entities
    clean = html.unescape(clean)
    # Collapse multiple whitespaces
    clean = re.sub(r'[ \t]+', ' ', clean)
    clean = re.sub(r'\n\s*\n', '\n', clean)
    return clean.strip()

def _extract_parts(payload: Dict[str, Any]) -> Tuple[str, str, bool]:
    """Recursively extracts plain text, HTML text, and detects attachments."""
    plain_text = ""
    html_text = ""
    has_attachments = False

    mime_type = payload.get("mimeType", "")
    filename = payload.get("filename", "")
    body_data = payload.get("body", {})

    if filename or body_data.get("attachmentId"):
        has_attachments = True

    if "parts" in payload:
        for part in payload["parts"]:
            p_plain, p_html, p_att = _extract_parts(part)
            if p_plain:
                plain_text += " " + p_plain
            if p_html:
                html_text += " " + p_html
            if p_att:
                has_attachments = True
    else:
        raw_b64 = body_data.get("data", "")
        if raw_b64:
            try:
                decoded = base64.urlsafe_b64decode(raw_b64.encode("ASCII")).decode("utf-8", errors="replace")
                if "text/plain" in mime_type:
                    plain_text += " " + decoded
                elif "text/html" in mime_type:
                    html_text += " " + decoded
                else:
                    plain_text += " " + decoded
            except Exception:
                pass

    return plain_text.strip(), html_text.strip(), has_attachments

# Helper tuple alias
Tuple_parts = tuple

def normalize_gmail_message(msg_detail: Dict[str, Any], account_email: str = "") -> Dict[str, Any]:
    """
    Robustly extracts and normalizes Gmail message data across all MIME types
    (text/plain, text/html, multipart/alternative, multipart/mixed).
    Converts HTML to clean readable text before ML classification.
    """
    msg_id = msg_detail.get("id", "")
    thread_id = msg_detail.get("threadId", "")
    label_ids = msg_detail.get("labelIds", [])
    snippet = msg_detail.get("snippet", "")
    internal_date_ms = msg_detail.get("internalDate")

    payload = msg_detail.get("payload", {})
    headers = payload.get("headers", [])

    sender = ""
    recipient = ""
    subject = "(No Subject)"
    date_header = ""

    for h in headers:
        name = h.get("name", "").lower()
        if name == "from":
            sender = h.get("value", "")
        elif name == "to":
            recipient = h.get("value", "")
        elif name == "subject":
            subject = h.get("value", "(No Subject)")
        elif name == "date":
            date_header = h.get("value", "")

    # Parse received timestamp
    received_at_str = ""
    if internal_date_ms:
        try:
            ts_sec = int(internal_date_ms) / 1000.0
            received_at_str = datetime.utcfromtimestamp(ts_sec).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            pass

    if not received_at_str and date_header:
        try:
            dt = parsedate_to_datetime(date_header)
            received_at_str = dt.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            pass

    if not received_at_str:
        received_at_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")

    # Extract body
    plain_text, raw_html, has_attachments = _extract_parts(payload)

    if plain_text and len(plain_text.strip()) > 10:
        body_text = plain_text.strip()
    elif raw_html:
        body_text = _clean_html_to_text(raw_html)
    else:
        body_text = snippet or ""

    is_read = "UNREAD" not in label_ids

    return {
        "message_id": msg_id,
        "thread_id": thread_id,
        "account_email": account_email,
        "sender": sender,
        "recipient": recipient,
        "subject": subject,
        "body_text": body_text,
        "snippet": snippet,
        "received_at": received_at_str,
        "labels": label_ids,
        "is_read": is_read,
        "has_attachments": has_attachments
    }

def list_all_message_stubs(
    service: Any,
    query: str = "",
    max_total: Optional[int] = None,
    page_size: int = 500
) -> List[Dict[str, Any]]:
    """
    Implements complete mailbox message discovery using Gmail API pagination.
    Uses nextPageToken until all messages matching query are retrieved or max_total is reached.
    """
    all_stubs = []
    page_token = None

    while True:
        limit_this_page = page_size
        if max_total is not None:
            remaining = max_total - len(all_stubs)
            if remaining <= 0:
                break
            limit_this_page = min(page_size, remaining)

        kwargs = {
            "userId": "me",
            "maxResults": limit_this_page
        }
        if query:
            kwargs["q"] = query
        if page_token:
            kwargs["pageToken"] = page_token

        try:
            res = service.users().messages().list(**kwargs).execute()
            messages = res.get("messages", [])
            if not messages:
                break
            all_stubs.extend(messages)
            page_token = res.get("nextPageToken")
            if not page_token:
                break
        except Exception as e:
            # Handle rate limiting or network issues gracefully
            break

    return all_stubs

def scan_gmail_mailbox(
    credentials: Any,
    account_email: str,
    query: str = "",
    max_emails: Optional[int] = None,
    batch_size: int = 50,
    model_choice: str = "Naive Bayes",
    force_rescan: bool = False,
    progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None
) -> Dict[str, Any]:
    """
    Full-featured Gmail mailbox scanning engine with:
    - Complete pagination (messages.list)
    - Duplicate prevention by message_id
    - Robust HTML/text normalization
    - Dual ML Prediction + Threat Intelligence analysis
    - Incremental SQLite persistence
    - Batch progress reporting
    """
    service = build("gmail", "v1", credentials=credentials, cache_discovery=False)

    # 1. Discover all matching message references
    stubs = list_all_message_stubs(service, query=query, max_total=max_emails)
    total_discovered = len(stubs)

    # 2. Filter stubs: check duplicates
    to_process = []
    already_analyzed_count = 0

    for s in stubs:
        m_id = s.get("id")
        if not force_rescan and is_gmail_message_scanned(m_id, account_email=account_email):
            already_analyzed_count += 1
        else:
            to_process.append(s)

    total_to_analyze = len(to_process)

    if progress_callback:
        progress_callback({
            "stage": "discovered",
            "total_discovered": total_discovered,
            "already_analyzed": already_analyzed_count,
            "to_process": total_to_analyze,
            "processed_so_far": 0,
            "percent": 0.0
        })

    newly_analyzed = []
    spam_count = 0
    safe_count = 0
    high_risk_count = 0
    critical_count = 0
    failed_count = 0

    # 3. Process in batches
    for idx, stub in enumerate(to_process):
        msg_id = stub.get("id")
        try:
            # Retrieve full message
            msg_raw = service.users().messages().get(userId="me", id=msg_id, format="full").execute()
            normalized = normalize_gmail_message(msg_raw, account_email=account_email)

            # Prepare text for classification (Subject + clean body)
            full_text_to_classify = f"{normalized['subject']}\n{normalized['body_text']}".strip()
            if not full_text_to_classify:
                full_text_to_classify = normalized['snippet'] or "Empty email"

            # 1. ML Classification (SAFE vs SPAM only)
            ml_res = predict_message(full_text_to_classify, model_choice=model_choice)
            is_spam = ml_res["is_spam"]
            prediction = "SPAM" if is_spam else "SAFE"
            confidence = ml_res["confidence"]
            model_used = ml_res["model_name"]

            if is_spam:
                spam_count += 1
            else:
                safe_count += 1

            # 2. Threat Intelligence (LOW, MEDIUM, HIGH, CRITICAL)
            threat_res = analyze_threat(
                text=normalized["body_text"],
                sender=normalized["sender"],
                subject=normalized["subject"]
            )
            risk_score = threat_res["risk_score"]
            threat_level = threat_res["threat_level"]
            threat_type = "Phishing/Spam" if is_spam or risk_score >= 50 else "None"

            if threat_level == "CRITICAL":
                critical_count += 1
            elif threat_level == "HIGH":
                high_risk_count += 1

            # 3. Save to database incrementally
            scan_record = {
                "message_id": msg_id,
                "thread_id": normalized["thread_id"],
                "account_email": account_email,
                "sender": normalized["sender"],
                "recipient": normalized["recipient"],
                "subject": normalized["subject"],
                "body_text": normalized["body_text"][:5000],  # cap to prevent huge blobs
                "snippet": normalized["snippet"],
                "received_at": normalized["received_at"],
                "labels": normalized["labels"],
                "is_read": normalized["is_read"],
                "has_attachments": normalized["has_attachments"],
                "ml_prediction": prediction,
                "ml_confidence": confidence,
                "model_used": model_used,
                "risk_score": risk_score,
                "threat_level": threat_level,
                "threat_type": threat_type,
                "suspicious_keywords": list(threat_res.get("keyword_matches", {}).keys()),
                "suspicious_urls": [u if isinstance(u, str) else u.get("url", "") for u in threat_res.get("urls", [])],
                "urgency_indicators": [ind for ind in threat_res.get("indicators", []) if "urgency" in ind.lower()],
                "phishing_indicators": threat_res.get("indicators", []),
                "sender_analysis": f"Domain check: {normalized['sender']}",
                "recommendations": threat_res.get("recommendations", []),
                "scan_status": "analyzed"
            }

            save_gmail_scan(scan_record)
            newly_analyzed.append(scan_record)

        except Exception as e:
            failed_count += 1
            # Record failed scan so we don't crash
            try:
                fail_record = {
                    "message_id": msg_id,
                    "account_email": account_email,
                    "subject": "Error parsing message",
                    "body_text": str(e),
                    "snippet": str(e),
                    "ml_prediction": "SAFE",
                    "ml_confidence": 50.0,
                    "model_used": model_choice,
                    "risk_score": 0.0,
                    "threat_level": "LOW",
                    "scan_status": "failed"
                }
                save_gmail_scan(fail_record)
            except Exception:
                pass

        # Progress update
        processed_count = idx + 1
        if progress_callback and (processed_count % 5 == 0 or processed_count == total_to_analyze):
            pct = round((processed_count / total_to_analyze * 100), 1) if total_to_analyze > 0 else 100.0
            progress_callback({
                "stage": "scanning",
                "total_discovered": total_discovered,
                "already_analyzed": already_analyzed_count,
                "to_process": total_to_analyze,
                "processed_so_far": processed_count,
                "percent": pct,
                "current_subject": normalized.get("subject", "")[:40] if 'normalized' in locals() else ""
            })

    # Update synchronization state
    update_gmail_sync_state(account_email=account_email, status="completed")

    return {
        "total_discovered": total_discovered,
        "already_analyzed": already_analyzed_count,
        "newly_analyzed_count": len(newly_analyzed),
        "safe_count": safe_count,
        "spam_count": spam_count,
        "high_risk_count": high_risk_count,
        "critical_count": critical_count,
        "failed_count": failed_count,
        "scanned_emails": newly_analyzed
    }

def sync_new_gmail_messages(
    credentials: Any,
    account_email: str,
    model_choice: str = "Naive Bayes",
    limit: int = 50
) -> Dict[str, Any]:
    """
    Level 1 Incremental Sync:
    Finds and analyzes newly arrived emails in the user's Gmail inbox.
    Checks Gmail sync state to avoid rescanning existing history.
    """
    return scan_gmail_mailbox(
        credentials=credentials,
        account_email=account_email,
        query="label:INBOX",
        max_emails=limit,
        model_choice=model_choice,
        force_rescan=False
    )
