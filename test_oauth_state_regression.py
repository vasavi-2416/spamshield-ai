"""
OAuth State & Non-PKCE Confidential Client Regression Test Suite
================================================================
Verifies that:
  1. No PKCE code_challenge is placed into the authorization URL
  2. OAuth state is persisted server-side in the SQLite oauth_transactions table
  3. The state is single-use: consumed once and deleted (prevents replay attacks)
  4. Expired state tokens return None and cannot be exchanged
  5. Unknown or missing state parameters raise appropriate ValueErrors
  6. Concurrent OAuth flows for different users are isolated
  7. Confidential client credentials exchange works without code_verifier
  8. Credential serialization round-trip functions correctly
"""

import sys
import os
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

# Minimal st mock
class _FakeSessionState(dict):
    pass

_fake_st = MagicMock()
_fake_st.session_state = _FakeSessionState()
sys.modules.setdefault("streamlit", _fake_st)

from database.database import (
    init_db,
    get_connection,
    create_oauth_transaction,
    consume_oauth_transaction,
    cleanup_expired_oauth_transactions,
)
from gmail.oauth import (
    get_google_oauth_config,
    create_oauth_flow,
    get_authorization_url,
    exchange_code_for_credentials,
    credentials_to_dict,
    credentials_from_dict,
    GMAIL_READONLY_SCOPE,
)

PASS = "\033[92m✓ PASS\033[0m"
FAIL = "\033[91m✗ FAIL\033[0m"
_results = []


def _assert(condition: bool, name: str, detail: str = ""):
    mark = PASS if condition else FAIL
    msg = f"  {mark}  {name}"
    if not condition and detail:
        msg += f"\n         Detail: {detail}"
    print(msg)
    _results.append(condition)
    return condition


# ---------------------------------------------------------------------------
# T1 — Database initialization includes oauth_transactions table
# ---------------------------------------------------------------------------
def test_db_table_exists():
    print("\n[T1] oauth_transactions table initialization")
    init_db()
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='oauth_transactions'")
    row = cursor.fetchone()
    conn.close()
    _assert(row is not None, "oauth_transactions table exists in SQLite database")


# ---------------------------------------------------------------------------
# T2 — Server-side state creation, consumption, and replay prevention
# ---------------------------------------------------------------------------
def test_state_lifecycle_and_single_use():
    print("\n[T2] OAuth transaction state single-use and replay prevention")
    state_token = f"test_state_{int(time.time())}"
    redirect_uri = "http://localhost:8501"

    create_oauth_transaction(state_token, redirect_uri)

    # First consume: should succeed
    data = consume_oauth_transaction(state_token)
    _assert(data is not None, "first consume_oauth_transaction succeeds")
    _assert(data.get("state") == state_token, "consumed state matches inserted state")
    _assert(data.get("redirect_uri") == redirect_uri, "redirect_uri matches")

    # Second consume: must return None (replay prevented)
    replay = consume_oauth_transaction(state_token)
    _assert(replay is None, "second consume_oauth_transaction returns None (replay prevented)")


# ---------------------------------------------------------------------------
# T3 — Expired state returns None
# ---------------------------------------------------------------------------
def test_expired_state():
    print("\n[T3] Expired state validation")
    expired_state = f"expired_state_{int(time.time())}"
    conn = get_connection()
    with conn:
        conn.execute(
            "INSERT INTO oauth_transactions (state, redirect_uri, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (expired_state, "http://localhost:8501", "2020-01-01T00:00:00", "2020-01-01T00:10:00")
        )
    conn.close()

    result = consume_oauth_transaction(expired_state)
    _assert(result is None, "expired state returns None")


# ---------------------------------------------------------------------------
# T4 — Concurrent state isolation
# ---------------------------------------------------------------------------
def test_concurrent_state_isolation():
    print("\n[T4] Concurrent OAuth state isolation")
    state_a = f"state_user_a_{int(time.time())}"
    state_b = f"state_user_b_{int(time.time())}"

    create_oauth_transaction(state_a, "http://localhost:8501?user=a")
    create_oauth_transaction(state_b, "http://localhost:8501?user=b")

    # Consume User B first
    data_b = consume_oauth_transaction(state_b)
    _assert(data_b is not None and data_b["state"] == state_b, "User B state consumed independently")

    # User A state must still exist
    data_a = consume_oauth_transaction(state_a)
    _assert(data_a is not None and data_a["state"] == state_a, "User A state unaffected and consumable")


# ---------------------------------------------------------------------------
# T5 — Authorization URL contains NO code_challenge (PKCE removed)
# ---------------------------------------------------------------------------
def test_authorization_url_no_pkce():
    print("\n[T5] Authorization URL contains state and NO code_challenge")
    auth_url, state = get_authorization_url()
    _assert("state=" in auth_url, "authorization URL contains state query param")
    _assert(state in auth_url, "returned state is in authorization URL")
    _assert("code_challenge=" not in auth_url, "authorization URL contains NO code_challenge")
    _assert("code_challenge_method=" not in auth_url, "authorization URL contains NO code_challenge_method")

    # State was stored in database
    txn = consume_oauth_transaction(state)
    _assert(txn is not None, "generated state was persisted in DB and is consumable")


# ---------------------------------------------------------------------------
# T6 — exchange_code_for_credentials validates state and uses client_secret without PKCE
# ---------------------------------------------------------------------------
def test_token_exchange_flow():
    print("\n[T6] exchange_code_for_credentials state validation and client_secret flow")

    # Case A: Missing state parameter
    raised = False
    try:
        exchange_code_for_credentials("AUTH_CODE_123", state="")
    except ValueError as e:
        raised = True
        _assert("missing" in str(e).lower(), "missing state raises ValueError", str(e))
    _assert(raised, "ValueError raised when state is empty")

    # Case B: Invalid / expired state
    raised_invalid = False
    try:
        exchange_code_for_credentials("AUTH_CODE_123", state="NON_EXISTENT_STATE")
    except ValueError as e:
        raised_invalid = True
        _assert("expired or is invalid" in str(e).lower(), "invalid state raises ValueError", str(e))
    _assert(raised_invalid, "ValueError raised when state is invalid")

    # Case C: Valid state exchange (mocked Google fetch_token)
    state_valid = f"valid_state_{int(time.time())}"
    create_oauth_transaction(state_valid, "http://localhost:8501")

    captured = {}
    def fake_create_flow(redirect_uri=None):
        flow = MagicMock()
        flow.code_verifier = None
        from google.oauth2.credentials import Credentials
        fake_creds = MagicMock(spec=Credentials)
        fake_creds.token = "mock_access_token"
        fake_creds.refresh_token = "mock_refresh_token"
        fake_creds.token_uri = "https://oauth2.googleapis.com/token"
        fake_creds.client_id = "test_cid"
        fake_creds.client_secret = "test_csec"
        fake_creds.scopes = GMAIL_READONLY_SCOPE
        flow.credentials = fake_creds

        def fake_fetch_token(code=None, **kwargs):
            captured["code"] = code
            captured["kwargs"] = kwargs
            captured["code_verifier_on_flow"] = flow.code_verifier
            return {"access_token": "mock_access_token"}

        flow.fetch_token.side_effect = fake_fetch_token
        return flow

    with patch("gmail.oauth.create_oauth_flow", side_effect=fake_create_flow):
        creds = exchange_code_for_credentials("GOOGLE_CODE_456", state=state_valid)

    _assert(creds.token == "mock_access_token", "exchange returned valid credentials")
    _assert(captured.get("code") == "GOOGLE_CODE_456", "auth code was passed to fetch_token")
    _assert(captured.get("code_verifier_on_flow") is None, "flow.code_verifier was None (no PKCE)")
    _assert(consume_oauth_transaction(state_valid) is None, "state was consumed and is now gone")


# ---------------------------------------------------------------------------
# T7 — Credentials serialization round-trip
# ---------------------------------------------------------------------------
def test_credentials_roundtrip():
    print("\n[T7] Credentials serialization round-trip")
    from google.oauth2.credentials import Credentials
    creds = Credentials(
        token="tok123",
        refresh_token="rtok456",
        token_uri="https://oauth2.googleapis.com/token",
        client_id="cid",
        client_secret="csec",
        scopes=GMAIL_READONLY_SCOPE,
    )
    d = credentials_to_dict(creds)
    restored = credentials_from_dict(d)
    _assert(restored.token == "tok123", "token round-trips")
    _assert(restored.refresh_token == "rtok456", "refresh_token round-trips")
    _assert(restored.client_id == "cid", "client_id round-trips")
    _assert(restored.client_secret == "csec", "client_secret round-trips")
    _assert(restored.scopes == GMAIL_READONLY_SCOPE, "scopes round-trip")


def main():
    print("=" * 65)
    print("SPAMSHIELD AI — OAUTH STATE & CONFIDENTIAL CLIENT TEST SUITE")
    print("=" * 65)

    test_db_table_exists()
    test_state_lifecycle_and_single_use()
    test_expired_state()
    test_concurrent_state_isolation()
    test_authorization_url_no_pkce()
    test_token_exchange_flow()
    test_credentials_roundtrip()

    passed = sum(_results)
    total = len(_results)
    print()
    print("=" * 65)
    if passed == total:
        print(f"\033[92mALL {total} TESTS PASSED SUCCESSFULLY!\033[0m")
    else:
        failed = total - passed
        print(f"\033[91m{failed} of {total} TESTS FAILED\033[0m")
    print("=" * 65)
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
