# Google Cloud OAuth Setup Guide — SpamShield AI

> **Important Note:**
> "After the new Google Cloud OAuth client is created, update only the existing credential values. Preserve the existing OAuth/PKCE implementation."

---

## 1. Google Cloud Project
- **Recommended Project Name:** `SpamShield AI`

---

## 2. API to Enable
- **API Name:** `Gmail API`
- **Location in Console:** **APIs & Services** → **Library** → Search for **Gmail API** → Click **Enable**.

---

## 3. Google Auth Platform / OAuth Consent Screen Configuration
- **User Type:** `External`
- **App Name:** `SpamShield AI`
- **User Support Email:** Select your active Google account email address
- **Developer Contact Information:** Enter your active Google account email address
- **Exact Gmail Scope Required:**
  ```text
  https://www.googleapis.com/auth/gmail.readonly
  ```
- **Publishing Status:** `Testing`
- **Test Users:** Add the email addresses that will test the Gmail integration (including your own Google account email).

---

## 4. OAuth Client Credentials
- **Application Type:** `Web application`
- **Name:** `SpamShield AI Web Client`
- **Authorized JavaScript Origins:** None required (optional: `http://localhost:8501`)
- **EXACT Authorized Redirect URIs:**
  ```text
  http://localhost:8501
  http://localhost:8501/
  ```

---

## 5. Environment Variables & Credential Replacement
SpamShield AI loads Google OAuth credentials using the following configuration options:

### Option A: Streamlit Secrets File (Current & Recommended)
File location: `.streamlit/secrets.toml`

Replace the existing values in `.streamlit/secrets.toml` with your new credentials:
```toml
[google]
client_id = "YOUR_NEW_CLIENT_ID.apps.googleusercontent.com"
client_secret = "YOUR_NEW_CLIENT_SECRET"
redirect_uri = "http://localhost:8501"
```

### Option B: System Environment Variables
If you prefer environment variables instead of `secrets.toml`, the application reads:
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- `GOOGLE_REDIRECT_URI` (defaults to `http://localhost:8501` if unset)

Example:
```bash
export GOOGLE_CLIENT_ID="YOUR_NEW_CLIENT_ID.apps.googleusercontent.com"
export GOOGLE_CLIENT_SECRET="YOUR_NEW_CLIENT_SECRET"
export GOOGLE_REDIRECT_URI="http://localhost:8501"
```

---

## 6. Redirect URI
**`redirect_uri`**: Keep as `http://localhost:8501`.
