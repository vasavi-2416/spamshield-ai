import re
import urllib.parse
from typing import Dict, Any, List, Optional

# Known URL shortener domains commonly used to conceal malicious links
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "bit.do", "shorturl.at",
    "tiny.cc", "cutt.ly", "rebrand.ly", "clck.ru", "rb.gy"
}

# Free / consumer email domains commonly abused for impersonation
FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "aol.com", "icloud.com", "mail.com", "protonmail.com", "zoho.com", "yandex.com"
}

# Highly abused or high-risk top-level domains
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".buzz", ".club", ".work", ".cam", ".rest", ".fit", ".surf", ".monster"
}

# Major targeted brands with expected official root domains
PROTECTED_BRANDS = {
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.in"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "office.com", "live.com", "outlook.com"],
    "netflix": ["netflix.com"],
    "google": ["google.com", "accounts.google.com"],
    "chase": ["chase.com"],
    "bank of america": ["bankofamerica.com"],
    "wells fargo": ["wellsfargo.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
}

# Keyword categories for pattern discovery
KEYWORD_CATEGORIES = {
    "Urgency": [
        "urgent", "immediately", "act now", "action required", "within 24 hours",
        "final warning", "account will be closed", "limited time", "critical update",
        "respond immediately", "time sensitive", "prompt attention", "account suspended",
        "claim now", "expires", "immediate action"
    ],
    "Financial & Lottery": [
        "wire transfer", "payment", "crypto", "bitcoin", "lottery", "prize", "cash prize",
        "claim your reward", "won a cash prize", "direct deposit", "billing statement",
        "compensation", "unclaimed funds", "million dollars", "reward", "winner", "won a"
    ],
    "Credentials & Auth": [
        "password", "login credentials", "verify password", "reset password",
        "sign in here", "security pin", "passcode", "auth code", "log in to confirm",
        "re-enter password", "update account details", "verify your account", "verify your identity"
    ],
    "Security Alerts": [
        "security alert", "suspicious activity", "unauthorized access", "breach detected",
        "account locked", "unusual sign-in", "identity verification", "deactivation notice"
    ]
}

# Phishing heuristic patterns
PHISHING_PATTERNS = [
    {
        "name": "Credential Harvesting",
        "keywords": ["password", "login credentials", "reset your password", "confirm password", "enter credentials", "verify your account", "update account", "confirm identity"],
        "description": "Explicitly requests recipient credentials or login access."
    },
    {
        "name": "Urgent Account Suspension",
        "keywords": ["account suspended", "suspended within 24 hours", "account will be closed", "immediate verification required", "account locked", "urgent:", "urgent action"],
        "description": "Uses fear and urgency to coerce recipient into hasty action."
    },
    {
        "name": "Financial Solicitation / Prize Scam",
        "keywords": ["lottery prize", "won cash", "cash prize", "wire transfer", "unclaimed funds", "claim your prize", "claim now", "won a", "prize", "bitcoin payment", "lottery winner", "claim reward"],
        "description": "Promises unsolicited financial windfalls or demands emergency wire transfers."
    },
    {
        "name": "MFA / OTP Interception",
        "keywords": ["security code", "one-time pin", "otp code", "2fa code", "verification code"],
        "description": "Solicits multi-factor authentication or one-time passcodes."
    },
    {
        "name": "Malicious Link Coercion",
        "keywords": ["click here", "click the link below", "open link", "follow this url", "confirm link", "claim now at", "claim at"],
        "description": "Pressures user to open unverified external links."
    }
]

# Social engineering tactics
SOCIAL_ENGINEERING_INDICATORS = [
    {"type": "Authority Pretexting", "phrases": ["it department", "security team", "administrator", "system alert", "official notice", "support desk"]},
    {"type": "Urgency & Fear", "phrases": ["urgent", "immediate action required", "within 24 hours", "account terminated", "legal action", "final warning", "act now"]},
    {"type": "Greed & Opportunity", "phrases": ["congratulations", "you won", "won a", "cash prize", "exclusive reward", "claim 1000", "free gift card", "lottery winner", "claim your prize", "prize"]},
    {"type": "False Familiarity", "phrases": ["per our conversation", "as discussed earlier", "attached invoice for your order", "your package delivery"]}
]

def extract_urls(text: str) -> List[Dict[str, Any]]:
    """
    Extracts URLs from email body and inspects domains, TLDs, and shortening services.
    """
    url_pattern = re.compile(r'(https?://[^\s<>"]+|www\.[^\s<>"]+)', re.IGNORECASE)
    matches = url_pattern.findall(text)
    results = []

    for raw_url in matches:
        clean = raw_url.rstrip('.,!?;:)]}')
        normalized = clean if clean.startswith(("http://", "https://")) else f"http://{clean}"
        try:
            parsed = urllib.parse.urlparse(normalized)
            hostname = (parsed.hostname or "").lower()
            is_ip = bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname))
            is_shortened = any(hostname == s or hostname.endswith(f".{s}") for s in SHORTENER_DOMAINS)
            is_suspicious_tld = any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS)

            results.append({
                "url": clean,
                "domain": hostname,
                "is_ip": is_ip,
                "is_shortened": is_shortened,
                "is_suspicious_tld": is_suspicious_tld,
                "scheme": parsed.scheme
            })
        except Exception:
            results.append({
                "url": clean,
                "domain": "unknown",
                "is_ip": False,
                "is_shortened": False,
                "is_suspicious_tld": False,
                "scheme": "http"
            })
    return results

def check_brand_impersonation(text: str, sender_email: str = "") -> List[Dict[str, Any]]:
    """
    Detects if well-known brands are cited in the body while the sender email
    or embedded URLs originate from unauthorized non-official domains.
    """
    detected_brands = []
    text_lower = text.lower()
    sender_domain = sender_email.split("@")[-1].lower() if "@" in sender_email else ""

    for brand, legitimate_domains in PROTECTED_BRANDS.items():
        if brand in text_lower:
            # Check if sender matches legitimate domains
            sender_authorized = any(sender_domain == d or sender_domain.endswith(f".{d}") for d in legitimate_domains)
            detected_brands.append({
                "brand": brand.title(),
                "claimed_brand": brand,
                "legitimate_domains": legitimate_domains,
                "sender_matches_brand": sender_authorized if sender_domain else None,
                "is_impersonation_risk": (not sender_authorized) if sender_domain else True
            })
    return detected_brands

def analyze_sender(sender_str: str) -> Dict[str, Any]:
    """
    Heuristically checks sender string for spoofing indicators, free email misuse,
    and display name inconsistencies.
    """
    sender_str = str(sender_str) if sender_str else ""
    if not sender_str:
        return {"sender_provided": False, "risk_flags": [], "domain": "", "is_free_email": False}

    risk_flags = []
    # Extract email from format 'Display Name <email@domain.com>'
    email_match = re.search(r'<([^>]+)>', sender_str)
    email_addr = email_match.group(1).lower() if email_match else sender_str.strip().lower()
    domain = email_addr.split("@")[-1] if "@" in email_addr else ""

    is_free = domain in FREE_EMAIL_DOMAINS
    # Display name mismatch (e.g. display name says "PayPal Support" but email is "@gmail.com")
    display_name = sender_str.split("<")[0].strip() if "<" in sender_str else ""
    if display_name and is_free:
        for brand in PROTECTED_BRANDS:
            if brand in display_name.lower():
                risk_flags.append(f"Brand spoofing: Display name claims '{display_name}' but sent from free provider '{domain}'.")

    if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        risk_flags.append(f"Sender domain '{domain}' uses a high-risk TLD.")

    return {
        "sender_provided": True,
        "raw": sender_str,
        "email": email_addr,
        "domain": domain,
        "display_name": display_name,
        "is_free_email": is_free,
        "risk_flags": risk_flags
    }

def analyze_threat(text: str = "", sender: str = "", subject: str = "", message: str = "") -> Dict[str, Any]:
    """
    Primary Threat Intelligence Analysis Engine.
    Executes 9 deterministic security checks and calculates a 0-100 risk score:
    1. Suspicious Keywords
    2. Urgency Indicators
    3. Phishing Indicators
    4. Suspicious URLs
    5. Shortened URLs
    6. Suspicious Domains
    7. Sender Analysis
    8. Social Engineering Patterns
    9. Brand Impersonation
    """
    body_content = text or message or ""
    combined_text = f"{subject}\n{body_content}".strip()
    combined_lower = combined_text.lower()

    risk_score = 0.0
    detected_indicators = []

    # 1. Suspicious Keywords by Category
    keyword_matches = {}
    for category, words in KEYWORD_CATEGORIES.items():
        found = [w for w in words if w in combined_lower]
        if found:
            keyword_matches[category] = found
            pts = min(16.0, len(found) * 4.0)
            risk_score += pts
            detected_indicators.append(f"{category} terms detected ({len(found)} terms: {', '.join(found[:3])})")

    # 2. Phishing Patterns
    matched_patterns = []
    for pat in PHISHING_PATTERNS:
        matched_kw = [k for k in pat["keywords"] if k in combined_lower]
        if matched_kw:
            matched_patterns.append({"pattern": pat["name"], "matches": matched_kw, "desc": pat["description"]})
            risk_score += 20.0
            detected_indicators.append(f"Phishing pattern: {pat['name']}")

    # 3. URL Extraction & Inspection
    urls = extract_urls(combined_text)
    shortened_urls = [u for u in urls if u["is_shortened"]]
    ip_urls = [u for u in urls if u["is_ip"]]
    suspicious_tld_urls = [u for u in urls if u["is_suspicious_tld"]]

    if shortened_urls:
        risk_score += min(30.0, len(shortened_urls) * 20.0)
        detected_indicators.append(f"{len(shortened_urls)} shortened/obfuscated link(s) found ({', '.join([u['domain'] for u in shortened_urls[:3]])})")

    if ip_urls:
        risk_score += 30.0
        detected_indicators.append(f"Direct IP link detected ({ip_urls[0]['domain']}), bypassing domain name verification.")

    if suspicious_tld_urls:
        risk_score += min(25.0, len(suspicious_tld_urls) * 15.0)
        detected_indicators.append(f"Link pointing to high-risk top-level domain ({suspicious_tld_urls[0]['domain']}).")

    # 4. Sender Analysis
    sender_info = analyze_sender(sender)
    for flag in sender_info.get("risk_flags", []):
        risk_score += 25.0
        detected_indicators.append(flag)

    # 5. Brand Impersonation
    brand_matches = check_brand_impersonation(combined_text, sender_info.get("email", ""))
    impersonation_risks = [b for b in brand_matches if b.get("is_impersonation_risk")]
    if impersonation_risks:
        risk_score += min(35.0, len(impersonation_risks) * 25.0)
        brands_str = ", ".join([b["brand"] for b in impersonation_risks])
        detected_indicators.append(f"Potential Brand Impersonation: Claims to be {brands_str} without verified authorization.")

    # 6. Social Engineering
    social_matches = []
    for se in SOCIAL_ENGINEERING_INDICATORS:
        found_phrases = [p for p in se["phrases"] if p in combined_lower]
        if found_phrases:
            social_matches.append({"type": se["type"], "matches": found_phrases})
            risk_score += 15.0
            detected_indicators.append(f"Social Engineering indicator: {se['type']}")

    # Clamp Risk Score between 0 and 100
    risk_score = round(min(100.0, max(0.0, risk_score)), 1)

    # Threat Level Classification
    if risk_score >= 80.0:
        threat_level = "CRITICAL"
        threat_color = "#DC2626"
    elif risk_score >= 60.0:
        threat_level = "HIGH"
        threat_color = "#EA580C"
    elif risk_score >= 30.0:
        threat_level = "MEDIUM"
        threat_color = "#D97706"
    else:
        threat_level = "LOW"
        threat_color = "#16A34A"

    # Actionable Contextual Recommendations
    recommendations = []
    if risk_score >= 60.0:
        recommendations.append("🚨 DO NOT click any links, open attachments, or reply to this message.")
    if matched_patterns:
        recommendations.append("🔒 Never enter passwords, credentials, or 2FA codes from links received via email.")
    if shortened_urls:
        recommendations.append("🔍 Use a link expander service to inspect the actual destination of shortened links before proceeding.")
    if impersonation_risks:
        recommendations.append("🏢 Navigate directly to the official website in your browser instead of using links in this email.")
    if sender_info.get("is_free_email") and impersonation_risks:
        recommendations.append("✉️ Verify sender authenticity: Legitimate corporate teams do not contact customers from free email providers.")
    if not recommendations:
        recommendations.append("✅ No overt threats detected. Maintain routine vigilance with unexpected sender requests.")

    return {
        "risk_score": risk_score,
        "threat_level": threat_level,
        "threat_color": threat_color,
        "indicator_count": len(detected_indicators),
        "indicators": detected_indicators,
        "phishing_patterns": matched_patterns,
        "keyword_matches": keyword_matches,
        "urls": urls,
        "shortened_url_count": len(shortened_urls),
        "suspicious_url_count": len(ip_urls) + len(suspicious_tld_urls),
        "brand_impersonation": brand_matches,
        "social_engineering": social_matches,
        "sender_analysis": sender_info,
        "recommendations": recommendations,
        "verdict": f"{threat_level} Threat Detected ({risk_score}/100 Risk Score)" if risk_score >= 30 else "Safe / Low Risk Email"
    }
