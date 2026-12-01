import re
import urllib.parse
from typing import Dict, Any, List, Optional
from src.ml.predict import predict_message

# URL Shortener domains to detect
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "bit.do", "shorturl.at",
    "tiny.cc", "cutt.ly", "rebrand.ly", "clck.ru"
}

# Free email domains commonly abused for phishing institutional claims
FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "aol.com", "icloud.com", "mail.com", "protonmail.com", "zoho.com"
}

# Suspicious keyword dictionaries
KEYWORD_CATEGORIES = {
    "Urgency": [
        "urgent", "immediately", "act now", "verify now", "expires",
        "final warning", "action required", "within 24 hours",
        "account will be closed", "limited time", "critical update",
        "respond immediately", "time sensitive", "prompt attention"
    ],
    "Financial": [
        "payment", "bank", "transfer", "refund", "invoice",
        "prize", "lottery", "wire transfer", "crypto", "bitcoin",
        "claim your reward", "won a cash prize", "claim reward",
        "direct deposit", "billing statement", "compensation"
    ],
    "Credentials": [
        "password", "login", "verify account", "username", "credentials",
        "sign in", "reset password", "passcode", "security pin",
        "auth code", "log in", "confirm password", "access code"
    ],
    "Security": [
        "security alert", "account suspended", "suspicious activity",
        "verify identity", "unauthorized access", "compromised",
        "account locked", "unusual sign-in", "breach detected",
        "identity verification", "deactivation notice"
    ]
}

# Common phishing patterns
PHISHING_PATTERNS = [
    {
        "name": "Credential Request",
        "keywords": ["password", "login", "credentials", "sign in", "verify password", "reset password", "passcode"],
        "description": "Requests user to submit or verify login credentials"
    },
    {
        "name": "Financial Request",
        "keywords": ["bank", "payment", "wire transfer", "invoice", "refund", "prize", "lottery", "bitcoin", "crypto"],
        "description": "Contains solicitations for financial transfers, prizes, or payments"
    },
    {
        "name": "Account Verification / Suspension",
        "keywords": ["account suspended", "suspended", "suspension", "account has been suspended", "verify account", "account locked", "verify identity", "security alert", "unauthorized access"],
        "description": "Threatens account suspension or demands immediate identity re-verification"
    },
    {
        "name": "OTP / Security Code Request",
        "keywords": ["otp", "security code", "verification code", "one-time pin", "2fa code"],
        "description": "Requests sensitive multi-factor authentication codes"
    },
    {
        "name": "Call to Action / Link Prompt",
        "keywords": ["click here", "click link", "follow this link", "open the link", "click below"],
        "description": "Pressures recipient to click embedded web links"
    }
]

# Dedicated urgency phrases
URGENCY_PHRASES = [
    "act now", "immediately", "urgent", "within 24 hours", "within 48 hours",
    "final warning", "account will be closed", "urgent action required",
    "respond immediately", "expires soon", "limited time only", "dont delay",
    "failure to respond", "immediate verification required"
]


def extract_urls(text: str) -> List[Dict[str, Any]]:
    """
    Extracts URLs from text and inspects them for heuristic security characteristics.
    """
    url_pattern = re.compile(
        r'(https?://[^\s<>"]+|www\.[^\s<>"]+)',
        re.IGNORECASE
    )
    matches = url_pattern.findall(text)
    results = []

    for raw_url in matches:
        clean_url = raw_url.rstrip('.,!?;:)]}')
        normalized = clean_url if clean_url.startswith(("http://", "https://")) else f"http://{clean_url}"
        
        try:
            parsed = urllib.parse.urlparse(normalized)
            domain = parsed.netloc.lower()
            protocol = parsed.scheme.upper()
        except Exception:
            domain = clean_url
            protocol = "UNKNOWN"

        is_http = protocol == "HTTP"
        
        # Check IP address as domain (e.g., http://192.168.1.1)
        ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?$')
        is_ip = bool(ip_pattern.match(domain))

        # Check Shortened URL
        domain_clean = domain.split(':')[0]
        is_shortened = domain_clean in SHORTENER_DOMAINS or any(domain_clean.endswith("." + s) for s in SHORTENER_DOMAINS)

        # Check excessive subdomains
        parts = domain_clean.split('.')
        excessive_subdomains = len(parts) > 4

        # Check excessive length
        excessive_length = len(clean_url) > 85

        suspicious_flags = []
        if is_http:
            suspicious_flags.append("Insecure HTTP protocol (unencrypted)")
        if is_ip:
            suspicious_flags.append("IP-address based host (bypasses domain name registration)")
        if is_shortened:
            suspicious_flags.append("URL Shortener service (obscures true destination)")
        if excessive_subdomains:
            suspicious_flags.append("Excessive subdomain depth")
        if excessive_length:
            suspicious_flags.append("Unusually long URL structure")

        results.append({
            "url": clean_url,
            "domain": domain_clean,
            "protocol": protocol,
            "is_http": is_http,
            "is_ip": is_ip,
            "is_shortened": is_shortened,
            "excessive_subdomains": excessive_subdomains,
            "excessive_length": excessive_length,
            "suspicious_flags": suspicious_flags,
            "has_suspicious_flags": len(suspicious_flags) > 0
        })

    return results


def detect_suspicious_keywords(text: str) -> Dict[str, Any]:
    """
    Scans text for categorized security terms using boundary-aware case-insensitive matching.
    """
    text_lower = text.lower()
    detected = []
    category_counts = {cat: 0 for cat in KEYWORD_CATEGORIES}

    for cat, keywords in KEYWORD_CATEGORIES.items():
        for kw in keywords:
            pattern = re.compile(r'\b' + re.escape(kw) + r'\b', re.IGNORECASE)
            matches = pattern.findall(text_lower)
            if matches:
                count = len(matches)
                detected.append({
                    "keyword": kw,
                    "category": cat,
                    "occurrences": count
                })
                category_counts[cat] += count

    total_occurrences = sum(d["occurrences"] for d in detected)
    return {
        "detected_list": detected,
        "category_counts": category_counts,
        "total_occurrences": total_occurrences
    }


def detect_urgency_indicators(text: str) -> Dict[str, Any]:
    """
    Checks for high-pressure or urgency language.
    """
    text_lower = text.lower()
    matched_phrases = []

    for phrase in URGENCY_PHRASES:
        pattern = re.compile(r'\b' + re.escape(phrase) + r'\b', re.IGNORECASE)
        if pattern.search(text_lower):
            matched_phrases.append(phrase)

    return {
        "detected": len(matched_phrases) > 0,
        "phrases": matched_phrases,
        "count": len(matched_phrases)
    }


def detect_phishing_indicators(text: str) -> List[Dict[str, Any]]:
    """
    Checks for core phishing intent patterns.
    """
    text_lower = text.lower()
    results = []

    for pattern_info in PHISHING_PATTERNS:
        name = pattern_info["name"]
        keywords = pattern_info["keywords"]
        desc = pattern_info["description"]
        
        evidence = []
        for kw in keywords:
            pat = re.compile(r'\b' + re.escape(kw) + r'\b', re.IGNORECASE)
            if pat.search(text_lower):
                evidence.append(kw)

        is_detected = len(evidence) > 0
        results.append({
            "name": name,
            "status": "Detected" if is_detected else "Not Detected",
            "detected": is_detected,
            "evidence": evidence,
            "description": desc
        })

    return results


def analyze_sender(sender_email: str, message_body: str = "") -> Dict[str, Any]:
    """
    Inspects sender email format and flags potential domain/institutional mismatches.
    """
    if not sender_email or not sender_email.strip():
        return {
            "provided": False,
            "email": "",
            "domain": "",
            "is_valid_format": False,
            "is_free_provider": False,
            "suspicious_flags": [],
            "status_text": "Sender email was not provided for this analysis."
        }

    clean_sender = sender_email.strip()
    email_regex = re.compile(r'^[\w\.-]+@([\w\.-]+\.\w+)$')
    match = email_regex.match(clean_sender)

    if not match:
        return {
            "provided": True,
            "email": clean_sender,
            "domain": "",
            "is_valid_format": False,
            "is_free_provider": False,
            "suspicious_flags": ["Malformed sender email format"],
            "status_text": "Sender email has an invalid or malformed format."
        }

    domain = match.group(1).lower()
    is_free = domain in FREE_EMAIL_DOMAINS or any(domain.endswith("." + d) for d in FREE_EMAIL_DOMAINS)
    
    suspicious_flags = []
    
    body_lower = message_body.lower()
    institutional_terms = ["bank", "paypal", "security alert", "account suspended", "invoice", "payroll", "tax refund", "wire transfer"]
    found_inst = [term for term in institutional_terms if term in body_lower]
    
    if is_free and found_inst:
        suspicious_flags.append(
            f"Free public email provider (@{domain}) used alongside corporate/banking terms: {', '.join(found_inst[:3])}"
        )

    if domain.count('-') >= 2:
        suspicious_flags.append("Domain contains multiple hyphens (common typosquatting technique)")

    status_text = "Sender domain requires additional verification." if suspicious_flags else f"Sender address format valid (@{domain})."

    return {
        "provided": True,
        "email": clean_sender,
        "domain": domain,
        "is_valid_format": True,
        "is_free_provider": is_free,
        "suspicious_flags": suspicious_flags,
        "status_text": status_text
    }


def calculate_risk_score(
    ml_result: Dict[str, Any],
    urls: List[Dict[str, Any]],
    keywords_info: Dict[str, Any],
    urgency_info: Dict[str, Any],
    phishing_indicators: List[Dict[str, Any]],
    sender_info: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Transparent heuristic security risk score from 0 to 100.
    Documented weighted indicators:
    - ML Spam Detection: up to 30 points
    - Credential Request: 20 points
    - Account Suspension / Verification: 15 points
    - Urgency Pressure: 10 points (+2.5 per additional phrase, up to 15)
    - Financial Request / Prize: 10 points
    - Insecure HTTP Links: 10 points
    - Shortened URL: 15 points
    - IP-based URL: 20 points
    - Free email claiming institutional business: 15 points
    - Multi-category threat indicators: up to 8 points
    Capped at 100 maximum.
    """
    score = 0.0
    breakdown = []

    # 1. Machine Learning Prediction Contribution (Up to 30 pts)
    is_spam = ml_result.get("is_spam", False)
    confidence = ml_result.get("confidence", 50.0)
    if is_spam:
        pts = round(25.0 + (confidence / 100.0) * 5.0, 1)
        score += pts
        breakdown.append({
            "factor": "ML Classification (SPAM)",
            "category": "Machine Learning",
            "points": pts,
            "evidence": f"Trained classifier predicted SPAM with {confidence:.1f}% confidence"
        })

    # 2. Phishing Indicator Contributions
    phishing_map = {p["name"]: p for p in phishing_indicators}

    if phishing_map.get("Credential Request", {}).get("detected"):
        pts = 20.0
        score += pts
        ev = ", ".join(phishing_map["Credential Request"]["evidence"][:3])
        breakdown.append({
            "factor": "Credential Request",
            "category": "Phishing Intent",
            "points": pts,
            "evidence": f"Terms: '{ev}'"
        })

    if phishing_map.get("Account Verification / Suspension", {}).get("detected"):
        pts = 15.0
        score += pts
        ev = ", ".join(phishing_map["Account Verification / Suspension"]["evidence"][:3])
        breakdown.append({
            "factor": "Account Suspension / Verification",
            "category": "Social Engineering",
            "points": pts,
            "evidence": f"Terms: '{ev}'"
        })

    if phishing_map.get("Financial Request", {}).get("detected"):
        pts = 10.0
        score += pts
        ev = ", ".join(phishing_map["Financial Request"]["evidence"][:3])
        breakdown.append({
            "factor": "Financial Solicitation / Prize",
            "category": "Financial Intent",
            "points": pts,
            "evidence": f"Terms: '{ev}'"
        })

    # 3. Urgency Indicators
    if urgency_info.get("detected"):
        base_urg = 10.0
        extra = min(5.0, (urgency_info.get("count", 1) - 1) * 2.5)
        pts = base_urg + extra
        score += pts
        ev = ", ".join(urgency_info.get("phrases", [])[:3])
        breakdown.append({
            "factor": "Urgency & Pressure Language",
            "category": "Social Engineering",
            "points": pts,
            "evidence": f"Phrases: '{ev}'"
        })

    # 4. Link Characteristics
    if urls:
        http_urls = [u for u in urls if u["is_http"]]
        if http_urls:
            pts = 10.0
            score += pts
            breakdown.append({
                "factor": "Insecure HTTP Link",
                "category": "Link Security",
                "points": pts,
                "evidence": f"{len(http_urls)} unencrypted HTTP link(s) found"
            })

        short_urls = [u for u in urls if u["is_shortened"]]
        if short_urls:
            pts = 15.0
            score += pts
            ev = ", ".join(u["domain"] for u in short_urls[:2])
            breakdown.append({
                "factor": "Shortened URL Detected",
                "category": "Link Security",
                "points": pts,
                "evidence": f"Shortener domain(s): {ev}"
            })

        ip_urls = [u for u in urls if u["is_ip"]]
        if ip_urls:
            pts = 20.0
            score += pts
            breakdown.append({
                "factor": "IP-Address Based Link",
                "category": "Link Security",
                "points": pts,
                "evidence": "URL host is direct IP address instead of registered domain"
            })

    # 5. Sender Analysis Contribution
    if sender_info.get("provided") and sender_info.get("suspicious_flags"):
        pts = 15.0
        score += pts
        breakdown.append({
            "factor": "Sender Domain Anomaly",
            "category": "Sender Verification",
            "points": pts,
            "evidence": sender_info["suspicious_flags"][0]
        })

    # 6. Keyword Breadth
    cat_counts = keywords_info.get("category_counts", {})
    categories_hit = sum(1 for c, cnt in cat_counts.items() if cnt > 0)
    if categories_hit >= 3 and score < 80:
        pts = 8.0
        score += pts
        breakdown.append({
            "factor": "Multi-category Threat Indicators",
            "category": "Content Diversity",
            "points": pts,
            "evidence": f"{categories_hit} distinct threat categories triggered"
        })

    final_score = min(100.0, max(0.0, score))
    final_score = round(final_score, 1)

    if final_score < 25.0:
        threat_level = "LOW RISK"
        threat_color = "#22C55E"
    elif final_score < 50.0:
        threat_level = "MEDIUM RISK"
        threat_color = "#EAB308"
    elif final_score < 75.0:
        threat_level = "HIGH RISK"
        threat_color = "#F97316"
    else:
        threat_level = "CRITICAL RISK"
        threat_color = "#EF4444"

    return {
        "score": final_score,
        "threat_level": threat_level,
        "threat_color": threat_color,
        "breakdown": breakdown
    }


def generate_security_recommendations(
    risk_info: Dict[str, Any],
    urls: List[Dict[str, Any]],
    phishing_indicators: List[Dict[str, Any]],
    urgency_info: Dict[str, Any],
    sender_info: Dict[str, Any]
) -> List[str]:
    """
    Generates tailored, indicator-driven security recommendations.
    """
    recommendations = []
    phishing_map = {p["name"]: p for p in phishing_indicators}

    if phishing_map.get("Credential Request", {}).get("detected"):
        recommendations.append(
            "🔑 **Credential Alert:** Never provide passwords, PINs, or authentication credentials through email links. Navigate directly to trusted websites by typing their verified URL."
        )

    if phishing_map.get("Account Verification / Suspension", {}).get("detected"):
        recommendations.append(
            "🛡️ **Account Suspension Warning:** If this message threatens account deactivation, verify your account status directly via the provider's official mobile app or website, never through email links."
        )

    if urls:
        short_urls = [u for u in urls if u["is_shortened"]]
        if short_urls:
            recommendations.append(
                "🔗 **Shortened URL Precaution:** This email contains shortened links (e.g., bit.ly, tinyurl) which obscure the ultimate destination. Use a URL expander or avoid clicking entirely."
            )
        
        http_urls = [u for u in urls if u["is_http"]]
        if http_urls:
            recommendations.append(
                "⚠️ **Insecure Web Destination:** Unencrypted HTTP links detected. Do not submit sensitive data or credentials over unencrypted connections."
            )

    if urgency_info.get("detected"):
        recommendations.append(
            "⏳ **Urgency Defense:** Attackers commonly create false urgency (e.g. 'within 24 hours') to trigger impulsive actions. Step back and independently confirm the request."
        )

    if phishing_map.get("Financial Request", {}).get("detected"):
        recommendations.append(
            "💳 **Financial Verification:** For invoices, prize claims, or wire transfer requests, always confirm via secondary out-of-band communication (e.g. phone call to a known verified number)."
        )

    if sender_info.get("provided") and sender_info.get("suspicious_flags"):
        recommendations.append(
            "✉️ **Sender Verification:** Sender address domain shows anomalies. Check with your IT security team or contact the sender through a known good channel."
        )

    if not recommendations:
        recommendations.append(
            "✅ **Normal Hygiene:** No major heuristic threat indicators were detected in this message. Follow standard email safety and avoid opening unknown attachments."
        )

    return recommendations


def perform_threat_analysis(
    message: str,
    sender: str = "",
    ml_prediction: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Executes the comprehensive local email threat intelligence analysis.
    """
    if not message or not message.strip():
        raise ValueError("Email message text cannot be empty.")

    # 1. ML Prediction (Reuse or run now)
    if not ml_prediction:
        ml_prediction = predict_message(message, model_choice="auto")

    # 2. Extract and inspect URLs
    urls = extract_urls(message)

    # 3. Suspicious keywords
    keywords_info = detect_suspicious_keywords(message)

    # 4. Urgency signals
    urgency_info = detect_urgency_indicators(message)

    # 5. Phishing patterns
    phishing_indicators = detect_phishing_indicators(message)

    # 6. Sender inspection
    sender_info = analyze_sender(sender, message)

    # 7. Security Risk Score & Threat Level
    risk_info = calculate_risk_score(
        ml_result=ml_prediction,
        urls=urls,
        keywords_info=keywords_info,
        urgency_info=urgency_info,
        phishing_indicators=phishing_indicators,
        sender_info=sender_info
    )

    # 8. Dynamic Recommendations
    recommendations = generate_security_recommendations(
        risk_info=risk_info,
        urls=urls,
        phishing_indicators=phishing_indicators,
        urgency_info=urgency_info,
        sender_info=sender_info
    )

    # 9. Structure Analysis Stats
    structure_stats = {
        "message_length": len(message),
        "word_count": len(message.split()),
        "url_count": len(urls),
        "total_indicators_detected": len(risk_info["breakdown"]),
        "urgency_detected": urgency_info["detected"],
        "suspicious_keywords_count": keywords_info["total_occurrences"],
        "phishing_indicators_count": sum(1 for p in phishing_indicators if p["detected"])
    }

    return {
        "ml_result": ml_prediction,
        "urls": urls,
        "keywords_info": keywords_info,
        "urgency_info": urgency_info,
        "phishing_indicators": phishing_indicators,
        "sender_info": sender_info,
        "risk_info": risk_info,
        "recommendations": recommendations,
        "structure_stats": structure_stats
    }
