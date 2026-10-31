"""Transparent rule-based message risk scoring for TRUSTLENS.

This module inspects supplied text and URL strings only. It never requests or
opens a URL. Scores are heuristic points on a 0-100 scale, not probabilities.
"""

import ipaddress
import re
import unicodedata
from email.utils import parseaddr
from urllib.parse import urlsplit


SCORE_SCALE = 100
RISK_THRESHOLDS = ((70, "Critical"), (40, "High"), (20, "Medium"), (0, "Low"))

# Small, explicit local reference set. Additions should be reviewed before use.
# Matching is exact on the normalized hostname; subdomains and suffix matches
# are not silently trusted.
BRAND_DOMAINS = {
    "amazon": {"amazon.com"},
    "google": {"google.com"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "microsoft": {"microsoft.com"},
    "paypal": {"paypal.com"},
    "sbi": {"sbi.co.in"},
}
BRAND_ALIASES = {
    "amazon": ("amazon",),
    "google": ("google", "गूगल"),
    "hdfc": ("hdfc",),
    "icici": ("icici",),
    "microsoft": ("microsoft",),
    "paypal": ("paypal",),
    "sbi": ("sbi",),
}

SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd",
}
URL_PATTERN = re.compile(r"(?i)(?:https?://|www\.)[^\s<>\"']+")

SAFE_SECRET_WARNING_PATTERNS = (
    re.compile(
        r"\b(?:never|don't|do not|shouldn't|must not|will never)\s+"
        r"(?:ask(?: you)? (?:for|to)|request|share|send|provide|reveal|tell|enter|submit|type)"
        r"\b[^.!?\n]{0,70}\b(?:otp|one[- ]time password|password|pin|cvv|"
        r"bank details|card details)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:otp|one[- ]time password|password|pin|cvv)\b[^.!?\n]{0,35}"
        r"\b(?:do not|don't|never|shouldn't|must not)\s+"
        r"(?:share|send|provide|reveal|tell|enter|submit|type)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:कभी भी|कभी|मत|नहीं)\s*[^।\n]{0,45}"
        r"(?:ओटीपी|पासवर्ड|पिन|सीवीवी|otp|password|pin)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:ओटीपी|पासवर्ड|पिन|सीवीवी|otp|password|pin)[^।\n]{0,35}"
        r"(?:मत बताएं|मत भेजें|साझा न करें|न बताएं|न भेजें|share mat karein|"
        r"bheje nahi|na bheje|mat bheje)",
        re.IGNORECASE,
    ),
)

CREDENTIAL_REQUEST_PATTERNS = (
    re.compile(
        r"\b(?:share|send|provide|reveal|tell|reply\s+with|enter|submit|type|"
        r"give)\s+(?:(?:me|us)\s+)?(?:your\s+|the\s+)?(?:otp|one[- ]time password|"
        r"password|pin|cvv|card details|bank details|login credentials)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:share|send|provide|reveal|tell|enter|submit|type|give|verify)\s+"
        r"(?:(?:me|us|your|the|a|an|[a-z][a-z0-9_-]*)\s+){0,3}"
        r"(?:otp|one[- ]time password|password|pin|cvv|card details|bank details|login credentials)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:otp|one[- ]time password|password|pin|cvv|card details|bank details)"
        r"\s+(?:with us|to us|to verify|for verification)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:अपना|आपका|aapka|apna)?\s*(?:ओटीपी|पासवर्ड|पिन|सीवीवी|otp|password|pin)"
        r"\s*(?:भेजें|बताएं|साझा करें|दर्ज करें|डालें|bheje|bhejo|batao|bataye|"
        r"share karein|send karein|daalein|dalo|enter karein)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:भेजें|बताएं|साझा करें|दर्ज करें|डालें|bheje|bhejo|batao|bataye|"
        r"share karein|send karein|daalein|dalo|enter karein)\s+"
        r"(?:अपना|आपका|aapka|apna)?\s*(?:ओटीपी|पासवर्ड|पिन|सीवीवी|otp|password|pin)",
        re.IGNORECASE,
    ),
)

URGENCY_PATTERNS = (
    re.compile(
        r"\b(?:urgent|immediately|act\s+now|last\s+warning|last\s+chance|expires?\s+today|today|now|"
        r"within\s+\d+\s+hours?|account\s+(?:will\s+be\s+)?(?:blocked|suspended|deleted|disabled|locked))\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:तुरंत|अभी|आज ही|\d+\s*घंटे में|खाता\s*(?:बंद|ब्लॉक|निलंबित)|"
        r"तुरंत करें|वरना)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:abhi|turant|aaj\s+hi|\d+\s+ghante\s+me|account\s+(?:band|block)"
        r"\s+ho\s+jayega|warna)\b",
        re.IGNORECASE,
    ),
)

FINANCIAL_REQUEST_PATTERNS = (
    re.compile(
        r"\b(?:transfer\s+money|send\s+money|pay\s+(?:(?:now|immediately)\s+)?(?:the\s+)?(?:processing\s+)?fee|"
        r"payment\s+required|processing\s+fee|claim\s+(?:your\s+)?refund|"
        r"bank\s+account\s+will\s+be\s+blocked)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:पैसे\s*(?:भेजें|जमा करें)|रकम\s*भेजें|भुगतान\s*(?:करें|तुरंत करें)|"
        r"फीस\s*(?:जमा करें|भेजें)|इनाम\s*पाने के लिए\s*फीस)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:paise\s+(?:bheje|bhejo)|paisa\s+(?:bhejo|transfer)|"
        r"payment\s+karo|fees?\s+jama\s+karo|processing\s+fee\s+bheje)\b",
        re.IGNORECASE,
    ),
)

BRAND_ACTION_PATTERN = re.compile(
    r"\b(?:verify|update|restore|unlock|confirm|login|log\s+in|click|claim|"
    r"share|send|enter|pay|transfer)\b|(?:सत्यापित|अपडेट|खोलने|क्लिक|भेजें|दर्ज करें)|"
    r"\b(?:verify|update|login|click|claim|bheje|karein|karo)\b",
    re.IGNORECASE,
)
ACCOUNT_LINK_ACTION_PATTERNS = (
    re.compile(
        r"\b(?:verify|update|confirm|restore)\s+(?:your\s+)?(?:account|kyc|identity|"
        r"bank details)|\b(?:login|log\s+in|sign\s+in|unlock|restore access)|"
        r"\bclaim\s+(?:(?:your|it|the)\s+)?(?:reward|prize|refund|it)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:खाता|केवाईसी|पहचान|बैंक विवरण)[^।\n]{0,25}"
        r"(?:सत्यापित|अपडेट|पुष्टि|खोलें|बहाल)|(?:लॉगिन|साइन इन|इनाम|पुरस्कार)[^।\n]{0,20}"
        r"(?:करें|पाएं|पाने)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:account|kyc|details)\s+(?:verify|update)\s+karein|"
        r"\b(?:login|sign\s+in|unlock|claim)\s+karein|"
        r"\b(?:account|kyc)\s+update\s+karo\b",
        re.IGNORECASE,
    ),
)

# These Unicode patterns supplement the legacy bilingual rules. Keeping them
# explicit avoids lossy transliteration and preserves source offsets for quotes.
SAFE_HINDI_SECRET_WARNING = re.compile(
    r"(?:कभी\s+भी|कभी|हम\s+कभी|हमेशा)\s*[^।\n]{0,55}(?:OTP|पासवर्ड|पिन|CVV)|"
    r"(?:OTP|पासवर्ड|पिन|CVV)[^।\n]{0,35}(?:साझा\s+न\s+करें|मत\s+बताएं|न\s+बताएं|न\s+भेजें)",
    re.IGNORECASE,
)
HINDI_CREDENTIAL_PATTERNS = (
    re.compile(r"(?:अपना|आपका)?\s*(?:OTP|ओटीपी|पासवर्ड|पिन|CVV)\s*(?:(?:अभी|तुरंत)\s+)?(?:भेजें|भेजो|बताएं|बताओ|साझा\s+करें|दर्ज\s+करें|डालें)", re.IGNORECASE),
    re.compile(r"(?:OTP|ओटीपी|पासवर्ड|पिन|CVV)[^।\n]{0,50}(?:दर्ज\s+करें|भेजें|भेजो|बताएं)", re.IGNORECASE),
    re.compile(r"(?:भेजें|भेजो|बताएं|बताओ|साझा\s+करें)\s+(?:अपना|आपका)?\s*(?:OTP|ओटीपी|पासवर्ड|पिन|CVV)", re.IGNORECASE),
)
HINDI_FINANCIAL_PATTERNS = (
    re.compile(r"(?:पैसे|रकम)\s*(?:भेजें|भेजो|ट्रांसफर\s+करें|ट्रांसफर)|(?:फीस|शुल्क|प्रोसेसिंग\s+फीस)\s*(?:आज\s+)?(?:जमा\s+करें|भरें|भेजें)|(?:भुगतान|पेमेंट)\s*(?:करें|भेजें|अभी)", re.IGNORECASE),
    re.compile(r"(?:फीस|शुल्क|चार्ज)[^।\n]{0,30}(?:भरें|जमा\s+करें|भेजें)|(?:भरें|जमा\s+करें)[^।\n]{0,20}(?:फीस|शुल्क|चार्ज)", re.IGNORECASE),
)
HINDI_URGENCY_PATTERNS = (
    re.compile(r"(?:तुरंत|अभी|आज(?:\s+ही)?|आखिरी\s+मौका|वरना|खाता\s+(?:बंद|ब्लॉक|निलंबित)\s+हो(?:गा|जाएगा))", re.IGNORECASE),
)
HINDI_ACCOUNT_ACTION_PATTERNS = (
    re.compile(r"(?:खाता|KYC|पहचान|बैंक विवरण)[^।\n]{0,30}(?:सत्यापित|अपडेट|पुष्टि|बहाल|खोलें)|(?:लॉगिन|साइन\s*इन|इनाम|रिफंड)[^।\n]{0,25}(?:करें|पाएं|पाने)", re.IGNORECASE),
)

RECOMMENDATIONS = {
    "Critical": "Do not click the link or send money. Never share an OTP, password, UPI PIN, or CVV. Open the official app independently and contact the organisation using a website or phone number you obtained separately.",
    "High": "Treat this as suspicious. Do not open links or share an OTP, password, UPI PIN, or payment details. Verify through the official app or a known trusted contact.",
    "Medium": "Pause before acting. Do not open links or share an OTP, password, UPI PIN, or payment details. Independently open the official app or contact the organisation through a known trusted channel.",
    "Low": "No major warning patterns were detected by these rule-based checks. This does not prove the message or sender is safe.",
}


def _normalize_text(value):
    return unicodedata.normalize("NFKC", value).casefold()


def _without_safe_secret_warnings(message):
    for pattern in (*SAFE_SECRET_WARNING_PATTERNS, SAFE_HINDI_SECRET_WARNING):
        # Keep offsets aligned with the original submitted message so any
        # credential match can quote the exact original substring.
        message = pattern.sub(lambda match: " " * len(match.group(0)), message)
    return message


def _matches(patterns, message):
    if hasattr(patterns, "finditer"):
        patterns = (patterns,)
    matches = []
    for pattern in patterns:
        matches.extend(pattern.finditer(message))
    return sorted(matches, key=lambda match: (match.start(), -(match.end() - match.start())))


def _matched(patterns, message):
    return bool(_matches(patterns, message))


def _extract_brands(message):
    found = []
    for brand, aliases in BRAND_ALIASES.items():
        for alias in aliases:
            if re.search(rf"(?<!\w){re.escape(alias.casefold())}(?!\w)", message):
                found.append(brand)
                break
    return found


def _normalize_host(host):
    if not host:
        return None
    host = host.rstrip(".").casefold()
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if len(ascii_host) > 253 or "." not in ascii_host:
        return None
    labels = ascii_host.split(".")
    if any(not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9-]+", label) for label in labels):
        return None
    if any(label.startswith("-") or label.endswith("-") for label in labels):
        return None
    return ascii_host


def _sender_host(sender):
    if not isinstance(sender, str) or not sender.strip():
        return None
    sender = sender.strip()
    _display_name, address = parseaddr(sender)
    if "@" in address:
        candidate = address.rsplit("@", 1)[1]
    elif "://" in sender:
        try:
            candidate = urlsplit(sender).hostname
        except ValueError:
            return None
    else:
        candidate = sender.split("/", 1)[0].split(":", 1)[0]
    return _normalize_host(candidate)


def _extract_urls(message):
    urls = []
    for match in URL_PATTERN.finditer(message):
        candidate = match.group(0).rstrip(".,!?;:)]}।")
        if candidate:
            end = match.start() + len(candidate)
            urls.append({
                "url": candidate if "://" in candidate else f"https://{candidate}",
                "matched_text": message[match.start():end],
                "start": match.start(),
                "end": end,
            })
    return urls


def _brand_mentioned_in_host(host, brand):
    aliases = BRAND_ALIASES[brand]
    labels = re.split(r"[.\-_]", host)
    # Normalize common digit substitutions used in lookalike host labels.
    confusables = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})
    normalized_labels = [label.translate(confusables) for label in labels]
    for alias in aliases:
        alias = alias.casefold()
        if any(label == alias for label in labels):
            return True
        if any(label == alias for label in normalized_labels):
            return True
    return False


def _inspect_urls(urls, brands):
    findings = []
    for url_record in urls:
        url = url_record["url"]
        evidence_base = {
            "matched_text": url_record["matched_text"],
            "start": url_record["start"],
            "end": url_record["end"],
        }

        def add_finding(signal, explanation):
            findings.append({
                **evidence_base,
                "signal": signal,
                "explanation": explanation,
            })

        try:
            parsed = urlsplit(url)
            raw_host = parsed.hostname
            username = parsed.username
        except ValueError:
            add_finding("url_obfuscation", "The URL authority could not be parsed safely.")
            continue

        host = _normalize_host(raw_host)
        if not host:
            add_finding("url_obfuscation", "The URL host could not be parsed as a valid domain.")
            continue

        try:
            ipaddress.ip_address(host.strip("[]"))
            add_finding("url_obfuscation", "An IP address is used instead of a recognizable domain.")
        except ValueError:
            pass

        if username is not None or "@" in parsed.netloc:
            add_finding("url_obfuscation", "User information in the URL can disguise its destination and actual host.")
        if any(label.startswith("xn--") for label in host.split(".")):
            add_finding("url_obfuscation", "The hostname contains a punycode label that can conceal lookalike characters.")

        shortener_host = host.removeprefix("www.")
        if shortener_host in SHORTENER_HOSTS:
            add_finding("shortened_url", "A known shortening service hides the final destination; this is a caution signal, not proof of abuse.")

        for brand in brands:
            trusted_hosts = BRAND_DOMAINS[brand]
            if host not in trusted_hosts and _brand_mentioned_in_host(host, brand):
                add_finding("brand_impersonation", f"The hostname resembles {brand.title()}, but is not an exact trusted domain match.")

    return findings


def analyze_message(message, sender=None, channel=None):
    """Analyze a message using explainable local rules; no URL is fetched."""
    if not isinstance(message, str):
        raise TypeError("message must be a string")

    normalized = _normalize_text(message)
    credential_text = _without_safe_secret_warnings(message)
    score = 0
    reasons = []
    detected_types = []
    evidence = []

    def add_signal(points, reason, threat_type, signal, matches=(), explanation=None):
        nonlocal score
        score += points
        reasons.append(reason)
        if threat_type not in detected_types:
            detected_types.append(threat_type)
        for match in matches:
            evidence.append({
                "signal": signal,
                "matched_text": message[match.start():match.end()],
                "start": match.start(),
                "end": match.end(),
                "explanation": explanation or reason,
                "risk_contribution": points,
                "source": "message",
            })

    urgency_patterns = (*URGENCY_PATTERNS, *HINDI_URGENCY_PATTERNS)
    credential_patterns = (*CREDENTIAL_REQUEST_PATTERNS, *HINDI_CREDENTIAL_PATTERNS)
    financial_patterns = (*FINANCIAL_REQUEST_PATTERNS, *HINDI_FINANCIAL_PATTERNS)
    account_action_patterns = (*ACCOUNT_LINK_ACTION_PATTERNS, *HINDI_ACCOUNT_ACTION_PATTERNS)
    # Romanized Hindi commonly puts an adverb between the secret and action.
    hinglish_credential = re.compile(r"(?:apna|aapka)?\s*(?:otp|password|pin|cvv)\s*(?:(?:abhi|turant)\s+)?(?:bhejo|bheje|batao|bataye|share\s+karo|send\s+karo)", re.IGNORECASE)
    hinglish_credential_reversed = re.compile(r"(?:otp|password|pin|cvv)\s+(?:(?:https?://\S+|www\.\S+)\s+)?(?:(?:par|at)\s+)?\b(?:enter|bhejo|bheje|batao|share\s+karo)\b", re.IGNORECASE)
    hinglish_claim = re.compile(r"\b(?:refund|reward|prize)\s+claim\s+(?:karne|karo)\b", re.IGNORECASE)
    hinglish_financial = re.compile(r"(?:paise|paisa|fees?|processing\s+fee)\s*(?:abhi\s+)?(?:bhejo|bheje|transfer\s+karo|jama\s+karo|pay\s+karo)|(?:transfer\s+money|paise\s+transfer)", re.IGNORECASE)
    contextual_financial = re.compile(r"(?:pay|send|transfer)\s+(?:(?:the|a)\s+)?(?:delivery|courier|customs|processing)\s+(?:fee|charge)|(?:delivery|courier|customs|processing)\s+(?:fee|charge)[^.!?\n]{0,35}\b(?:pay|send|transfer)\b", re.IGNORECASE)
    credential_patterns = (*credential_patterns, hinglish_credential, hinglish_credential_reversed)
    financial_patterns = (*financial_patterns, hinglish_financial, contextual_financial)
    account_action_patterns = (*account_action_patterns, hinglish_claim)
    urgency_matches = _matches(urgency_patterns, message)
    # Urgency alone is common in legitimate reminders. It contributes only
    # when paired with a harmful request or explicit account threat.
    has_credential_request = _matched(credential_patterns, credential_text)
    has_financial_request = _matched(financial_patterns, message)
    has_account_link_action = bool(_extract_urls(message)) and (
        _matched(account_action_patterns, message) or has_credential_request or has_financial_request
    )
    has_urgency = bool(urgency_matches) and (has_credential_request or has_financial_request or has_account_link_action)
    if has_urgency:
        add_signal(8, "Pressure or a short deadline was detected alongside a consequential request", "Suspicious Urgency", "urgency", urgency_matches,
                   "Creates pressure through a deadline or account threat alongside a request to act.")

    if has_credential_request:
        add_signal(40, "The message asks the recipient to share or enter a credential or one-time code", "Credential Requests", "credential_request",
                   _matches(credential_patterns, credential_text), "Requests confidential authentication information.")

    if has_financial_request:
        add_signal(20, "The message requests a payment, transfer, fee, or financial action", "Financial Fraud", "financial_request",
                   _matches(financial_patterns, message), "Requests a payment or transfer that should be independently verified.")

    brands = _extract_brands(normalized)
    urls = _extract_urls(message)
    url_findings = _inspect_urls(urls, brands)
    if url_findings:
        # Preserve one base URL contribution, independent of the number of
        # findings. Each finding still carries its exact source URL excerpt.
        url_points = 30 if any(item["signal"] == "brand_impersonation" for item in url_findings) else 25
        url_reason = "; ".join(item["explanation"] for item in url_findings)
        reasons.append(url_reason)
        score += url_points
        if "Phishing Links" not in detected_types:
            detected_types.append("Phishing Links")
        for item in url_findings:
            evidence.append({**item, "risk_contribution": url_points if item is url_findings[0] else 0, "source": "message"})
        if any(item["signal"] == "brand_impersonation" for item in url_findings) and "Brand Impersonation" not in detected_types:
            detected_types.append("Brand Impersonation")

    if has_account_link_action:
        action_matches = _matches(account_action_patterns, message) or _matches(credential_patterns, credential_text) or _matches(financial_patterns, message)
        add_signal(20, "A link is paired with a credential, payment, account, or reward action", "Phishing Links", "account_action",
                   action_matches, "Pairs a link with a sensitive account, credential, or payment action.")

    # Sender-domain comparison is only meaningful when a recognized brand is
    # claimed alongside an action, and the provided sender is a parseable host.
    sender_host = _sender_host(sender)
    action_claim = _matched(BRAND_ACTION_PATTERN, message)
    sensitive_action = has_credential_request or has_financial_request or has_urgency or has_account_link_action
    if brands and sender_host and sensitive_action:
        mismatched = [brand for brand in brands if sender_host not in BRAND_DOMAINS[brand]]
        if mismatched:
            brand_names = ", ".join(brand.title() for brand in mismatched)
            brand_matches = []
            for brand in mismatched:
                for alias in BRAND_ALIASES[brand]:
                    brand_matches.extend(re.finditer(rf"(?<!\w){re.escape(alias)}(?!\w)", message, re.IGNORECASE))
            evidence_start = len(evidence)
            add_signal(25, f"User-supplied sender domain does not exactly match the local trusted-domain entry for {brand_names}; it is not authenticated metadata", "Brand Impersonation", "sender_domain_mismatch",
                       brand_matches[:1], "The message names a brand while the user-supplied sender domain does not match a locally listed domain; the sender value is not authenticated.")
            for item in evidence[evidence_start:]:
                item["sender_value"] = sender
                item["sender_value_is_authenticated"] = False
                item["source"] = "message_and_user_input"

    # Shorteners are a caution signal but not proof of maliciousness.
    if any(item["signal"] == "shortened_url" for item in url_findings):
        score += 12
        reasons.append("A shortened link hides the final destination; verify it independently")
        for item in url_findings:
            if item["signal"] == "shortened_url":
                item["risk_contribution"] = 12

    # A missing sender is weak context only; by itself it cannot raise risk.
    if not _sender_host(sender):
        score += 3
        reasons.append("Sender provenance was not supplied and could not be assessed")
        evidence.append({"signal": "missing_provenance", "matched_text": None, "explanation": "No parseable sender value was supplied. The scanner cannot authenticate sender identity.", "risk_contribution": 3, "source": "sender_input"})
        if "Missing Provenance" not in detected_types:
            detected_types.append("Missing Provenance")

    score = min(SCORE_SCALE, score)
    risk = next(tier for threshold, tier in RISK_THRESHOLDS if score >= threshold)
    status = "Threat" if score >= 20 else "Safe"

    if not detected_types:
        detected_types.append("No known threat detected")
        if not reasons:
            reasons.append("No specific warning patterns were detected by the rule-based checks")

    return {
        "risk": risk,
        "status": status,
        "score": score,
        "score_scale": SCORE_SCALE,
        "threat_type": ", ".join(detected_types),
        "reasons": reasons,
        "evidence": evidence,
        "recommendation": RECOMMENDATIONS[risk],
        "sender": sender or "Unknown",
        "channel": channel or "Unknown",
    }
