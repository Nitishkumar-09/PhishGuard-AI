
import re
import ipaddress

from urllib.parse import urlparse


URL_PATTERN = re.compile(
    r'https?://[^\s<>"\'\]\)]+|www\.[^\s<>"\'\]\)]+',
    re.IGNORECASE
)

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "ow.ly",
    "buff.ly",
    "cutt.ly"
}

CREDENTIAL_PATTERNS = [
    r"\benter your password\b",
    r"\bconfirm your password\b",
    r"\bverify your password\b",
    r"\bshare your password\b",
    r"\bprovide your credentials\b",
    r"\benter your login details\b",
    r"\bverify your account credentials\b"
]

URGENCY_PATTERNS = [
    r"\bimmediately\b",
    r"\burgent\b",
    r"\bwithin 24 hours\b",
    r"\baccount suspended\b",
    r"\baccount will be closed\b",
    r"\blast warning\b",
    r"\bact now\b"
]

PAYMENT_PATTERNS = [
    r"\bupdate your payment\b",
    r"\bpayment failed\b",
    r"\bwire transfer\b",
    r"\bgift card\b",
    r"\bpay immediately\b"
]

ATTACHMENT_PATTERNS = [
    r"\bopen the attachment\b",
    r"\benable macros\b",
    r"\bdownload the attached file\b",
    r"\battached invoice\b"
]


def find_matches(text, patterns):

    matches = []

    for pattern in patterns:

        if re.search(pattern, text, re.IGNORECASE):
            matches.append(pattern)

    return matches


def extract_urls(email_text):

    matches = URL_PATTERN.findall(email_text)

    cleaned_urls = []

    for url in matches:

        url = url.rstrip(".,;:!?")

        if url.lower().startswith("www."):
            url = "https://" + url

        if url not in cleaned_urls:
            cleaned_urls.append(url)

    return cleaned_urls


def inspect_url(url):

    parsed = urlparse(url)

    hostname = (parsed.hostname or "").lower()

    flags = []

    if not hostname:
        flags.append("Could not identify the hostname.")

    else:

        try:
            ipaddress.ip_address(hostname)

            flags.append(
                "URL uses an IP address instead of a domain name."
            )

        except ValueError:
            pass

        if "xn--" in hostname:
            flags.append(
                "Hostname contains punycode encoding."
            )

        if hostname in SHORTENERS:
            flags.append(
                "URL uses a known URL-shortening service."
            )

        if len(hostname) > 50:
            flags.append(
                "Hostname is unusually long."
            )

        if len(hostname.split(".")) > 4:
            flags.append(
                "Hostname contains many subdomains."
            )

    if parsed.scheme.lower() == "http":
        flags.append(
            "URL uses HTTP rather than HTTPS."
        )

    if parsed.username or parsed.password:
        flags.append(
            "URL contains user information before the hostname."
        )

    return {
        "url": url,
        "hostname": hostname,
        "flags": flags
    }


def run_security_checks(email_text):

    if not email_text or not email_text.strip():
        raise ValueError("Email content cannot be empty.")

    text = email_text.lower()

    urls = extract_urls(email_text)

    url_results = [
        inspect_url(url)
        for url in urls
    ]

    indicators = []

    score = 0

    # Credential harvesting indicators
    credential_matches = find_matches(
        text,
        CREDENTIAL_PATTERNS
    )

    if credential_matches:

        indicators.append(
            "Possible request for passwords or login credentials."
        )

        score += 25

    # Urgency indicators
    urgency_matches = find_matches(
        text,
        URGENCY_PATTERNS
    )

    if urgency_matches:

        indicators.append(
            "Urgent or threatening language detected."
        )

        score += 10

    # Payment indicators
    payment_matches = find_matches(
        text,
        PAYMENT_PATTERNS
    )

    if payment_matches:

        indicators.append(
            "Payment-related language requires verification."
        )

        score += 10

    # Attachment indicators
    attachment_matches = find_matches(
        text,
        ATTACHMENT_PATTERNS
    )

    if attachment_matches:

        indicators.append(
            "Email references a potentially risky attachment action."
        )

        score += 10

    # URL indicators
    if len(urls) > 1:

        indicators.append(
            "Multiple URLs found in the email."
        )

        score += 5

    for result in url_results:

        for flag in result["flags"]:

            indicators.append(
                f'{result["hostname"]}: {flag}'
            )

            if "IP address" in flag:
                score += 25

            elif "punycode" in flag:
                score += 25

            elif "shortening" in flag:
                score += 10

            elif "HTTP rather" in flag:
                score += 5

            elif "unusually long" in flag:
                score += 10

            elif "many subdomains" in flag:
                score += 10

            elif "user information" in flag:
                score += 20

    # Keep the score between 0 and 100
    score = min(score, 100)

    if score >= 50:
        risk_level = "High"

    elif score >= 25:
        risk_level = "Medium"

    else:
        risk_level = "Low"

    if not indicators:

        indicators.append(
            "No suspicious patterns were identified by the configured rules."
        )

    return {
        "heuristic_score": score,
        "heuristic_risk": risk_level,
        "indicators": indicators,
        "urls": url_results,
        "url_count": len(urls)
    }
