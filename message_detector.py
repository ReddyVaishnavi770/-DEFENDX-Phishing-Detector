
 
import re
from urllib.parse import urlparse


# ==========================================
# MESSAGE PHISHING DETECTOR
# ==========================================

URGENT_WORDS = [
    "urgent",
    "immediately",
    "act now",
    "limited time",
    "expire",
    "suspended",
    "blocked",
    "verify now",
    "within 24 hours"
]

SENSITIVE_REQUESTS = [
    "password",
    "otp",
    "one time password",
    "bank details",
    "credit card",
    "debit card",
    "cvv",
    "pin",
    "upi pin"
]

REWARD_WORDS = [
    "you won",
    "winner",
    "free gift",
    "claim your prize",
    "lottery",
    "cash reward",
    "congratulations"
]

IMPERSONATION_WORDS = [
    "bank support",
    "customer care",
    "account department",
    "technical support",
    "security team",
    "official support"
]


def extract_links(message):
    pattern = r'https?://[^\s<>"\']+'
    links = re.findall(pattern, message)

    # Remove common punctuation from the end of extracted links.
    cleaned_links = []

    for link in links:
        link = link.rstrip(".,;:!?)]}")
        if link and link not in cleaned_links:
            cleaned_links.append(link)

    return cleaned_links


def analyze_message(message):

    text = message.lower()

    findings = []
    score = 0

    # 1. Urgency detection
    for word in URGENT_WORDS:
        if word in text:
            findings.append(
                f"Urgent language detected: {word}"
            )
            score += 10

    # 2. Sensitive information requests
    for word in SENSITIVE_REQUESTS:
        if word in text:
            findings.append(
                f"Sensitive information request detected: {word}"
            )
            score += 20

    # 3. Reward and prize detection
    for word in REWARD_WORDS:
        if word in text:
            findings.append(
                f"Suspicious reward language detected: {word}"
            )
            score += 10

    # 4. Impersonation language
    for word in IMPERSONATION_WORDS:
        if word in text:
            findings.append(
                f"Possible impersonation language: {word}"
            )
            score += 10

    # 5. Basic URL indicators
    links = extract_links(message)

    for link in links:

        parsed = urlparse(link)
        hostname = parsed.hostname or ""

        if not hostname:
            findings.append(
                f"Invalid or incomplete URL detected: {link}"
            )
            score += 10
            continue

        if parsed.scheme != "https":
            findings.append(
                f"Link does not use HTTPS: {link}"
            )
            score += 10

        if "@" in link:
            findings.append(
                f"Link contains an @ symbol: {link}"
            )
            score += 15

        if hostname.count("-") >= 2:
            findings.append(
                f"Link contains multiple domain hyphens: {link}"
            )
            score += 10

    score = min(score, 100)

    if score >= 60:
        classification = "Malicious"

    elif score >= 30:
        classification = "Suspicious"

    else:
        classification = "Safe"

    if not findings:
        findings.append(
            "No configured suspicious message indicators detected."
        )

    return {
        "Classification": classification,
        "Risk Score": score,
        "Findings": findings,
        "Extracted Links": links
    }


# ==========================================
# BASIC DETECTOR TESTS
# ==========================================

if __name__ == "__main__":

    test_messages = [
        "Your bank account is suspended. "
        "Verify now and provide your OTP immediately.",

        "Congratulations! You won a free gift. "
        "Claim your prize now.",

        "Your appointment is confirmed for tomorrow "
        "at 10:30 AM. Thank you.",

        "URGENT! Your account will expire. "
        "Confirm your password at "
        "http://secure-login-example.com/verify"
    ]

    print("\n===== EMAIL AND SMS PHISHING DETECTOR =====")

    for index, message in enumerate(test_messages, start=1):

        result = analyze_message(message)

        print("\nMessage:", index)
        print("Text:", message)
        print("Classification:", result["Classification"])
        print("Risk Score:", result["Risk Score"])

        print("Findings:")
        for finding in result["Findings"]:
            print("-", finding)

        print("Extracted Links:", result["Extracted Links"])
        print("-" * 60)

