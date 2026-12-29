 
import re
from urllib.parse import urlparse


# ==========================================
# MULTILINGUAL LANGUAGE DETECTION
# ==========================================

LANGUAGE_SCRIPTS = {
    "Telugu": (0x0C00, 0x0C7F),
    "Hindi": (0x0900, 0x097F),
    "Tamil": (0x0B80, 0x0BFF),
    "English": (0x0041, 0x007A)
}


def detect_language(message):

    counts = {
        "Telugu": 0,
        "Hindi": 0,
        "Tamil": 0,
        "English": 0
    }

    for char in message:

        code = ord(char)

        for language, (start, end) in LANGUAGE_SCRIPTS.items():

            if start <= code <= end:

                if language == "English" and not char.isalpha():
                    continue

                counts[language] += 1
                break

    detected = [
        language
        for language, count in counts.items()
        if count > 0
    ]

    if not detected:
        return "Unknown"

    if len(detected) == 1:
        return detected[0]

    detected.sort(key=lambda language: counts[language], reverse=True)

    if counts[detected[0]] >= counts[detected[1]] * 2:
        return detected[0]

    return "Mixed (" + " + ".join(detected) + ")"


# ==========================================
# SUSPICIOUS MESSAGE KEYWORDS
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


# Native-script suspicious phrases.
# These are keyword indicators, not a complete translation system.

MULTILINGUAL_KEYWORDS = {

    "Telugu": {
        "Urgency": [
            "వెంటనే",
            "తక్షణమే",
            "త్వరగా",
            "ఖాతా నిలిపివేయబడింది",
            "గడువు ముగుస్తుంది",
            "ఇప్పుడే ధృవీకరించండి"
        ],

        "Sensitive information": [
            "పాస్‌వర్డ్",
            "ఓటిపి",
            "ఒటిపి",
            "బ్యాంక్ వివరాలు",
            "క్రెడిట్ కార్డ్",
            "డెబిట్ కార్డ్",
            "పిన్ నంబర్",
            "యుపిఐ పిన్"
        ],

        "Rewards": [
            "బహుమతి",
            "లాటరీ",
            "మీరు గెలుచుకున్నారు",
            "బహుమతిని పొందండి",
            "నగదు బహుమతి"
        ],

        "Impersonation": [
            "బ్యాంక్ సపోర్ట్",
            "కస్టమర్ కేర్",
            "సాంకేతిక మద్దతు",
            "అధికారిక మద్దతు"
        ]
    },

    "Hindi": {
        "Urgency": [
            "तुरंत",
            "अभी कार्रवाई करें",
            "जल्दी करें",
            "खाता बंद",
            "खाता निलंबित",
            "समाप्त हो जाएगा",
            "अभी सत्यापित करें"
        ],

        "Sensitive information": [
            "पासवर्ड",
            "ओटीपी",
            "बैंक विवरण",
            "क्रेडिट कार्ड",
            "डेबिट कार्ड",
            "पिन नंबर",
            "यूपीआई पिन"
        ],

        "Rewards": [
            "आप जीत गए",
            "इनाम",
            "लॉटरी",
            "मुफ्त उपहार",
            "नकद पुरस्कार",
            "पुरस्कार प्राप्त करें"
        ],

        "Impersonation": [
            "बैंक सहायता",
            "ग्राहक सेवा",
            "तकनीकी सहायता",
            "आधिकारिक सहायता"
        ]
    },

    "Tamil": {
        "Urgency": [
            "உடனே",
            "உடனடியாக",
            "விரைவாக",
            "கணக்கு முடக்கப்பட்டது",
            "காலாவதியாகும்",
            "இப்போதே சரிபார்க்கவும்"
        ],

        "Sensitive information": [
            "கடவுச்சொல்",
            "ஓடிபி",
            "வங்கி விவரங்கள்",
            "கிரெடிட் கார்டு",
            "டெபிட் கார்டு",
            "பின் எண்",
            "யுபிஐ பின்"
        ],

        "Rewards": [
            "பரிசு",
            "நீங்கள் வெற்றி பெற்றுள்ளீர்கள்",
            "இலவச பரிசு",
            "லாட்டரி",
            "பணப் பரிசு"
        ],

        "Impersonation": [
            "வங்கி ஆதரவு",
            "வாடிக்கையாளர் சேவை",
            "தொழில்நுட்ப ஆதரவு",
            "அதிகாரப்பூர்வ ஆதரவு"
        ]
    }
}


# ==========================================
# LINK EXTRACTION
# ==========================================

def extract_links(message):

    pattern = r'https?://[^\s<>"\']+'

    links = re.findall(pattern, message)

    cleaned_links = []

    for link in links:

        link = link.rstrip(".,;:!?)]}")

        if link and link not in cleaned_links:
            cleaned_links.append(link)

    return cleaned_links


# ==========================================
# MESSAGE PHISHING DETECTOR
# ==========================================

def analyze_message(message):

    text = message.lower()

    findings = []
    score = 0

    detected_language = detect_language(message)

    # 1. English urgency detection

    for word in URGENT_WORDS:

        if word in text:

            findings.append(
                f"Urgent language detected: {word}"
            )

            score += 10

    # 2. English sensitive information detection

    for word in SENSITIVE_REQUESTS:

        if word in text:

            findings.append(
                f"Sensitive information request detected: {word}"
            )

            score += 20

    # 3. English reward detection

    for word in REWARD_WORDS:

        if word in text:

            findings.append(
                f"Suspicious reward language detected: {word}"
            )

            score += 10

    # 4. English impersonation detection

    for word in IMPERSONATION_WORDS:

        if word in text:

            findings.append(
                f"Possible impersonation language: {word}"
            )

            score += 10

    # 5. Native-language keyword detection

    for language, categories in MULTILINGUAL_KEYWORDS.items():

        for category, words in categories.items():

            for word in words:

                if word in text:

                    findings.append(
                        f"{language} {category} indicator detected: {word}"
                    )

                    if category == "Sensitive information":
                        score += 20

                    elif category == "Urgency":
                        score += 10

                    else:
                        score += 10

    # 6. URL indicators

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

    # 7. Final risk score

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
        "Detected Language": detected_language,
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

        "మీ ఖాతా నిలిపివేయబడింది. "
        "వెంటనే మీ ఓటిపి మరియు పాస్‌వర్డ్ ఇవ్వండి.",

        "आपका खाता बंद हो जाएगा। "
        "तुरंत अपना ओटीपी और पासवर्ड दें।",

        "உங்கள் கணக்கு முடக்கப்பட்டது. "
        "உடனே உங்கள் ஓடிபி மற்றும் கடவுச்சொல்லை வழங்கவும்.",

        "Your appointment is confirmed for tomorrow "
        "at 10:30 AM. Thank you."
    ]

    print("\n===== MULTILINGUAL MESSAGE DETECTOR =====")

    for index, message in enumerate(test_messages, start=1):

        result = analyze_message(message)

        print("\nMessage:", index)
        print("Text:", message)

        print(
            "Detected Language:",
            result["Detected Language"]
        )

        print(
            "Classification:",
            result["Classification"]
        )

        print(
            "Risk Score:",
            result["Risk Score"]
        )

        print("Findings:")

        for finding in result["Findings"]:
            print("-", finding)

        print(
            "Extracted Links:",
            result["Extracted Links"]
        )

        print("-" * 60)


