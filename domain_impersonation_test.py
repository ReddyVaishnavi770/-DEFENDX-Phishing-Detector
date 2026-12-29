
 
from urllib.parse import urlparse
from difflib import SequenceMatcher
import pandas as pd
import os
import re

trusted_brands = {
    "google": ["google.com"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com"],
    "amazon": ["amazon.com"],
    "apple": ["apple.com"],
    "facebook": ["facebook.com"],
    "github": ["github.com"]
}

test_urls = [
    "https://www.google.com",
    "https://paypaI.com",
    "https://g00gle-login.com",
    "https://micros0ft-security.com",
    "https://www.paypal.com",
    "https://amazon-security-check.com",
    "https://github.com",
    "https://secure-google-login.com"
]

# Replace common number/character substitutions.
def normalize_text(text):
    text = text.lower()

    substitutions = {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "7": "t",
        "i": "l"
    }

    for old, new in substitutions.items():
        text = text.replace(old, new)

    return text


def check_impersonation(url):
    hostname = urlparse(url).hostname or ""
    hostname = hostname.lower().strip(".")

    labels = hostname.split(".")
    domain_labels = labels[:-1] if len(labels) > 1 else labels

    # Do not flag exact official domains or their subdomains.
    for brand, official_domains in trusted_brands.items():
        for official in official_domains:
            if hostname == official or hostname.endswith("." + official):
                return "No match detected", "", 0

    matches = []

    for brand in trusted_brands:
        normalized_brand = normalize_text(brand)

        for label in domain_labels:
            cleaned_label = re.sub(r"[^a-z0-9]", "", label)
            normalized_label = normalize_text(cleaned_label)

            similarity = SequenceMatcher(
                None,
                normalized_brand,
                normalized_label
            ).ratio()

            # Catch brand names embedded in longer labels.
            contains_brand = normalized_brand in normalized_label

            if contains_brand or similarity >= 0.75:
                matches.append({
                    "Brand": brand,
                    "Similarity (%)": round(similarity * 100, 2)
                })

    if matches:
        best_match = max(
            matches,
            key=lambda item: item["Similarity (%)"]
        )

        return (
            "Potential impersonation",
            best_match["Brand"],
            best_match["Similarity (%)"]
        )

    return "No match detected", "", 0


results = []

print("\n========== IMPROVED DOMAIN IMPERSONATION TEST ==========\n")

for url in test_urls:
    status, brand, similarity = check_impersonation(url)

    print("URL:", url)
    print("Result:", status)

    if brand:
        print("Possible brand:", brand)
        print("Similarity:", similarity, "%")

    print("-" * 55)

    results.append({
        "URL": url,
        "Result": status,
        "Possible Brand": brand,
        "Similarity (%)": similarity
    })

os.makedirs("reports", exist_ok=True)

pd.DataFrame(results).to_csv(
    "reports/domain_impersonation_results.csv",
    index=False
)

print("\nTesting completed!")
print("Report saved to reports/domain_impersonation_results.csv")

