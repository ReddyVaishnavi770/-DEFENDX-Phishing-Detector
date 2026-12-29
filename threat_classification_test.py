
import joblib
import pandas as pd
import os

print("Loading phishing detection model...")

model = joblib.load("models/phishing_detector.joblib")

def classify_threat(url):
    probabilities = model.predict_proba([url])[0]
    phishing_probability = float(probabilities[1]) * 100

    if phishing_probability < 30:
        threat_level = "Safe"
    elif phishing_probability < 70:
        threat_level = "Suspicious"
    else:
        threat_level = "Malicious"

    return round(phishing_probability, 2), threat_level


test_urls = [
    "https://www.google.com",
    "https://www.wikipedia.org",
    "https://github.com",
    "https://www.microsoft.com",
    "http://secure-login-account-verify.example.com",
    "http://account-password-reset.example.com",
    "https://paypal-security-check.example.com",
    "https://example.com/login"
]

results = []

print("\n========== THREE-LEVEL THREAT CLASSIFICATION ==========\n")

for url in test_urls:
    risk_score, threat_level = classify_threat(url)

    print("URL:", url)
    print("Risk Score:", risk_score, "/ 100")
    print("Threat Level:", threat_level)
    print("-" * 60)

    results.append({
        "URL": url,
        "Risk Score": risk_score,
        "Threat Level": threat_level
    })

os.makedirs("reports", exist_ok=True)

df = pd.DataFrame(results)

df.to_csv(
    "reports/threat_classification_results.csv",
    index=False
)

print("\n========== THREAT SUMMARY ==========")
print(df["Threat Level"].value_counts())

print("\nResults saved to reports/threat_classification_results.csv")
