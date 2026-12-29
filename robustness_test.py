
import joblib
import pandas as pd
import os

MODEL_PATH = "models/phishing_detector.joblib"

print("Loading trained phishing detection model...")
model = joblib.load(MODEL_PATH)

test_urls = [
    "https://www.google.com",
    "https://www.wikipedia.org",
    "https://github.com",
    "https://www.microsoft.com",
    "http://secure-login-account-verify.example.com",
    "http://account-password-reset.example.com",
    "https://paypal-security-check.example.com",
    "http://192.0.2.10/login",
    "https://example.com/login",
    "https://example.com",
    "http://login.example.com",
    "https://www.example.com/account"
]

print("\n========== ROBUSTNESS TEST RESULTS ==========\n")

results = []

for url in test_urls:
    prediction = model.predict([url])[0]
    probabilities = model.predict_proba([url])[0]
    confidence = max(probabilities) * 100

    label = "Phishing" if prediction == 1 else "Safe"

    results.append({
        "URL": url,
        "Prediction": label,
        "Confidence (%)": round(confidence, 2)
    })

    print("URL:", url)
    print("Prediction:", label)
    print("Confidence:", round(confidence, 2), "%")
    print("-" * 65)

os.makedirs("reports", exist_ok=True)

df = pd.DataFrame(results)
df.to_csv("reports/robustness_test_results.csv", index=False)

print("\nRobustness testing completed!")
print("Results saved to reports/robustness_test_results.csv")

print("\n========== SUMMARY ==========")
print(df["Prediction"].value_counts())
