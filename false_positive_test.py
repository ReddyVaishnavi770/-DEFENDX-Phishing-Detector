
import joblib
import pandas as pd
import os

print("Loading phishing detection model...")

model = joblib.load("models/phishing_detector.joblib")

urls = [
    "https://www.google.com",
    "https://www.youtube.com",
    "https://www.wikipedia.org",
    "https://github.com",
    "https://www.microsoft.com",
    "https://www.apple.com",
    "https://www.amazon.com",
    "https://www.linkedin.com",
    "https://www.instagram.com",
    "https://www.facebook.com",
    "https://www.python.org",
    "https://www.openai.com",
    "https://www.netflix.com",
    "https://www.adobe.com",
    "https://www.ibm.com",
    "https://www.oracle.com",
    "https://www.salesforce.com",
    "https://www.nvidia.com",
    "https://www.coursera.org",
    "https://www.w3.org"
]

results = []

print("\n========== FALSE POSITIVE TEST ==========\n")

for url in urls:
    prediction = model.predict([url])[0]
    probabilities = model.predict_proba([url])[0]

    phishing_probability = probabilities[1] * 100
    label = "Phishing" if prediction == 1 else "Safe"

    print("URL:", url)
    print("Prediction:", label)
    print("Phishing probability:", round(phishing_probability, 2), "%")
    print("-" * 60)

    results.append({
        "URL": url,
        "Prediction": label,
        "Phishing Probability (%)": round(phishing_probability, 2)
    })

os.makedirs("reports", exist_ok=True)

df = pd.DataFrame(results)
df.to_csv("reports/false_positive_test_results.csv", index=False)

false_positives = (df["Prediction"] == "Phishing").sum()

print("\n========== SUMMARY ==========")
print("Total URLs tested:", len(df))
print("Predicted Safe:", (df["Prediction"] == "Safe").sum())
print("Potential false positives:", false_positives)

print("\nResults saved to reports/false_positive_test_results.csv")
