
import joblib
import numpy as np

model = joblib.load("models/phishing_detector.joblib")

url = "https://github.com"

vectorizer = model.named_steps["tfidf"]
classifier = model.named_steps["classifier"]

vector = vectorizer.transform([url])
features = vectorizer.get_feature_names_out()
contributions = vector.toarray()[0] * classifier.coef_[0]

print("\n========== GITHUB URL EXPLANATION ==========")
print("URL:", url)
print("Prediction:", "Phishing" if model.predict([url])[0] == 1 else "Safe")
print("Phishing probability:", round(model.predict_proba([url])[0][1] * 100, 2), "%")

active = np.flatnonzero(contributions)

ranked = sorted(
    active,
    key=lambda i: abs(contributions[i]),
    reverse=True
)

print("\nTop contributing URL patterns:")

for i in ranked[:15]:
    direction = "Phishing" if contributions[i] > 0 else "Safe"
    print(
        features[i],
        "| Contribution:", round(float(contributions[i]), 6),
        "| Pushes toward:", direction
    )
