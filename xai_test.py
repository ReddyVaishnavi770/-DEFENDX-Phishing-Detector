
import joblib
import numpy as np

MODEL_PATH = "models/phishing_detector.joblib"

print("Loading trained phishing detection model...")

model = joblib.load(MODEL_PATH)

# Get the TF-IDF vectorizer and Logistic Regression classifier
vectorizer = model.named_steps["tfidf"]
classifier = model.named_steps["classifier"]


def explain_prediction(url, top_n=8):

    # Convert URL into TF-IDF features
    features = vectorizer.transform([url])

    # Calculate contribution of each character pattern
    coefficients = classifier.coef_[0]

    contributions = features.multiply(coefficients).toarray()[0]

    # Get model prediction
    prediction = model.predict([url])[0]

    # For Safe predictions, reverse contribution direction
    if prediction == 0:
        contributions = -contributions

    feature_names = vectorizer.get_feature_names_out()

    # Find patterns that support the prediction
    supporting_indices = np.where(contributions > 0)[0]
    supporting_indices = sorted(
        supporting_indices,
        key=lambda i: contributions[i],
        reverse=True
    )[:top_n]

    # Find patterns that oppose the prediction
    opposing_indices = np.where(contributions < 0)[0]
    opposing_indices = sorted(
        opposing_indices,
        key=lambda i: contributions[i]
    )[:top_n]

    print("\n========== EXPLAINABLE AI ==========")

    print(
        "Prediction:",
        "Phishing" if prediction == 1 else "Safe"
    )

    print("\nPatterns supporting this prediction:")

    if len(supporting_indices) == 0:
        print("No significant supporting patterns found.")

    for i in supporting_indices:
        print(
            repr(feature_names[i]),
            "Contribution:",
            round(float(contributions[i]), 4)
        )

    print("\nPatterns opposing this prediction:")

    if len(opposing_indices) == 0:
        print("No significant opposing patterns found.")

    for i in opposing_indices:
        print(
            repr(feature_names[i]),
            "Contribution:",
            round(float(contributions[i]), 4)
        )

    print("\n====================================")


# Test the explanation
url = input("\nEnter a URL to analyze: ").strip()

if not url.startswith(("http://", "https://")):
    print("Please enter a URL starting with http:// or https://")

else:
    explain_prediction(url)
