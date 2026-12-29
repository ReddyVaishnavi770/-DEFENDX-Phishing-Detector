
from urllib.parse import urlparse


def analyze_qr_content(
    content,
    model,
    check_impersonation,
    analyze_url
):
    """
    Analyze QR content using the existing DEFEND X
    machine learning model and security functions.

    Does not open or visit the extracted URL.
    """

    content = content.strip()

    if not content:
        return {
            "Content Type": "Empty",
            "Status": "Invalid",
            "Message": "QR code contains no readable content."
        }

    # Check whether the QR content is an HTTP/HTTPS URL.
    parsed = urlparse(content)

    if (
        parsed.scheme.lower() not in ("http", "https")
        or not parsed.hostname
        or "." not in parsed.hostname
    ):
        return {
            "Content Type": "Text",
            "Extracted Content": content,
            "Status": "Text only",
            "Message": (
                "This QR code contains text rather than "
                "a supported HTTP/HTTPS URL. No website was opened."
            )
        }

    if model is None:
        return {
            "Content Type": "URL",
            "Extracted Content": content,
            "Status": "Analysis unavailable",
            "Message": "The phishing detection model is unavailable."
        }

    try:
        # Use the existing DEFEND X ML model.
        prediction = model.predict([content])[0]

        probabilities = model.predict_proba([content])[0]
        confidence = float(max(probabilities) * 100)

        if prediction == 1:
            ml_prediction = "Phishing"
        else:
            ml_prediction = "Safe"

        # Reuse existing brand impersonation detection.
        impersonation = check_impersonation(content)

        # Reuse existing URL feature analysis.
        features = analyze_url(content)

        findings = []

        if ml_prediction == "Phishing":
            findings.append(
                "Machine learning detected a phishing URL."
            )

        if impersonation["Status"] == "Potential impersonation":
            findings.append(
                "Potential brand impersonation detected: "
                + impersonation["Possible Brand"]
            )

        if not findings:
            findings.append(
                "No phishing prediction or known brand "
                "impersonation was detected."
            )

        return {
            "Content Type": "URL",
            "Extracted Content": content,
            "ML Prediction": ml_prediction,
            "Confidence": round(confidence, 2),
            "Impersonation Status": impersonation["Status"],
            "Possible Brand": impersonation["Possible Brand"],
            "Brand Similarity": impersonation["Similarity"],
            "URL Features": features,
            "Findings": findings,
            "Status": "Analysis completed"
        }

    except Exception as error:
        return {
            "Content Type": "URL",
            "Extracted Content": content,
            "Status": "Analysis error",
            "Message": str(error)
        }
