 
import streamlit as st
import joblib
import os
import json
import ipaddress
import pandas as pd
import numpy as np
import re

from datetime import datetime
from urllib.parse import urlparse
from difflib import SequenceMatcher
from message_detector import analyze_message
from qr_detector import analyze_qr_image
from qr_analysis import analyze_qr_content


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="DEFEND X | Digital Fraud Detection",
    page_icon="🛡️",
    layout="wide"
)

MODEL_PATH = "models/phishing_detector.joblib"
HISTORY_PATH = "reports/prediction_history.csv"
MESSAGE_HISTORY_PATH = "reports/message_history.csv"
QR_HISTORY_PATH = "reports/qr_scan_history.csv"


# ==========================================
# LOAD MODEL
# ==========================================

@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)


model = None

if os.path.exists(MODEL_PATH):
    model = load_model()


# ==========================================
# URL FEATURE ANALYSIS
# ==========================================

def analyze_url(url):

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    try:
        ipaddress.ip_address(hostname)
        has_ip = True
    except ValueError:
        has_ip = False

    domain_parts = hostname.split(".") if hostname else []
    subdomains = max(0, len(domain_parts) - 2)

    return {
        "HTTPS enabled": parsed.scheme == "https",
        "URL length": len(url),
        "Domain length": len(hostname),
        "Number of subdomains": subdomains,
        "Hyphens": url.count("-"),
        "Dots": url.count("."),
        "At symbols": url.count("@"),
        "Digits": sum(char.isdigit() for char in url),
        "IP address used": has_ip
    }


# ==========================================
# DOMAIN IMPERSONATION DETECTOR
# ==========================================

TRUSTED_BRANDS = {
    "google": ["google.com"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com"],
    "amazon": ["amazon.com"],
    "apple": ["apple.com"],
    "facebook": ["facebook.com"],
    "github": ["github.com"]
}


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

    for brand, official_domains in TRUSTED_BRANDS.items():

        for official in official_domains:

            if hostname == official or hostname.endswith("." + official):

                return {
                    "Status": "No match detected",
                    "Possible Brand": "",
                    "Similarity": 0
                }

    matches = []

    for brand in TRUSTED_BRANDS:

        normalized_brand = normalize_text(brand)

        for label in domain_labels:

            cleaned_label = re.sub(r"[^a-z0-9]", "", label)
            normalized_label = normalize_text(cleaned_label)

            similarity = SequenceMatcher(
                None,
                normalized_brand,
                normalized_label
            ).ratio()

            contains_brand = normalized_brand in normalized_label

            if contains_brand or similarity >= 0.75:

                matches.append({
                    "Brand": brand,
                    "Similarity": round(similarity * 100, 2)
                })

    if matches:

        best_match = max(
            matches,
            key=lambda item: item["Similarity"]
        )

        return {
            "Status": "Potential impersonation",
            "Possible Brand": best_match["Brand"],
            "Similarity": best_match["Similarity"]
        }

    return {
        "Status": "No match detected",
        "Possible Brand": "",
        "Similarity": 0
    }


# ==========================================
# SAVE URL HISTORY
# ==========================================

def save_history(url, prediction, confidence, impersonation):

    os.makedirs("reports", exist_ok=True)

    record = pd.DataFrame([{
        "Date and Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "URL": url,
        "Prediction": prediction,
        "Confidence": round(confidence, 2),
        "Impersonation Status": impersonation["Status"],
        "Possible Brand": impersonation["Possible Brand"],
        "Brand Similarity": impersonation["Similarity"]
    }])

    record.to_csv(
        HISTORY_PATH,
        mode="a",
        header=not os.path.exists(HISTORY_PATH),
        index=False
    )




# ==========================================
# SAVE QR SCAN HISTORY
# ==========================================

def save_qr_history(content, content_type, prediction,
                    confidence, impersonation_status, possible_brand):

    os.makedirs("reports", exist_ok=True)

    record = pd.DataFrame([{
        "Date and Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Extracted Content": content,
        "Content Type": content_type,
        "ML Prediction": prediction,
        "Confidence": round(confidence, 2),
        "Impersonation Status": impersonation_status,
        "Possible Brand": possible_brand
    }])

    record.to_csv(
        QR_HISTORY_PATH,
        mode="a",
        header=not os.path.exists(QR_HISTORY_PATH),
        index=False
    )


# ==========================================
# READ URL HISTORY
# ==========================================

def get_history():

    if not os.path.exists(HISTORY_PATH):
        return pd.DataFrame()

    try:
        return pd.read_csv(HISTORY_PATH)

    except Exception as error:
        st.error(f"Could not read URL history: {error}")
        return pd.DataFrame()


# ==========================================
# READ MESSAGE HISTORY
# ==========================================

def get_message_history():

    if not os.path.exists(MESSAGE_HISTORY_PATH):
        return pd.DataFrame()

    try:
        return pd.read_csv(MESSAGE_HISTORY_PATH)

    except Exception as error:
        st.error(f"Could not read message history: {error}")
        return pd.DataFrame()


# ==========================================
# EXPLAINABLE AI
# ==========================================

def explain_url(url, top_n=8):

    try:

        vectorizer = model.named_steps["tfidf"]
        classifier = model.named_steps["classifier"]

        url_vector = vectorizer.transform([url])

        coefficients = classifier.coef_[0]
        feature_names = vectorizer.get_feature_names_out()

        contributions = url_vector.toarray()[0] * coefficients

        supporting_data = []
        opposing_data = []

        for index in np.flatnonzero(contributions):

            contribution = float(contributions[index])

            item = {
                "URL Pattern": feature_names[index],
                "Contribution": round(contribution, 6)
            }

            if contribution > 0:
                supporting_data.append(item)

            elif contribution < 0:
                opposing_data.append(item)

        supporting_data.sort(
            key=lambda item: item["Contribution"],
            reverse=True
        )

        opposing_data.sort(
            key=lambda item: item["Contribution"]
        )

        return supporting_data[:top_n], opposing_data[:top_n]

    except Exception as error:

        st.error(f"XAI error: {error}")
        return [], []


# ==========================================
# MESSAGE SCANNER
# ==========================================

def message_scanner(message_type):

    st.title(f"📩 {message_type} Phishing Scanner")

    st.write(
        f"Analyze suspicious {message_type.lower()} content "
        "using rule-based threat detection and URL machine learning."
    )

    with st.form(f"{message_type}_form"):

        message_text = st.text_area(
            f"Paste your {message_type} here",
            placeholder="Paste suspicious message content...",
            height=200
        )

        submitted = st.form_submit_button(
            "Analyze Message",
            width="stretch"
        )

    if not submitted:
        return

    if not message_text.strip():
        st.warning("Please enter a message.")
        return

    # ======================================
    # 1. MESSAGE RULE-BASED ANALYSIS
    # ======================================

    result = analyze_message(message_text)

    detected_language = result["Detected Language"]

    base_score = result["Risk Score"]
    findings = list(result["Findings"])
    extracted_links = result["Extracted Links"]

    url_analysis = []
    url_risk_points = 0

    # ======================================
    # 2. MACHINE LEARNING URL ANALYSIS
    # ======================================

    for link in extracted_links:

        parsed_link = urlparse(link)

        if (
            parsed_link.scheme not in ("http", "https")
            or not parsed_link.hostname
        ):

            url_analysis.append({
                "URL": link,
                "ML Prediction": "Invalid URL",
                "Confidence": None,
                "Impersonation Status": "Not checked",
                "Possible Brand": "",
                "Brand Similarity": None
            })

            findings.append(
                f"Invalid embedded URL detected: {link}"
            )

            url_risk_points = max(url_risk_points, 15)
            continue

        if model is None:

            url_analysis.append({
                "URL": link,
                "ML Prediction": "Model unavailable",
                "Confidence": None,
                "Impersonation Status": "Not checked",
                "Possible Brand": "",
                "Brand Similarity": None
            })

            findings.append(
                "Embedded URL could not be checked because the ML model is unavailable."
            )

            url_risk_points = max(url_risk_points, 15)
            continue

        try:

            prediction = model.predict([link])[0]
            probabilities = model.predict_proba([link])[0]
            confidence = max(probabilities) * 100

            if prediction == 1:

                ml_prediction = "Phishing"

                # A phishing URL adds 45 points.
                url_risk_points = max(url_risk_points, 45)

                findings.append(
                    f"Machine learning detected a phishing URL: {link}"
                )

            else:

                ml_prediction = "Safe"

            impersonation = check_impersonation(link)

            if impersonation["Status"] == "Potential impersonation":

                # Potential brand impersonation adds at least 25 points.
                url_risk_points = max(url_risk_points, 25)

                findings.append(
                    "Potential brand impersonation detected: "
                    f'{impersonation["Possible Brand"]} in {link}'
                )

            url_analysis.append({
                "URL": link,
                "ML Prediction": ml_prediction,
                "Confidence": round(confidence, 2),
                "Impersonation Status": impersonation["Status"],
                "Possible Brand": impersonation["Possible Brand"],
                "Brand Similarity": impersonation["Similarity"]
            })

        except Exception as error:

            st.error(f"URL analysis error: {error}")

            url_analysis.append({
                "URL": link,
                "ML Prediction": "Analysis error",
                "Confidence": None,
                "Impersonation Status": "Not checked",
                "Possible Brand": "",
                "Brand Similarity": None
            })

            findings.append(
                f"Embedded URL analysis failed: {link}"
            )

            url_risk_points = max(url_risk_points, 15)

    # ======================================
    # 3. COMBINE MESSAGE AND URL RISK
    # ======================================

    final_score = min(
        100,
        base_score + url_risk_points
    )

    if final_score >= 60:
        classification = "Malicious"

    elif final_score >= 30:
        classification = "Suspicious"

    else:
        classification = "Safe"

    if not findings:
        findings = [
            "No configured suspicious message indicators detected."
        ]

    # ======================================
    # 4. DISPLAY FINAL MESSAGE RESULT
    # ======================================

    st.divider()
    st.subheader("🔍 Message Analysis Results")

    st.info(f"🌐 Detected Language: **{detected_language}**")

    col1, col2 = st.columns(2)

    col1.metric(
        "Threat Classification",
        classification
    )

    col2.metric(
        "Message Risk Score",
        f"{final_score}/100"
    )

    if classification == "Malicious":

        st.error("🚨 High-risk message detected!")

    elif classification == "Suspicious":

        st.warning("⚠️ Suspicious message detected!")

    else:

        st.success(
            "No configured suspicious message indicators detected."
        )

    st.subheader("Detection Explanations")

    for finding in findings:
        st.write("•", finding)

    # ======================================
    # 5. DISPLAY EXTRACTED LINKS
    # ======================================

    st.divider()
    st.subheader("🔗 Extracted Links")

    if extracted_links:

        for link in extracted_links:
            st.code(link)

    else:

        st.info("No links detected in this message.")

    # ======================================
    # 6. DISPLAY ML URL ANALYSIS
    # ======================================

    if url_analysis:

        st.divider()
        st.subheader("🧠 Machine Learning URL Analysis")

        for item in url_analysis:

            st.markdown(f'#### URL: {item["URL"]}')

            if item["ML Prediction"] == "Phishing":

                st.error(
                    "🚨 ML Prediction: Phishing | "
                    f'Confidence: {item["Confidence"]:.2f}%'
                )

            elif item["ML Prediction"] == "Safe":

                st.success(
                    "ML Prediction: Safe | "
                    f'Confidence: {item["Confidence"]:.2f}%'
                )

            elif item["ML Prediction"] == "Invalid URL":

                st.warning("Invalid URL: ML analysis not performed.")

            elif item["ML Prediction"] == "Model unavailable":

                st.warning("URL detection model is unavailable.")

            else:

                st.warning("URL analysis could not be completed.")

            if item["Impersonation Status"] == "Potential impersonation":

                st.error("⚠️ Potential brand impersonation detected!")

                st.write(
                    "Possible Brand:",
                    item["Possible Brand"]
                )

                st.write(
                    "Brand Similarity:",
                    f'{item["Brand Similarity"]:.2f}%'
                )

            elif item["Impersonation Status"] == "No match detected":

                st.info("No known brand impersonation pattern detected.")

    # ======================================
    # 7. SAVE PERMANENT MESSAGE HISTORY
    # ======================================

    try:

        os.makedirs("reports", exist_ok=True)

        history_record = {
            "Date and Time": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "Message Type": message_type,
            "Detected Language": detected_language,
            "Message": message_text,
            "Classification": classification,
            "Risk Score": final_score,
            "Findings": json.dumps(
                findings,
                ensure_ascii=False
            ),
            "Extracted Links": json.dumps(
                extracted_links,
                ensure_ascii=False
            ),
            "URL Analysis": json.dumps(
                url_analysis,
                ensure_ascii=False
            )
        }

        new_record = pd.DataFrame([history_record])

        if os.path.exists(MESSAGE_HISTORY_PATH):

            old_history = pd.read_csv(MESSAGE_HISTORY_PATH)

            updated_history = pd.concat(
                [old_history, new_record],
                ignore_index=True
            )

        else:

            updated_history = new_record

        updated_history.to_csv(
            MESSAGE_HISTORY_PATH,
            index=False
        )

        st.success(
            "✅ Message scan saved permanently to history!"
        )

    except Exception as error:

        st.error(
            f"Could not save message history: {error}"
        )

    st.caption(
        "Final message classification combines rule-based message "
        "indicators, embedded URL machine-learning predictions and "
        "brand impersonation checks. Model predictions are estimates, "
        "not guarantees. Submitted websites are never opened or visited."
    )

 

                    

# ==========================================
# SIDEBAR NAVIGATION
# ==========================================

st.sidebar.title("🛡️ DEFEND X")

st.sidebar.caption("Digital Fraud Detection System")

st.sidebar.divider()

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Home",
        "URL Scanner",
        "QR Scanner",
        "SMS Scanner",
        "Email Scanner",
        "Explainable AI",
        "Analytics Dashboard",
        "Scan History"
    ]
)

st.sidebar.divider()

st.sidebar.info("AI-Powered Cybersecurity Project")


# ==========================================
# HOME PAGE
# ==========================================

if page == "Home":

    st.title("🛡️ AI-Powered Digital Fraud Detection")

    st.write(
        "Welcome to DEFEND X. Analyze suspicious URLs, "
        "SMS messages and emails using intelligent "
        "cybersecurity detection techniques."
    )

    st.info(
        "Choose a scanner or dashboard page from the sidebar."
    )

    url_history = get_history()
    message_history = get_message_history()

    total_urls = len(url_history)
    total_messages = len(message_history)

    if not url_history.empty and "Prediction" in url_history.columns:

        safe_urls = (url_history["Prediction"] == "Safe").sum()
        phishing_urls = (url_history["Prediction"] == "Phishing").sum()

    else:

        safe_urls = 0
        phishing_urls = 0

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Scans", total_urls + total_messages)
    col2.metric("URL Scans", total_urls)
    col3.metric("Message Scans", total_messages)

    col1, col2 = st.columns(2)

    col1.metric("Safe URL Predictions", int(safe_urls))
    col2.metric("Phishing URL Predictions", int(phishing_urls))

    st.divider()

    st.subheader("Available Security Tools")

    col1, col2 = st.columns(2)

    with col1:

        st.markdown("### 🌐 URL Scanner")
        st.write("Detect potentially phishing website URLs.")

        st.markdown("### 📱 SMS Scanner")
        st.write("Analyze suspicious SMS messages.")

        st.markdown("### 📧 Email Scanner")
        st.write("Analyze suspicious email content.")

    with col2:

        st.markdown("### 🧠 Explainable AI")
        st.write("Understand URL model prediction patterns.")

        st.markdown("### 📊 Analytics Dashboard")
        st.write("View URL, SMS and Email statistics.")

        st.markdown("### 📜 Scan History")
        st.write("Review previously scanned records.")


# ==========================================
# QR CODE SCANNER PAGE
# ==========================================

elif page == "QR Scanner":

    st.title("📷 QR Code Phishing Detector")

    st.write(
        "Upload a QR code image to extract and analyze "
        "its embedded URL or text."
    )

    st.warning(
        "Security notice: Extracted links are analyzed as text. "
        "DEFEND X never opens or visits the embedded websites."
    )

    with st.form("qr_scanner_form"):

        uploaded_qr = st.file_uploader(
            "Upload QR Code Image",
            type=["png", "jpg", "jpeg", "bmp", "webp"],
            help="Upload an image containing one or more QR codes."
        )

        qr_submitted = st.form_submit_button(
            "🔍 Scan QR Code",
            width="stretch"
        )

    if qr_submitted:

        if uploaded_qr is None:

            st.warning("Please upload a QR code image.")

        else:

            try:

                image_bytes = uploaded_qr.getvalue()

                with st.spinner("Detecting QR code..."):

                    qr_result = analyze_qr_image(image_bytes)

                if not qr_result["success"]:

                    st.error(qr_result["message"])

                else:

                    st.success(qr_result["message"])

                    for index, item in enumerate(
                        qr_result["results"],
                        start=1
                    ):

                        st.divider()
                        st.subheader(f"QR Code {index}")

                        content = item["content"]

                        st.write("**Extracted Content:**")
                        st.code(content, language="text")

                        if item["is_url"]:

                            analysis = analyze_qr_content(
                                content,
                                model,
                                check_impersonation,
                                analyze_url
                            )

                            if analysis["Status"] != "Analysis completed":

                                st.error(
                                    analysis.get(
                                        "Message",
                                        analysis["Status"]
                                    )
                                )

                                save_qr_history(
                                    content,
                                    "URL",
                                    "Analysis failed",
                                    0,
                                    "Not analyzed",
                                    ""
                                )

                                continue

                            st.subheader("🛡️ Security Analysis")

                            prediction = analysis["ML Prediction"]
                            confidence = analysis["Confidence"]

                            save_qr_history(
                                content,
                                "URL",
                                prediction,
                                confidence,
                                analysis["Impersonation Status"],
                                analysis["Possible Brand"]
                            )

                            col1, col2 = st.columns(2)

                            col1.metric(
                                "ML Prediction",
                                prediction
                            )

                            col2.metric(
                                "Model Confidence",
                                f"{confidence:.2f}%"
                            )

                            if prediction == "Phishing":

                                st.error("🚨 PHISHING QR CODE URL DETECTED")

                            else:

                                st.success(
                                    "ML model predicts this URL is Safe"
                                )

                            st.caption(
                                "Model confidence is an estimate, "
                                "not a guarantee of website safety."
                            )

                            st.subheader(
                                "🔎 Brand Impersonation Analysis"
                            )

                            if (
                                analysis["Impersonation Status"]
                                == "Potential impersonation"
                            ):

                                st.error(
                                    "⚠️ Potential Brand Impersonation Detected"
                                )

                                st.write(
                                    "**Possible Brand:**",
                                    analysis["Possible Brand"]
                                )

                                st.metric(
                                    "Brand Similarity",
                                    f'{analysis["Brand Similarity"]:.2f}%'
                                )

                            else:

                                st.success(
                                    "No known brand impersonation pattern detected."
                                )

                            st.subheader("📊 URL Feature Analysis")

                            st.dataframe(
                                pd.DataFrame(
                                    list(
                                        analysis["URL Features"].items()
                                    ),
                                    columns=["Feature", "Value"]
                                ),
                                hide_index=True,
                                width="stretch"
                            )

                            st.subheader("🔍 Detection Findings")

                            for finding in analysis["Findings"]:

                                st.write("• " + finding)

                            if (
                                prediction == "Phishing"
                                or analysis["Impersonation Status"]
                                == "Potential impersonation"
                            ):

                                st.error(
                                    "Security warning: Do not visit "
                                    "this QR code link."
                                )

                        else:

                            st.info(
                                "This QR code contains text, not a "
                                "supported HTTP/HTTPS URL. "
                                "No website was opened."
                            )

                            st.write("**Content Type:** Text")

                            save_qr_history(
                                content,
                                "Text",
                                "Text - Not applicable",
                                0,
                                "Not applicable",
                                ""
                            )

            except Exception as error:

                st.error(
                    f"QR scanning failed: {error}"
                )



    st.divider()
    st.subheader("📜 Saved QR Scan History")

    if os.path.exists(QR_HISTORY_PATH):

        try:
            qr_history = pd.read_csv(QR_HISTORY_PATH)

            st.dataframe(
                qr_history.iloc[::-1],
                hide_index=True,
                width="stretch"
            )

            st.caption(
                f"Total QR scans saved: {len(qr_history)}"
            )

        except Exception as error:
            st.error(
                f"Could not read QR history: {error}"
            )

    else:
        st.info("No QR scan history available yet.")

# ==========================================
# URL SCANNER PAGE
# ==========================================

elif page == "URL Scanner":

    st.title("🌐 Website URL Scanner")

    st.write(
        "Enter a website URL to analyze its phishing risk."
    )

    if model is None:

        st.error("Model not found. Please train the model first.")

    else:

        with st.form("url_form"):

            url_input = st.text_input(
                "Enter Website URL",
                placeholder="https://example.com"
            )

            submitted = st.form_submit_button(
                "Analyze URL",
                width="stretch"
            )

        if submitted:

            if not url_input.strip():

                st.warning("Please enter a URL.")

            else:

                url = url_input.strip()
                parsed = urlparse(url)

                if (
                    parsed.scheme not in ("http", "https")
                    or not parsed.hostname
                ):

                    st.warning("Enter a valid HTTP or HTTPS URL.")

                else:

                    try:

                        prediction = model.predict([url])[0]
                        probabilities = model.predict_proba([url])[0]
                        confidence = max(probabilities) * 100

                        if prediction == 1:
                            result = "Phishing"
                            st.error("🚨 PHISHING URL DETECTED")
                        else:
                            result = "Safe"
                            st.success("✅ SAFE URL PREDICTED")

                        col1, col2 = st.columns(2)

                        col1.metric("Prediction", result)
                        col2.metric(
                            "Model Confidence",
                            f"{confidence:.2f}%"
                        )

                        st.caption(
                            "Confidence is an estimated model probability, "
                            "not a guarantee of website safety."
                        )

                        st.divider()
                        st.subheader("🔎 Domain Impersonation Analysis")

                        impersonation = check_impersonation(url)

                        if impersonation["Status"] == "Potential impersonation":

                            st.error(
                                "⚠️ Potential Brand Impersonation Detected!"
                            )

                            st.write(
                                "**Possible Brand:**",
                                impersonation["Possible Brand"]
                            )

                            st.metric(
                                "Brand Similarity",
                                f'{impersonation["Similarity"]:.2f}%'
                            )

                        else:

                            st.success(
                                "No known brand impersonation pattern detected."
                            )

                        save_history(
                            url,
                            result,
                            confidence,
                            impersonation
                        )

                        st.success("URL prediction saved to history!")

                        st.divider()
                        st.subheader("📊 URL Feature Analysis")

                        features = analyze_url(url)

                        col1, col2, col3 = st.columns(3)

                        with col1:
                            st.metric("URL Length", features["URL length"])
                            st.metric("Domain Length", features["Domain length"])
                            st.metric("Subdomains", features["Number of subdomains"])

                        with col2:
                            st.metric(
                                "HTTPS",
                                "Yes" if features["HTTPS enabled"] else "No"
                            )
                            st.metric("Hyphens", features["Hyphens"])
                            st.metric("Dots", features["Dots"])

                        with col3:
                            st.metric("At Symbols", features["At symbols"])
                            st.metric("Digits", features["Digits"])
                            st.metric(
                                "IP Address",
                                "Yes" if features["IP address used"] else "No"
                            )

                        st.subheader("Feature Details")

                        st.dataframe(
                            pd.DataFrame(
                                list(features.items()),
                                columns=["Feature", "Value"]
                            ),
                            width="stretch",
                            hide_index=True
                        )

                        st.warning(
                            "These characteristics are indicators, not proof "
                            "of phishing. HTTPS alone does not mean a website "
                            "is trustworthy."
                        )

                    except Exception as error:

                        st.error(f"Analysis error: {error}")


# ==========================================
# SMS SCANNER PAGE
# ==========================================

elif page == "SMS Scanner":

    message_scanner("SMS")


# ==========================================
# EMAIL SCANNER PAGE
# ==========================================

elif page == "Email Scanner":

    message_scanner("Email")


# ==========================================
# EXPLAINABLE AI PAGE
# ==========================================

elif page == "Explainable AI":

    st.title("🧠 Explainable AI (XAI)")

    st.write(
        "Understand which character patterns influenced "
        "the machine-learning URL prediction."
    )

    history = get_history()

    if model is None:

        st.error("Machine-learning model not found.")

    elif history.empty or "URL" not in history.columns:

        st.info("Analyze a URL first to view its explanation.")

    else:

        latest_record = history.iloc[-1]
        latest_url = str(latest_record["URL"])

        st.write("**Latest analyzed URL:**", latest_url)

        st.write(
            "**Model prediction:**",
            str(latest_record["Prediction"])
        )

        supporting, opposing = explain_url(latest_url)

        col1, col2 = st.columns(2)

        with col1:

            st.subheader("🔴 Patterns supporting Phishing")

            if supporting:
                st.dataframe(
                    pd.DataFrame(supporting),
                    width="stretch",
                    hide_index=True
                )
            else:
                st.info("No supporting patterns found.")

        with col2:

            st.subheader("🟢 Patterns opposing Phishing")

            if opposing:
                st.dataframe(
                    pd.DataFrame(opposing),
                    width="stretch",
                    hide_index=True
                )
            else:
                st.info("No opposing patterns found.")

        st.caption(
            "These are learned model associations, not proof "
            "that a website is safe or malicious."
        )


# ==========================================
# ANALYTICS DASHBOARD PAGE
# ==========================================

elif page == "Analytics Dashboard":

    st.title("📈 Security Analytics Dashboard")

    url_history = get_history()
    message_history = get_message_history()

    # URL statistics
    st.subheader("🌐 URL Security Overview")

    if url_history.empty:

        st.info("No URL scan records available.")

    else:

        total_urls = len(url_history)

        safe_urls = (
            url_history["Prediction"] == "Safe"
        ).sum()

        phishing_urls = (
            url_history["Prediction"] == "Phishing"
        ).sum()

        if "Impersonation Status" in url_history.columns:

            impersonation_count = (
                url_history["Impersonation Status"]
                == "Potential impersonation"
            ).sum()

        else:

            impersonation_count = 0

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total URLs", total_urls)
        col2.metric("Safe URLs", int(safe_urls))
        col3.metric("Phishing URLs", int(phishing_urls))
        col4.metric(
            "Potential Impersonations",
            int(impersonation_count)
        )

        url_chart = pd.DataFrame(
            {
                "Number of URLs": [
                    safe_urls,
                    phishing_urls
                ]
            },
            index=["Safe", "Phishing"]
        )

        st.subheader("URL Prediction Distribution")
        st.bar_chart(url_chart)

    st.divider()

    # Message statistics
    st.subheader("📩 SMS and Email Security Overview")

    if message_history.empty:

        st.info("No SMS or Email scan records available.")

    else:

        # Support older history files without language data
        if "Detected Language" not in message_history.columns:
            message_history["Detected Language"] = "Unknown"

        message_history["Detected Language"] = (
            message_history["Detected Language"]
            .fillna("Unknown")
        )

        total_messages = len(message_history)

        sms_count = (
            message_history["Message Type"] == "SMS"
        ).sum()

        email_count = (
            message_history["Message Type"] == "Email"
        ).sum()

        safe_messages = (
            message_history["Classification"] == "Safe"
        ).sum()

        suspicious_messages = (
            message_history["Classification"] == "Suspicious"
        ).sum()

        malicious_messages = (
            message_history["Classification"] == "Malicious"
        ).sum()

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Messages", total_messages)
        col2.metric("SMS Scans", int(sms_count))
        col3.metric("Email Scans", int(email_count))

        col1, col2, col3 = st.columns(3)

        col1.metric("Safe Messages", int(safe_messages))
        col2.metric("Suspicious Messages", int(suspicious_messages))
        col3.metric("Malicious Messages", int(malicious_messages))

        message_chart = pd.DataFrame(
            {
                "Number of Messages": [
                    safe_messages,
                    suspicious_messages,
                    malicious_messages
                ]
            },
            index=["Safe", "Suspicious", "Malicious"]
        )

        st.subheader("Message Threat Distribution")
        st.bar_chart(message_chart)

        # Language-wise security analytics
        st.divider()
        st.subheader("🌐 Language-wise Security Analytics")

        language_order = [
            "English",
            "Telugu",
            "Hindi",
            "Tamil",
            "Unknown"
        ]

        language_counts = (
            message_history["Detected Language"]
            .value_counts()
            .reindex(language_order, fill_value=0)
        )

        language_chart = pd.DataFrame({
            "Number of Scans": language_counts
        })

        st.bar_chart(language_chart)

        st.subheader("Language-wise Scan Counts")

        for language in language_order:
            st.metric(
                f"{language} Scans",
                int(language_counts[language])
            )

        # Threat classification by detected language
        language_threat_chart = pd.crosstab(
            message_history["Detected Language"],
            message_history["Classification"]
        )

        st.subheader("Language-wise Threat Classification")
        st.bar_chart(language_threat_chart)

        average_risk = message_history["Risk Score"].mean()

        st.subheader("Average Message Risk Score")

        st.metric(
            "Average Risk Score",
            f"{average_risk:.1f}/100"
        )

        st.subheader("Recent Message Scans")

        recent_messages = message_history.sort_values(
            "Date and Time",
            ascending=False
        ).head(5)

        st.dataframe(
            recent_messages[
                [
                    "Date and Time",
                    "Message Type",
                    "Detected Language",
                    "Classification",
                    "Risk Score"
                ]
            ],
            width="stretch",
            hide_index=True
        )

    st.divider()

    # Combined statistics
    st.subheader("🛡️ Combined Security Summary")

    total_url_records = len(url_history)
    total_message_records = len(message_history)

    total_scans = total_url_records + total_message_records

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Scans", total_scans)
    col2.metric("URL Scans", total_url_records)
    col3.metric("Message Scans", total_message_records)

    st.caption(
        "Statistics are calculated from saved scan history. "
        "They are operational statistics, not independent model "
        "evaluation metrics or proof of real-world detection accuracy."
    )


# ==========================================
# COMBINED SCAN HISTORY PAGE
# ==========================================

elif page == "Scan History":

    st.title("📜 Complete Scan History")

    st.write(
        "Review previously analyzed URLs, SMS messages and emails."
    )

    url_history = get_history()
    message_history = get_message_history()

    st.subheader("🌐 URL Scan History")

    if url_history.empty:

        st.info("No URL scan records available.")

    else:

        sorted_urls = url_history.sort_values(
            "Date and Time",
            ascending=False
        )

        st.dataframe(
            sorted_urls,
            width="stretch",
            hide_index=True
        )

        csv_data = sorted_urls.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "📥 Download URL Scan History",
            data=csv_data,
            file_name="phishing_prediction_history.csv",
            mime="text/csv",
            width="stretch"
        )

    st.divider()

    st.subheader("📩 SMS and Email Scan History")

    if message_history.empty:

        st.info("No SMS or Email scan records available.")

    else:

        sorted_messages = message_history.sort_values(
            "Date and Time",
            ascending=False
        )

        st.dataframe(
            sorted_messages,
            width="stretch",
            hide_index=True
        )

        csv_data = sorted_messages.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "📥 Download Message Scan History",
            data=csv_data,
            file_name="message_scan_history.csv",
            mime="text/csv",
            width="stretch"
        )


# ==========================================
# FOOTER
# ==========================================

st.sidebar.divider()

st.sidebar.caption(
    "DEFEND X Hackathon Project"
)

st.sidebar.caption(
    "AI & Cybersecurity | 2026"
)




