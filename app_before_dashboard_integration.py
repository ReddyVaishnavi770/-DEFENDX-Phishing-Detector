 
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
# READ HISTORY
# ==========================================

def get_history():

    if not os.path.exists(HISTORY_PATH):
        return pd.DataFrame()

    try:
        return pd.read_csv(HISTORY_PATH)
    except Exception as error:
        st.error(f"Could not read prediction history: {error}")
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
# MESSAGE SCANNER PAGE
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

    if submitted:

        if not message_text.strip():

            st.warning("Please enter a message.")

        else:

            result = analyze_message(message_text)

            classification = result["Classification"]
            risk_score = result["Risk Score"]

            st.divider()
            st.subheader("🔍 Message Analysis Results")

            col1, col2 = st.columns(2)

            col1.metric("Threat Classification", classification)
            col2.metric("Message Risk Score", f"{risk_score}/100")

            if classification == "Malicious":

                st.error("🚨 High-risk message detected!")

            elif classification == "Suspicious":

                st.warning("⚠️ Suspicious message detected!")

            else:

                st.success(
                    "No configured suspicious message indicators detected."
                )

            st.subheader("Detection Explanations")

            if result["Findings"]:

                for finding in result["Findings"]:
                    st.write("•", finding)

            else:

                st.info("No configured suspicious indicators found.")

            st.divider()
            st.subheader("🔗 Extracted Links")

            extracted_links = result["Extracted Links"]

            # Store URL analysis details for the history file
            url_analysis = []

            if extracted_links:

                for link in extracted_links:

                    st.code(link)

                st.divider()
                st.subheader("🧠 Machine Learning URL Analysis")

                if model is None:

                    st.warning("URL detection model is not available.")

                    url_analysis.append({
                        "URL": link,
                        "ML Prediction": "Model unavailable",
                        "Confidence": None,
                        "Impersonation Status": "Not checked",
                        "Possible Brand": "",
                        "Brand Similarity": None
                    } for link in [])

                else:

                    for link in extracted_links:

                        parsed_link = urlparse(link)

                        st.markdown(f"#### URL: {link}")

                        if (
                            parsed_link.scheme not in ("http", "https")
                            or not parsed_link.hostname
                        ):

                            st.warning(
                                "This extracted link is not a valid HTTP/HTTPS URL."
                            )

                            url_analysis.append({
                                "URL": link,
                                "ML Prediction": "Invalid URL",
                                "Confidence": None,
                                "Impersonation Status": "Not checked",
                                "Possible Brand": "",
                                "Brand Similarity": None
                            })

                            continue

                        try:

                            prediction = model.predict([link])[0]

                            probabilities = model.predict_proba([link])[0]

                            confidence = max(probabilities) * 100

                            if prediction == 1:

                                ml_prediction = "Phishing"

                                st.error(
                                    f"🚨 ML Prediction: Phishing | "
                                    f"Confidence: {confidence:.2f}%"
                                )

                            else:

                                ml_prediction = "Safe"

                                st.success(
                                    f"ML Prediction: Safe | "
                                    f"Confidence: {confidence:.2f}%"
                                )

                            impersonation = check_impersonation(link)

                            if impersonation["Status"] == "Potential impersonation":

                                st.error(
                                    "⚠️ Potential brand impersonation detected!"
                                )

                                st.write(
                                    "Possible Brand:",
                                    impersonation["Possible Brand"]
                                )

                                st.write(
                                    "Brand Similarity:",
                                    f'{impersonation["Similarity"]:.2f}%'
                                )

                            else:

                                st.info(
                                    "No known brand impersonation pattern detected."
                                )

                            url_analysis.append({
                                "URL": link,
                                "ML Prediction": ml_prediction,
                                "Confidence": round(confidence, 2),
                                "Impersonation Status": impersonation["Status"],
                                "Possible Brand": impersonation.get(
                                    "Possible Brand", ""
                                ),
                                "Brand Similarity": impersonation.get(
                                    "Similarity", None
                                )
                            })

                        except Exception as error:

                            st.error(
                                f"URL analysis error: {error}"
                            )

                            url_analysis.append({
                                "URL": link,
                                "ML Prediction": "Analysis error",
                                "Confidence": None,
                                "Impersonation Status": "Not checked",
                                "Possible Brand": "",
                                "Brand Similarity": None
                            })

            else:

                st.info("No links detected in this message.")

            # Save this message scan permanently
            try:

                os.makedirs("reports", exist_ok=True)

                history_path = os.path.join(
                    "reports",
                    "message_history.csv"
                )

                history_record = {
                    "Date and Time": pd.Timestamp.now().strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                    "Message Type": message_type,
                    "Message": message_text,
                    "Classification": classification,
                    "Risk Score": risk_score,
                    "Findings": json.dumps(
                        result["Findings"],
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

                if os.path.exists(history_path):

                    old_history = pd.read_csv(history_path)

                    updated_history = pd.concat(
                        [old_history, new_record],
                        ignore_index=True
                    )

                else:

                    updated_history = new_record

                updated_history.to_csv(
                    history_path,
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
                "Message classification uses rule-based indicators. "
                "Embedded URLs are analyzed using the trained ML model "
                "and brand similarity detector. Submitted websites are "
                "not opened or visited."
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
        "SMS Scanner",
        "Email Scanner",
        "Explainable AI",
        "Analytics Dashboard",
        "Scan History"
    ]
)

st.sidebar.divider()

st.sidebar.info(
    "AI-Powered Cybersecurity Project"
)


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

    history = get_history()

    total = len(history)

    if not history.empty and "Prediction" in history.columns:

        safe_count = (history["Prediction"] == "Safe").sum()
        phishing_count = (history["Prediction"] == "Phishing").sum()

    else:

        safe_count = 0
        phishing_count = 0

    col1, col2, col3 = st.columns(3)

    col1.metric("Total URLs Scanned", total)
    col2.metric("Safe Predictions", int(safe_count))
    col3.metric("Phishing Predictions", int(phishing_count))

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
        st.write("View URL prediction statistics.")

        st.markdown("### 📜 Scan History")
        st.write("Review previously scanned URLs.")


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
                        col2.metric("Model Confidence", f"{confidence:.2f}%")

                        st.caption(
                            "Confidence is an estimated model probability, "
                            "not a guarantee of website safety."
                        )

                        st.divider()
                        st.subheader("🔎 Domain Impersonation Analysis")

                        impersonation = check_impersonation(url)

                        if impersonation["Status"] == "Potential impersonation":

                            st.error("⚠️ Potential Brand Impersonation Detected!")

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
                            st.metric("HTTPS", "Yes" if features["HTTPS enabled"] else "No")
                            st.metric("Hyphens", features["Hyphens"])
                            st.metric("Dots", features["Dots"])

                        with col3:
                            st.metric("At Symbols", features["At symbols"])
                            st.metric("Digits", features["Digits"])
                            st.metric("IP Address", "Yes" if features["IP address used"] else "No")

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
                st.dataframe(pd.DataFrame(supporting), width="stretch", hide_index=True)
            else:
                st.info("No supporting patterns found.")

        with col2:

            st.subheader("🟢 Patterns opposing Phishing")

            if opposing:
                st.dataframe(pd.DataFrame(opposing), width="stretch", hide_index=True)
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

    history = get_history()

    if history.empty:

        st.info("No URL prediction history available yet.")

    else:

        total = len(history)

        safe_count = (history["Prediction"] == "Safe").sum()
        phishing_count = (history["Prediction"] == "Phishing").sum()

        if "Impersonation Status" in history.columns:

            impersonation_count = (
                history["Impersonation Status"]
                == "Potential impersonation"
            ).sum()

        else:

            impersonation_count = 0

        phishing_share = phishing_count / total * 100 if total else 0

        st.subheader("Overview")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total URLs Scanned", total)
        col2.metric("Safe Predictions", int(safe_count))
        col3.metric("Phishing Predictions", int(phishing_count))
        col4.metric("Potential Impersonations", int(impersonation_count))

        st.caption(f"Phishing share: {phishing_share:.1f}% of scanned URLs.")

        st.divider()
        st.subheader("Prediction Distribution")

        chart_data = pd.DataFrame({
            "Number of URLs": [safe_count, phishing_count]
        }, index=["Safe", "Phishing"])

        st.bar_chart(chart_data)

        st.divider()
        st.subheader("Recent Predictions")

        if "Date and Time" in history.columns:

            recent = history.sort_values(
                "Date and Time",
                ascending=False
            ).head(5)

        else:

            recent = history.tail(5)

        st.dataframe(
            recent,
            width="stretch",
            hide_index=True
        )

        st.info(
            "These statistics describe submitted URL predictions. "
            "They are not model evaluation metrics."
        )


# ==========================================
# SCAN HISTORY PAGE
# ==========================================

elif page == "Scan History":

    st.title("📜 URL Scan History")

    st.write("Review previously analyzed website URLs.")

    history = get_history()

    if history.empty:

        st.info("No URL scan records available yet.")

    else:

        if "Date and Time" in history.columns:

            history = history.sort_values(
                "Date and Time",
                ascending=False
            )

        st.dataframe(
            history,
            width="stretch",
            hide_index=True
        )

        csv_data = history.to_csv(index=False).encode("utf-8")

        st.download_button(
            "📥 Download URL Scan History",
            data=csv_data,
            file_name="phishing_prediction_history.csv",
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




