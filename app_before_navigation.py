
import streamlit as st
import joblib
import os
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
    page_title="AI Phishing Detector",
    page_icon="🛡️",
    layout="wide"
)


# ==========================================
# FILE PATHS
# ==========================================

MODEL_PATH = "models/phishing_detector.joblib"
HISTORY_PATH = "reports/prediction_history.csv"


# ==========================================
# LOAD MACHINE LEARNING MODEL
# ==========================================

@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)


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

    # Recognize official brand domains and their subdomains.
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
# EMAIL AND SMS PHISHING SCANNER
# ==========================================

st.divider()

st.header("📩 Email and SMS Phishing Detector")

st.write(
    "Analyse suspicious emails and SMS messages "
    "using rule-based threat detection."
)

message_type = st.radio(
    "Select message type",
    ["Email", "SMS"],
    horizontal=True
)

message_text = st.text_area(
    "Paste your message here",
    placeholder="Paste a suspicious email or SMS message...",
    height=160
)

if st.button("Analyze Message", use_container_width=True):

    if not message_text.strip():

        st.warning("Please enter an email or SMS message.")

    else:

        message_result = analyze_message(message_text)

        st.subheader("Message Analysis Results")

        risk_score = message_result["Risk Score"]
        classification = message_result["Classification"]

        col1, col2 = st.columns(2)

        with col1:
            st.metric(
                "Threat Classification",
                classification
            )

        with col2:
            st.metric(
                "Risk Score",
                f"{risk_score}/100"
            )

        if classification == "Malicious":

            st.error("🚨 High-risk message detected!")

        elif classification == "Suspicious":

            st.warning("⚠️ Suspicious message detected!")

        else:

            st.success("No configured suspicious indicators detected.")

        st.subheader("🔍 Detection Explanations")

        for finding in message_result["Findings"]:

            st.write("•", finding)

        st.subheader("🔗 Extracted Links")

        if message_result["Extracted Links"]:

            for link in message_result["Extracted Links"]:

                st.code(link)

        else:

            st.info("No links detected in this message.")

        st.caption(
            "This prototype uses rule-based indicators. "
            "Its classification is not a guarantee of message safety."
        )



# ==========================================
# EXPLAINABLE AI
# ==========================================

def explain_url(url, prediction=None, top_n=8):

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

        return (
            supporting_data[:top_n],
            opposing_data[:top_n]
        )

    except Exception as error:

        print("XAI Error:", error)

        return [], []


# ==========================================
# SAVE PREDICTION HISTORY
# ==========================================

def save_history(url, prediction, confidence, impersonation):

    os.makedirs("reports", exist_ok=True)

    record = pd.DataFrame([{
        "Date and Time": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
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
# APPLICATION HEADER
# ==========================================

st.title("🛡️ AI-Powered Phishing Detection System")

st.write(
    "An intelligent cybersecurity application that uses "
    "Machine Learning and domain analysis to identify "
    "potential phishing websites."
)

st.info(
    "This application analyzes submitted URL text only. "
    "It does not open or visit submitted websites."
)


# ==========================================
# LOAD MODEL
# ==========================================

if not os.path.exists(MODEL_PATH):

    st.error(
        "Model not found. Please train the model first."
    )

    st.stop()

model = load_model()


# ==========================================
# WEBSITE URL SCANNER
# ==========================================

st.header("🌐 Website URL Scanner")

url = st.text_input(
    "Enter Website URL",
    placeholder="https://example.com"
)


if st.button("Analyze URL", use_container_width=True):

    if not url.strip():

        st.warning("Please enter a URL.")

    else:

        url = url.strip()
        parsed = urlparse(url)

        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
        ):

            st.warning(
                "Enter a valid HTTP or HTTPS URL."
            )

        else:

            try:

                # MACHINE LEARNING PREDICTION

                prediction = model.predict([url])[0]

                probabilities = model.predict_proba([url])[0]

                confidence = max(probabilities) * 100

                if prediction == 1:

                    result = "Phishing"

                    st.error("🚨 PHISHING URL DETECTED")

                else:

                    result = "Safe"

                    st.success("✅ SAFE URL PREDICTED")

                # PREDICTION METRICS

                col1, col2 = st.columns(2)

                with col1:

                    st.metric(
                        "Prediction",
                        result
                    )

                with col2:

                    st.metric(
                        "Model Confidence",
                        f"{confidence:.2f}%"
                    )

                st.caption(
                    "Confidence is an estimated model probability, "
                    "not a guarantee of website safety."
                )

                # DOMAIN IMPERSONATION ANALYSIS

                st.divider()

                st.subheader(
                    "🔎 Domain Impersonation Analysis"
                )

                impersonation_result = check_impersonation(url)

                if (
                    impersonation_result["Status"]
                    == "Potential impersonation"
                ):

                    st.error(
                        "⚠️ Potential Brand Impersonation Detected!"
                    )

                    st.write(
                        "**Possible Brand:**",
                        impersonation_result["Possible Brand"]
                    )

                    st.metric(
                        "Brand Similarity",
                        f'{impersonation_result["Similarity"]:.2f}%'
                    )

                    st.warning(
                        "This domain resembles a known brand. "
                        "Verify the domain carefully before trusting it."
                    )

                else:

                    st.success(
                        "No known brand impersonation pattern detected."
                    )

                    st.caption(
                        "This does not guarantee that the domain "
                        "is legitimate."
                    )

                # SAVE HISTORY

                save_history(
                    url,
                    result,
                    confidence,
                    impersonation_result
                )

                st.success(
                    "Prediction and impersonation results saved to history!"
                )

                # URL FEATURE ANALYSIS

                st.divider()

                st.subheader("📊 URL Feature Analysis")

                features = analyze_url(url)

                col1, col2, col3 = st.columns(3)

                with col1:

                    st.metric(
                        "URL Length",
                        features["URL length"]
                    )

                    st.metric(
                        "Domain Length",
                        features["Domain length"]
                    )

                    st.metric(
                        "Subdomains",
                        features["Number of subdomains"]
                    )

                with col2:

                    st.metric(
                        "HTTPS",
                        "Yes" if features["HTTPS enabled"] else "No"
                    )

                    st.metric(
                        "Hyphens",
                        features["Hyphens"]
                    )

                    st.metric(
                        "Dots",
                        features["Dots"]
                    )

                with col3:

                    st.metric(
                        "At Symbols",
                        features["At symbols"]
                    )

                    st.metric(
                        "Digits",
                        features["Digits"]
                    )

                    st.metric(
                        "IP Address",
                        "Yes" if features["IP address used"] else "No"
                    )

                st.subheader("Feature Details")

                st.table(
                    pd.DataFrame(
                        list(features.items()),
                        columns=["Feature", "Value"]
                    )
                )

                st.warning(
                    "These characteristics are descriptive indicators, "
                    "not proof of phishing. HTTPS alone does not mean "
                    "a website is trustworthy."
                )

            except Exception as error:

                st.error(
                    f"An error occurred during analysis: {error}"
                )


# ==========================================
# EXPLAINABLE AI (XAI)
# ==========================================

st.divider()

st.header("🧠 Explainable AI (XAI)")

st.write(
    "This section explains which URL character patterns "
    "influenced the machine-learning prediction."
)

if os.path.exists(HISTORY_PATH):

    xai_history = pd.read_csv(HISTORY_PATH)

    if not xai_history.empty:

        latest_record = xai_history.iloc[-1]

        latest_url = str(latest_record["URL"])

        latest_prediction = str(
            latest_record["Prediction"]
        )

        supporting_data, opposing_data = explain_url(
            latest_url,
            latest_prediction
        )

        st.write(
            "**Latest analyzed URL:**",
            latest_url
        )

        st.write(
            "**Model prediction:**",
            latest_prediction
        )

        col1, col2 = st.columns(2)

        with col1:

            st.subheader(
                "🔴 Patterns supporting Phishing"
            )

            if supporting_data:

                st.table(
                    pd.DataFrame(supporting_data)
                )

            else:

                st.info(
                    "No supporting patterns found."
                )

        with col2:

            st.subheader(
                "🟢 Patterns opposing Phishing"
            )

            if opposing_data:

                st.table(
                    pd.DataFrame(opposing_data)
                )

            else:

                st.info(
                    "No opposing patterns found."
                )

        st.caption(
            "These patterns represent learned model associations. "
            "They are not proof that a website is safe or malicious."
        )

    else:

        st.info(
            "Analyze a URL first to view its explanation."
        )

else:

    st.info(
        "Analyze a URL first to view its explanation."
    )


# ==========================================
# SECURITY ANALYTICS DASHBOARD
# ==========================================

st.divider()

st.title("📈 Security Analytics Dashboard")


if os.path.exists(HISTORY_PATH):

    history = pd.read_csv(HISTORY_PATH)

    if not history.empty:

        total = len(history)

        safe_count = (
            history["Prediction"] == "Safe"
        ).sum()

        phishing_count = (
            history["Prediction"] == "Phishing"
        ).sum()

        impersonation_count = (
            history["Impersonation Status"]
            == "Potential impersonation"
        ).sum()

        phishing_share = (
            phishing_count / total * 100
            if total > 0 else 0
        )

        # DASHBOARD SUMMARY

        st.subheader("Overview")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "Total URLs Scanned",
            total
        )

        col2.metric(
            "Safe Predictions",
            int(safe_count)
        )

        col3.metric(
            "Phishing Predictions",
            int(phishing_count)
        )

        col4.metric(
            "Potential Impersonations",
            int(impersonation_count)
        )

        st.caption(
            f"Phishing share: {phishing_share:.1f}% "
            "of submitted URLs were classified as phishing. "
            "This is not model accuracy."
        )

        # DASHBOARD TABS

        overview_tab, history_tab, about_tab = st.tabs(
            [
                "Overview",
                "Prediction History",
                "About"
            ]
        )

        # OVERVIEW TAB

        with overview_tab:

            st.subheader(
                "Prediction Distribution"
            )

            chart_data = pd.DataFrame(
                {
                    "Number of URLs": [
                        safe_count,
                        phishing_count
                    ]
                },
                index=[
                    "Safe",
                    "Phishing"
                ]
            )

            st.bar_chart(chart_data)

            st.subheader(
                "Recent Predictions"
            )

            recent = history.sort_values(
                "Date and Time",
                ascending=False
            ).head(5)

            st.dataframe(
                recent,
                use_container_width=True,
                hide_index=True
            )

            st.subheader(
                "Domain Impersonation Statistics"
            )

            st.metric(
                "Potential Impersonation Cases",
                int(impersonation_count)
            )

        # HISTORY TAB

        with history_tab:

            st.subheader(
                "Complete Prediction History"
            )

            sorted_history = history.sort_values(
                "Date and Time",
                ascending=False
            )

            st.dataframe(
                sorted_history,
                use_container_width=True,
                hide_index=True
            )

            csv_data = history.to_csv(
                index=False
            ).encode("utf-8")

            st.download_button(
                "📥 Download Prediction History",
                data=csv_data,
                file_name="phishing_prediction_history.csv",
                mime="text/csv"
            )

        # ABOUT TAB

        with about_tab:

            st.subheader(
                "About This Project"
            )

            st.write("""
            **Project:** AI-Powered Phishing Attack Detection System

            **Domain:** Artificial Intelligence and Cybersecurity

            **Machine Learning Algorithm:** Logistic Regression

            **Text Processing:** Character-level TF-IDF

            **Dataset:** UCI PhiUSIIL Phishing URL Dataset

            **Domain Analysis:** Brand Similarity Detection

            **Interface:** Streamlit

            **Programming Language:** Python

            **Purpose:** Identify potentially suspicious website URLs
            and possible brand impersonation patterns.
            """)

            st.info(
                "This is a machine-learning prototype. "
                "A Safe prediction does not guarantee that a website is safe."
            )

    else:

        st.info(
            "No prediction history yet. "
            "Analyze a URL to start building your dashboard."
        )

else:

    st.info(
        "No prediction history yet. "
        "Analyze a URL to start building your dashboard."
    )


# ==========================================
# FOOTER
# ==========================================

st.divider()

st.caption(
    "DEFEND X Hackathon Project | AI & Cybersecurity"
)





