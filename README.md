\# 🛡️ AI-Powered Digital Fraud and Phishing Detection System



An intelligent cybersecurity application that detects phishing URLs, suspicious SMS messages, and fraudulent emails using Machine Learning and rule-based threat analysis.



\## 🚀 Project Overview



The AI-Powered Digital Fraud and Phishing Detection System helps users identify potentially harmful digital communications before interacting with suspicious links.



The application combines URL classification using Machine Learning, rule-based message analysis, domain impersonation detection, explainable AI, and a security analytics dashboard.



\## 🎯 Problem Statement



Digital fraud and phishing attacks use deceptive URLs, fake identities, urgent messages, and fraudulent emails to trick users into sharing sensitive information.



This project provides a multi-layer detection system to identify suspicious communication and explain potential security risks.



\## ✨ Key Features



\### 1. Website URL Scanner

\- Detects safe and phishing URLs.

\- Uses a trained Machine Learning model.

\- Displays prediction confidence.

\- Extracts URL characteristics such as HTTPS, domain length, hyphens, dots, and subdomains.



\### 2. SMS Phishing Scanner

\- Analyzes suspicious SMS content.

\- Detects urgent language and sensitive information requests.

\- Identifies suspicious reward messages.

\- Extracts embedded URLs.

\- Combines rule-based analysis with URL ML predictions.



\### 3. Email Phishing Scanner

\- Analyzes suspicious email content.

\- Detects impersonation language and suspicious indicators.

\- Extracts and analyzes embedded links.

\- Classifies messages into Safe, Suspicious, and Malicious.



\### 4. Domain Impersonation Detection

\- Checks for possible brand impersonation.

\- Identifies suspicious domain similarities.

\- Supports brands including Google, PayPal, Microsoft, Amazon, Apple, Facebook, and GitHub.



\### 5. Explainable AI

\- Provides explanations for URL predictions.

\- Displays important contributing URL features.

\- Helps users understand suspicious patterns.



\### 6. Security Analytics Dashboard

\- Displays total URL and message scans.

\- Shows safe and phishing URL statistics.

\- Displays message threat distribution.

\- Tracks potential brand impersonations.

\- Maintains scan history.



\### 7. Permanent Scan History

\- Stores URL predictions.

\- Stores SMS and email analysis results.

\- Provides historical records and CSV downloads.



\## 🧠 Technologies Used



| Technology | Purpose |

|---|---|

| Python 3.13 | Programming language |

| Streamlit | Web application interface |

| Scikit-learn | Machine Learning |

| TF-IDF | URL feature extraction |

| Logistic Regression | URL classification |

| Pandas | Data processing and history |

| NumPy | Numerical operations |

| Matplotlib | Data visualization |

| Joblib | Model storage and loading |

| Regular Expressions | Message and URL extraction |



\## 🏗️ System Architecture



User Input (URL / SMS / Email)  

↓  

Input Processing and URL Extraction  

↓  

Multi-Layer Threat Analysis  

\- Rule-Based Message Detection

\- Machine Learning URL Classification

\- Domain Impersonation Detection  

↓  

Risk Scoring and Threat Classification  

↓  

Explainable Results  

↓  

Analytics Dashboard and Permanent History



\## 📊 Machine Learning Model Evaluation



The URL classification model was trained and evaluated using the UCI PhiUSIIL Phishing URL dataset.



\*\*Recorded held-out test results:\*\*



| Metric | Result |

|---|---:|

| Accuracy | 99.65% |

| Precision | 100.00% |

| Recall | 99.17% |

| F1-score | 99.59% |

| False Positive Rate | 0.00% |

| False Negative Rate | 0.83% |



These metrics represent the recorded held-out dataset evaluation, not guaranteed real-world performance.



\### Application Testing Statistics



The application dashboard recorded:



| Metric | Count |

|---|---:|

| Total scans | 56 |

| URL scans | 38 |

| SMS and email scans | 18 |

| Safe messages | 9 |

| Suspicious messages | 3 |

| Malicious messages | 6 |



These are application usage statistics and are separate from model evaluation metrics.



\## 📁 Project Structure



```text

DEFENDX-Phishing-Detector/

│

├── app.py

├── message\_detector.py

├── train\_model.py

├── evaluate\_model.py

├── xai\_test.py

├── robustness\_test.py

├── false\_positive\_test.py

├── threat\_classification\_test.py

├── domain\_impersonation\_test.py

│

├── dataset/

│

├── models/

│   └── phishing\_detector.joblib

│

├── reports/

│   ├── prediction\_history.csv

│   ├── message\_history.csv

│   ├── model\_metrics.csv

│   ├── classification\_report.txt

│   └── confusion\_matrix.csv

│

├── src/

├── requirements.txt

└── README.md

```



\## ⚙️ Installation and Setup



\### Prerequisites

\- Windows 10 or Windows 11

\- Python 3.13

\- pip



\### Step 1: Clone the repository



```bash

git clone YOUR\_GITHUB\_REPOSITORY\_URL

```



\### Step 2: Enter the project directory



```bash

cd DEFENDX-Phishing-Detector

```



\### Step 3: Create a virtual environment



```bash

python -m venv .venv

```



\### Step 4: Activate the environment



Windows CMD:



```cmd

.venv\\Scripts\\activate

```



\### Step 5: Install dependencies



```bash

pip install -r requirements.txt

```



\### Step 6: Run the application



```bash

streamlit run app.py

```



Open the local URL displayed in your terminal, usually:



```text

http://localhost:8501

```



\*\*Note:\*\* The trained model file must be present in the models folder before running the application.



\## 🔬 Testing



The application was manually tested using:

\- Legitimate SMS and emails.

\- Suspicious bank verification messages.

\- Malicious OTP and reward scam messages.

\- Legitimate website URLs.

\- Phishing URLs.

\- Brand impersonation examples.

\- Embedded links in emails and SMS messages.



\## ⚠️ Limitations



\- Machine Learning predictions are estimates and are not guarantees.

\- Some legitimate URLs may be incorrectly classified as phishing.

\- The model may be sensitive to URL formatting.

\- Brand impersonation detection currently supports a limited list of known brands.

\- Rule-based message detection depends on configured indicators.

\- Real-world performance requires further testing with diverse and independently collected data.

\- The application analyzes submitted URL text and does not visit submitted websites.



\## 🔮 Future Scope



\- Integration with real-time threat intelligence feeds.

\- Improved detection of shortened and redirected URLs.

\- Advanced NLP-based email and SMS analysis.

\- Expanded brand impersonation detection.

\- Improved model generalization and false-positive reduction.

\- Browser extension for real-time protection.

\- Multilingual phishing message detection.

\- User reporting and threat intelligence sharing.



\## 👩‍💻 Project Information



\*\*Event:\*\* DEFEND X – Code Today, Secure Tomorrow  

\*\*Domain:\*\* Cyber Security in User Safety \& Awareness  

\*\*Problem Statement:\*\* Intelligent Digital Fraud and Phishing Detection System



\*\*Team Name:\*\* Dellulu



\## 📌 Disclaimer



This application is a cybersecurity prototype developed for educational and hackathon purposes. Its predictions should not be treated as definitive proof that a URL or message is safe or malicious. Always verify suspicious communications through trusted official channels.



\---



\*\*Built for safer digital communication and phishing awareness.\*\*

