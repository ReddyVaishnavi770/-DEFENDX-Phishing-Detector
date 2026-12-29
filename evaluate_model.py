 
import os
import pandas as pd
import joblib
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    ConfusionMatrixDisplay,
    precision_score,
    recall_score,
    f1_score
)

DATA_PATH = "dataset/urls.csv"
MODEL_PATH = "models/phishing_detector.joblib"
REPORT_DIR = "reports"

os.makedirs(REPORT_DIR, exist_ok=True)

print("\n========== CLEAN MODEL EVALUATION ==========\n")

# 1. Load and clean the dataset
df = pd.read_csv(DATA_PATH)

df = df[["URL", "label"]].dropna().copy()
df["URL"] = df["URL"].astype(str).str.strip()
df["label"] = pd.to_numeric(df["label"], errors="coerce")

df = df.dropna(subset=["label"])
df["label"] = df["label"].astype(int)

df = df[(df["URL"] != "") & (df["label"].isin([0, 1]))]

# 2. Remove conflicting labels
label_counts = df.groupby("URL")["label"].nunique()
conflicting_urls = label_counts[label_counts > 1].index

df = df[~df["URL"].isin(conflicting_urls)]

# 3. Remove duplicate URLs
df = df.drop_duplicates(subset=["URL"], keep="first")

X = df["URL"]
y = df["label"]

print("Final cleaned records:", len(df))
print("\nClass distribution:")
print(y.value_counts().sort_index())

# 4. Recreate exactly the same train/test split
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining records:", len(X_train))
print("Testing records:", len(X_test))

# 5. Load the newly trained model
print("\nLoading trained model...")

model = joblib.load(MODEL_PATH)

# 6. Predict only the held-out test records
print("Evaluating test records...")

y_pred = model.predict(X_test)

# 7. Calculate metrics
accuracy = accuracy_score(y_test, y_pred)

precision = precision_score(
    y_test, y_pred, zero_division=0
)

recall = recall_score(
    y_test, y_pred, zero_division=0
)

f1 = f1_score(
    y_test, y_pred, zero_division=0
)

print("\n========== PERFORMANCE METRICS ==========")

print(f"Accuracy:  {accuracy * 100:.2f}%")
print(f"Precision: {precision * 100:.2f}%")
print(f"Recall:    {recall * 100:.2f}%")
print(f"F1 Score:  {f1 * 100:.2f}%")

# 8. Classification report
report = classification_report(
    y_test,
    y_pred,
    labels=[0, 1],
    target_names=["Safe", "Phishing"],
    zero_division=0
)

print("\n========== CLASSIFICATION REPORT ==========")
print(report)

with open(
    os.path.join(REPORT_DIR, "classification_report.txt"),
    "w",
    encoding="utf-8"
) as file:
    file.write(report)

# 9. Confusion matrix
cm = confusion_matrix(
    y_test,
    y_pred,
    labels=[0, 1]
)

print("\n========== CONFUSION MATRIX ==========")
print(cm)

cm_df = pd.DataFrame(
    cm,
    index=["Actual Safe", "Actual Phishing"],
    columns=["Predicted Safe", "Predicted Phishing"]
)

cm_df.to_csv(
    os.path.join(REPORT_DIR, "confusion_matrix.csv")
)

# 10. Save confusion matrix image
display = ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=["Safe", "Phishing"]
)

display.plot(cmap="Blues", values_format="d")
plt.title("Phishing Detection - Clean Test Results")
plt.tight_layout()

plt.savefig(
    os.path.join(REPORT_DIR, "confusion_matrix.png"),
    dpi=300
)

plt.close()

# 11. Save metrics
metrics = pd.DataFrame([{
    "Accuracy": round(accuracy * 100, 2),
    "Precision": round(precision * 100, 2),
    "Recall": round(recall * 100, 2),
    "F1 Score": round(f1 * 100, 2)
}])

metrics.to_csv(
    os.path.join(REPORT_DIR, "model_metrics.csv"),
    index=False
)

print("\nEvaluation completed successfully!")
print("\nReports saved in:", REPORT_DIR)
print("1. classification_report.txt")
print("2. confusion_matrix.csv")
print("3. confusion_matrix.png")
print("4. model_metrics.csv")

