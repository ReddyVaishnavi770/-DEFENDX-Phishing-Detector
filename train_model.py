
import pandas as pd
import numpy as np
import joblib
import os

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

DATA_PATH = "dataset/urls.csv"
MODEL_PATH = "models/phishing_detector.joblib"

print("Loading phishing URL dataset...")

# 1. Load and clean the dataset
df = pd.read_csv(DATA_PATH)

df = df[["URL", "label"]].dropna().copy()
df["URL"] = df["URL"].astype(str).str.strip()
df["label"] = pd.to_numeric(df["label"], errors="coerce")

df = df.dropna(subset=["label"])
df["label"] = df["label"].astype(int)

# Keep only valid binary labels and non-empty URLs
df = df[(df["URL"] != "") & (df["label"].isin([0, 1]))]

print("Records after basic cleaning:", len(df))

# 2. Remove URLs that have conflicting labels
label_counts = df.groupby("URL")["label"].nunique()
conflicting_urls = label_counts[label_counts > 1].index

print("URLs with conflicting labels:", len(conflicting_urls))

df = df[~df["URL"].isin(conflicting_urls)]

# 3. Remove duplicate URLs
before_deduplication = len(df)
df = df.drop_duplicates(subset=["URL"], keep="first")

print("Duplicate URLs removed:", before_deduplication - len(df))
print("Final cleaned records:", len(df))

print("\nClass distribution:")
print(df["label"].value_counts().sort_index())

# 4. Prepare features and labels
X = df["URL"]
y = df["label"]

# 5. Split clean data before training
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining records:", len(X_train))
print("Testing records:", len(X_test))

# 6. Create the machine-learning pipeline
model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5),
            max_features=100000,
            min_df=2,
            sublinear_tf=True,
            dtype=np.float32
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            solver="liblinear",
            class_weight="balanced"
        )
    )
])

# 7. Train the model
print("\nTraining model. Please wait...")

model.fit(X_train, y_train)

print("\nTraining completed!")

# 8. Preliminary test evaluation
predictions = model.predict(X_test)

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

accuracy = accuracy_score(y_test, predictions)

print("\n========== CLEAN MODEL RESULTS ==========")
print(f"Accuracy: {accuracy * 100:.2f}%")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        labels=[0, 1],
        target_names=["Safe", "Phishing"],
        zero_division=0
    )
)

print("\nConfusion Matrix:")
print(
    confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    )
)

# 9. Save the trained model
os.makedirs("models", exist_ok=True)

joblib.dump(model, MODEL_PATH)

print("\nNew model saved successfully!")
print("Location:", MODEL_PATH)


