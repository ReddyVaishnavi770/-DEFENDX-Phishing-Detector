
import pandas as pd
from ucimlrepo import fetch_ucirepo

print("Downloading PhiUSIIL dataset from UCI...")

# Download dataset ID 967
dataset = fetch_ucirepo(id=967)

# Get URL and target columns
X = dataset.data.features
y = dataset.data.targets

# Combine features and target
data = pd.concat([X, y], axis=1)

# Keep only raw URL and label
data = data[["URL", "label"]].copy()

# Convert labels:
# UCI: 1 = legitimate, 0 = phishing
# Our project: 0 = safe, 1 = phishing
data["label"] = data["label"].map({
    1: 0,
    0: 1
})

# Remove missing and duplicate records
data = data.dropna()
data = data.drop_duplicates(subset=["URL"])

# Save cleaned dataset
data.to_csv("dataset/urls.csv", index=False)

print("\nDataset downloaded successfully!")
print("Total records:", len(data))
print("\nLabel distribution:")
print(data["label"].value_counts())
print("\nSaved to dataset/urls.csv")
