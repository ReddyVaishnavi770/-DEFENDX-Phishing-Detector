
import csv
import os
import shutil

HISTORY_PATH = "reports/prediction_history.csv"
BACKUP_PATH = "reports/prediction_history_before_fix.csv"

COLUMNS = [
    "Date and Time",
    "URL",
    "Prediction",
    "Confidence",
    "Impersonation Status",
    "Possible Brand",
    "Brand Similarity"
]

if not os.path.exists(HISTORY_PATH):
    print("Prediction history file not found.")
    raise SystemExit

# Preserve the original file first.
shutil.copy2(HISTORY_PATH, BACKUP_PATH)

# Read existing records, including rows with different column counts.
with open(HISTORY_PATH, "r", newline="", encoding="utf-8-sig") as file:
    reader = csv.reader(file)
    rows = list(reader)

if not rows:
    print("History file is empty.")
    raise SystemExit

header = rows[0]

if header[:4] != COLUMNS[:4]:
    print("Unexpected CSV header. Original file is backed up.")
    raise SystemExit

data_rows = rows[1:]
fixed_rows = []

for row in data_rows:
    # Ignore completely empty rows.
    if not row:
        continue

    # Expand old 4-column records with empty new fields.
    if len(row) < len(COLUMNS):
        row.extend([""] * (len(COLUMNS) - len(row)))

    # Stop rather than silently discard unexpected extra data.
    if len(row) > len(COLUMNS):
        print("Unexpected row with more than 7 columns.")
        print("Original file is backed up. No repair was made.")
        raise SystemExit

    fixed_rows.append(row)

# Write the standardized CSV.
temporary_path = HISTORY_PATH + ".tmp"

with open(temporary_path, "w", newline="", encoding="utf-8") as file:
    writer = csv.writer(file)
    writer.writerow(COLUMNS)
    writer.writerows(fixed_rows)

os.replace(temporary_path, HISTORY_PATH)

print("History file repaired successfully!")
print("Original backup:", BACKUP_PATH)
print("Total records preserved:", len(fixed_rows))
print("Standardized columns:", len(COLUMNS))
