import argparse
import json
import time
import re
from pathlib import Path

import pandas as pd
import numpy as np
import joblib

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.dummy import DummyClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    ConfusionMatrixDisplay,
    classification_report
)

parser = argparse.ArgumentParser()
parser.add_argument("--csv")
parser.add_argument("--label")
parser.add_argument("--normal")
args = parser.parse_args()

for folder in ["data", "models", "reports", "logs"]:
    Path(folder).mkdir(exist_ok=True)

print("=" * 60)
print("DroneGuard - Intelligent UAV IDS")
print("=" * 60)

def normalize(value):
    return re.sub(r"[^a-z0-9]", "", str(value).lower())

def detect_label(df):
    for name in ["label", "attacklabel", "attacktype",
                 "class", "target", "attack", "category",
                 "attackcategory", "classification"]:
        for col in df.columns:
            if normalize(col) == name:
                return col
    return None

def detect_normal(values):
    for value in values:
        if normalize(value) in {
            "normal", "benign", "normaltraffic",
            "benigntraffic", "normaldata", "noattack"
        }:
            return str(value)
    return None

files = (
    [Path(args.csv)] if args.csv else
    sorted(Path("data/uav").rglob("*.csv"))
    + [Path("data/Sample.csv")]
)

df = None

for file in files:
    try:
        print("\nChecking:", file)

        candidate = pd.read_csv(
            file, low_memory=False
        )

        candidate.columns = candidate.columns.str.strip()
        target = args.label or detect_label(candidate)

        if not target or target not in candidate.columns:
            print("No recognized label column")
            continue

        candidate = candidate.dropna(subset=[target])
        candidate[target] = (
            candidate[target].astype(str).str.strip()
        )

        normal = args.normal or detect_normal(
            candidate[target].unique()
        )

        if normal not in candidate[target].unique():
            print("Normal label not recognized")
            print(candidate[target].value_counts().head(30))
            continue

        if candidate[target].nunique() < 2:
            print("Only one class found")
            continue

        df = candidate
        source = str(file)
        label_col = target
        normal_label = normal
        break

    except Exception as e:
        print("Skipped:", e)

if df is None:
    raise SystemExit(
        "No suitable dataset found. Run inspect_data.py "
        "and specify --csv --label --normal."
    )

print("\nDataset selected:", source)
print("Original dataset shape:", df.shape)
print("Target column:", label_col)
print("Normal label:", normal_label)

df = df.drop_duplicates()

print("\nClass distribution:")
print(df[label_col].value_counts())

# Exclude explicit target fields and identifiers.
excluded = [
    "label", "attack", "class", "target",
    "category", "timestamp", "timeepoch",
    "framenumber", "ipsrc", "ipdst",
    "address", "mac", "flowid",
    "filename", "sessionid"
]

X = df.drop(columns=[label_col])

X = X[
    [c for c in X.columns
     if not any(k in normalize(c) for k in excluded)]
]

X = X.apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan)
X = X.dropna(axis=1, how="all")

X = X.loc[:, X.nunique(dropna=True) > 1]

y = df[label_col].copy()

if X.empty:
    raise SystemExit("No usable numeric features.")

# Remove ambiguous duplicate feature vectors.
combined = X.copy()
combined["__target__"] = y

combined = combined.drop_duplicates(
    subset=X.columns.tolist(),
    keep=False
)

y = combined.pop("__target__")
X = combined

# Exclude classes too small for a stratified split.
counts = y.value_counts()
valid = counts[counts >= 4].index
mask = y.isin(valid)

X = X.loc[mask]
y = y.loc[mask]

if y.nunique() < 2 or normal_label not in y.unique():
    raise SystemExit(
        "Insufficient classes after cleaning."
    )

# Limit training size for an 8 GB virtual machine.
parts = []

for label in y.unique():
    rows = X.loc[y == label].copy()
    rows["__target__"] = label

    if len(rows) > 30000:
        rows = rows.sample(
            30000, random_state=42
        )

    parts.append(rows)

clean = pd.concat(parts).reset_index(drop=True)

y = clean.pop("__target__")
X = clean

print("\nCleaned records:", len(X))
print("Selected features:", len(X.columns))
print("\nTraining class distribution:")
print(y.value_counts())

test_count = max(
    int(len(X) * 0.25),
    y.nunique()
)

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=test_count,
    random_state=42,
    stratify=y
)

models = {
    "Dummy Baseline": DummyClassifier(
        strategy="most_frequent"
    ),

    "Decision Tree": DecisionTreeClassifier(
        max_depth=18,
        class_weight="balanced",
        random_state=42
    ),

    "Random Forest": RandomForestClassifier(
        n_estimators=100,
        max_depth=22,
        class_weight="balanced",
        random_state=42,
        n_jobs=2
    )
}

results = []
trained = {}

for name, classifier in models.items():

    print("\n" + "=" * 50)
    print("Training:", name)

    pipeline = Pipeline([
        ("imputer", SimpleImputer(
            strategy="median",
            keep_empty_features=True
        )),
        ("classifier", classifier)
    ])

    start = time.perf_counter()
    pipeline.fit(X_train, y_train)
    training_time = time.perf_counter() - start

    start = time.perf_counter()
    predictions = pipeline.predict(X_test)
    detection_time = time.perf_counter() - start

    actual_binary = (y_test != normal_label).astype(int)
    pred_binary = (predictions != normal_label).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        actual_binary,
        pred_binary,
        labels=[0, 1]
    ).ravel()

    result = {
        "Model": name,
        "Accuracy": accuracy_score(y_test, predictions),
        "Precision": precision_score(
            y_test, predictions,
            average="macro", zero_division=0
        ),
        "Recall": recall_score(
            y_test, predictions,
            average="macro", zero_division=0
        ),
        "F1 Score": f1_score(
            y_test, predictions,
            average="macro", zero_division=0
        ),
        "False Positive Rate": fp / max(fp + tn, 1),
        "Training Seconds": training_time,
        "Detection Milliseconds Per Record":
            detection_time * 1000 / len(X_test)
    }

    results.append(result)
    trained[name] = pipeline

    for key, value in result.items():
        print(key, ":", value)

comparison = pd.DataFrame(results)

comparison.to_csv(
    "reports/model_comparison.csv",
    index=False
)

model = trained["Random Forest"]
predictions = model.predict(X_test)

report = classification_report(
    y_test, predictions,
    zero_division=0
)

print("\nRandom Forest Classification Report")
print(report)

Path("reports/classification_report.txt").write_text(
    report
)

joblib.dump({
    "model": model,
    "features": X.columns.tolist(),
    "normal_label": normal_label,
    "source": source,
    "classes": model.classes_.tolist()
}, "models/drone_ids.pkl")

# Save held-out traffic for the dashboard.
X_test.to_csv(
    "data/test_traffic.csv", index=False
)

pd.DataFrame({
    "Actual": y_test.to_numpy(),
    "Predicted": predictions
}).to_csv(
    "reports/test_predictions.csv",
    index=False
)

X_test.loc[y_test == normal_label].head(1000).to_csv(
    "data/normal_traffic.csv", index=False
)

X_test.loc[y_test != normal_label].head(1000).to_csv(
    "data/attack_traffic.csv", index=False
)

# Confusion matrix
fig, ax = plt.subplots(figsize=(12, 10))

ConfusionMatrixDisplay.from_predictions(
    y_test, predictions,
    cmap="Blues",
    xticks_rotation=90,
    ax=ax,
    colorbar=False
)

ax.set_title("DroneGuard - Confusion Matrix")
plt.tight_layout()
plt.savefig(
    "reports/confusion_matrix.png",
    dpi=200
)
plt.close()

# Model comparison
comparison.set_index("Model")[
    ["Accuracy", "Precision", "Recall", "F1 Score"]
].plot(kind="bar", figsize=(12, 6), ylim=(0, 1))

plt.title("DroneGuard - Model Performance")
plt.xticks(rotation=0)
plt.tight_layout()
plt.savefig(
    "reports/model_comparison.png",
    dpi=200
)
plt.close()

# Explainable AI: global feature importance
importance = pd.DataFrame({
    "Feature": X.columns,
    "Importance":
        model.named_steps["classifier"].feature_importances_
}).sort_values("Importance", ascending=False)

importance.to_csv(
    "reports/feature_importance.csv",
    index=False
)

importance.head(15).sort_values(
    "Importance"
).plot(
    x="Feature",
    y="Importance",
    kind="barh",
    figsize=(10, 7),
    legend=False
)

plt.title("DroneGuard - Important Security Features")
plt.tight_layout()
plt.savefig(
    "reports/feature_importance.png",
    dpi=200
)
plt.close()

metadata = {
    "Dataset": source,
    "Target": label_col,
    "Normal Label": normal_label,
    "Training Records": len(X_train),
    "Testing Records": len(X_test),
    "Features": len(X.columns),
    "Classes": model.classes_.tolist()
}

Path("reports/metadata.json").write_text(
    json.dumps(metadata, indent=4)
)

print("\n" + "=" * 60)
print("DRONEGUARD TRAINING COMPLETED")
print("=" * 60)
print(comparison.to_string(index=False))
print("\nModel and evaluation reports saved.")
