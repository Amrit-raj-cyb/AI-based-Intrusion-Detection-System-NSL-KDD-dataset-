# =============================================================
#  AI-Based Intrusion Detection System using NSL-KDD Dataset
#  Subject: Ethical Hacking
#  Models: Decision Tree + Random Forest
#  Author: Amrit Raj
# =============================================================

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import (
    accuracy_score, classification_report,
    confusion_matrix, ConfusionMatrixDisplay
)
import warnings
warnings.filterwarnings("ignore")

# ------------------------------------------------------------------
# STEP 1 — Load NSL-KDD Dataset
# ------------------------------------------------------------------
# Column names for NSL-KDD (41 features + label + difficulty)
col_names = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment",
    "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
    "label", "difficulty"
]

print("=" * 60)
print("  AI-Based Intrusion Detection System — NSL-KDD")
print("=" * 60)

try:
    # Download dataset from: https://www.unb.ca/cic/datasets/nsl.html
    # Place KDDTrain+.txt and KDDTest+.txt in the same folder.
    train_df = pd.read_csv("KDDTrain+.txt", header=None, names=col_names)
    test_df  = pd.read_csv("KDDTest+.txt",  header=None, names=col_names)
    print(f"[OK] Train samples : {len(train_df):,}")
    print(f"[OK] Test  samples : {len(test_df):,}")
except FileNotFoundError:
    print("[INFO] Dataset files not found — generating synthetic demo data...")
    np.random.seed(42)
    n = 5000
    synthetic = {c: np.random.randint(0, 100, n) for c in col_names[:-2]}
    synthetic["protocol_type"] = np.random.choice(["tcp", "udp", "icmp"], n)
    synthetic["service"]       = np.random.choice(["http", "ftp", "smtp", "ssh"], n)
    synthetic["flag"]          = np.random.choice(["SF", "S0", "REJ", "RSTO"], n)
    labels = np.random.choice(
        ["normal", "neptune", "smurf", "portsweep", "ipsweep", "satan"],
        n, p=[0.6, 0.1, 0.1, 0.07, 0.07, 0.06]
    )
    synthetic["label"]      = labels
    synthetic["difficulty"] = np.random.randint(1, 21, n)
    full_df = pd.DataFrame(synthetic)
    train_df, test_df = train_test_split(full_df, test_size=0.2, random_state=42)
    print(f"[OK] Synthetic train : {len(train_df):,} | test : {len(test_df):,}")

# ------------------------------------------------------------------
# STEP 2 — Binary Label Encoding (normal vs attack)
# ------------------------------------------------------------------
def encode_label(label):
    return "normal" if label.strip().lower() == "normal" else "attack"

train_df["binary_label"] = train_df["label"].apply(encode_label)
test_df["binary_label"]  = test_df["label"].apply(encode_label)

print(f"\n[TRAIN] Label distribution:\n{train_df['binary_label'].value_counts()}")
print(f"\n[TEST]  Label distribution:\n{test_df['binary_label'].value_counts()}")

# ------------------------------------------------------------------
# STEP 3 — Feature Engineering
# ------------------------------------------------------------------
cat_cols = ["protocol_type", "service", "flag"]
le = LabelEncoder()

for col in cat_cols:
    combined = pd.concat([train_df[col], test_df[col]])
    le.fit(combined)
    train_df[col] = le.transform(train_df[col])
    test_df[col]  = le.transform(test_df[col])

drop_cols    = ["label", "difficulty", "binary_label"]
feature_cols = [c for c in col_names if c not in drop_cols]

X_train = train_df[feature_cols]
y_train = train_df["binary_label"]
X_test  = test_df[feature_cols]
y_test  = test_df["binary_label"]

print(f"\n[OK] Features used : {len(feature_cols)}")

# ------------------------------------------------------------------
# STEP 4 — Train Models
# ------------------------------------------------------------------
print("\n[TRAINING] Decision Tree ...")
dt_model = DecisionTreeClassifier(max_depth=10, random_state=42)
dt_model.fit(X_train, y_train)

print("[TRAINING] Random Forest ...")
rf_model = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=42)
rf_model.fit(X_train, y_train)

# ------------------------------------------------------------------
# STEP 5 — Evaluate
# ------------------------------------------------------------------
dt_pred = dt_model.predict(X_test)
rf_pred = rf_model.predict(X_test)

dt_acc = accuracy_score(y_test, dt_pred)
rf_acc = accuracy_score(y_test, rf_pred)

print("\n" + "=" * 60)
print(f"  Decision Tree Accuracy : {dt_acc * 100:.2f}%")
print(f"  Random Forest Accuracy : {rf_acc * 100:.2f}%")
print("=" * 60)

print("\n[Decision Tree] Classification Report:")
print(classification_report(y_test, dt_pred))

print("\n[Random Forest] Classification Report:")
print(classification_report(y_test, rf_pred))

# ------------------------------------------------------------------
# STEP 6 — Confusion Matrix Plot
# ------------------------------------------------------------------
fig, axes = plt.subplots(1, 2, figsize=(12, 5))
fig.suptitle("Confusion Matrix — Intrusion Detection System (NSL-KDD)",
             fontsize=14, fontweight="bold")

for ax, pred, title in zip(axes,
                            [dt_pred, rf_pred],
                            ["Decision Tree", "Random Forest"]):
    cm = confusion_matrix(y_test, pred, labels=["normal", "attack"])
    disp = ConfusionMatrixDisplay(confusion_matrix=cm,
                                  display_labels=["Normal", "Attack"])
    disp.plot(ax=ax, colorbar=False, cmap="Blues")
    ax.set_title(f"{title}\nAccuracy: {accuracy_score(y_test, pred)*100:.2f}%")

plt.tight_layout()
plt.savefig("confusion_matrix.png", dpi=150, bbox_inches="tight")
plt.show()
print("[OK] confusion_matrix.png saved.")

# ------------------------------------------------------------------
# STEP 7 — Feature Importance (Random Forest)
# ------------------------------------------------------------------
importances = rf_model.feature_importances_
indices = np.argsort(importances)[::-1][:15]  # Top 15

plt.figure(figsize=(10, 6))
plt.title("Top 15 Feature Importances — Random Forest", fontweight="bold")
plt.bar(range(15), importances[indices], color="steelblue", edgecolor="white")
plt.xticks(range(15), [feature_cols[i] for i in indices], rotation=45, ha="right")
plt.ylabel("Importance Score")
plt.tight_layout()
plt.savefig("feature_importance.png", dpi=150, bbox_inches="tight")
plt.show()
print("[OK] feature_importance.png saved.")

# ------------------------------------------------------------------
# STEP 8 — Live Prediction Demo
# ------------------------------------------------------------------
print("\n" + "=" * 60)
print("  LIVE PREDICTION DEMO")
print("=" * 60)

sample_normal = X_test[y_test == "normal"].iloc[0:1]
sample_attack = X_test[y_test == "attack"].iloc[0:1]

for label, sample in [("Normal traffic", sample_normal),
                       ("Attack traffic", sample_attack)]:
    pred = rf_model.predict(sample)[0]
    status = "CORRECT" if (pred == "normal") == (label == "Normal traffic") else "WRONG"
    print(f"  Input : {label:20s} | Predicted : {pred.upper():10s} [{status}]")

print("\n[DONE] IDS project complete. Check confusion_matrix.png and feature_importance.png")
