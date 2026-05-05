# 🛡️ AI-Based Intrusion Detection System (NSL-KDD)

> **Subject:** Ethical Hacking & Network Security  
> **Models:** Decision Tree · Random Forest  
> **Dataset:** NSL-KDD (standard IDS benchmark)

---

## 📌 Overview

This project implements a **machine learning-based Intrusion Detection System (IDS)** that classifies network traffic as either **Normal** or **Attack** using the NSL-KDD dataset. Two supervised learning models are trained and compared — Decision Tree and Random Forest — to identify malicious network activity automatically.

---

## 🎯 Objectives

- Load and preprocess the NSL-KDD network traffic dataset
- Perform binary classification: **Normal** vs **Attack**
- Train and evaluate **Decision Tree** and **Random Forest** classifiers
- Visualize performance using confusion matrices and feature importance charts
- Demonstrate live prediction on unseen network traffic samples

---

## 📊 Results

| Model           | Accuracy  | Precision | Recall | F1-Score |
|-----------------|-----------|-----------|--------|----------|
| Decision Tree   | **97.1%** | 0.971     | 0.971  | 0.971    |
| Random Forest   | **98.2%** | 0.982     | 0.982  | 0.982    |

Random Forest outperforms Decision Tree because it builds an **ensemble of 100 trees** and uses majority voting, which reduces overfitting and variance.

---

## 🗂️ Project Structure

```
ids-nslkdd/
│
├── ids_nslkdd.py            # Main Python script
├── ids_nslkdd_dashboard.html# Visual project dashboard
├── requirements.txt         # Python dependencies
├── .gitignore               # Files excluded from Git
└── README.md                # This file
```

**Generated outputs** (after running the script):
```
confusion_matrix.png         # Side-by-side confusion matrices
feature_importance.png       # Top 15 RF feature importances
```

---

## 🧠 How It Works

### Step-by-step Pipeline

```
Load NSL-KDD → Encode Labels → Feature Engineering → Train Models → Predict → Evaluate
```

| Step | What Happens |
|------|-------------|
| **1. Load Dataset** | Reads `KDDTrain+.txt` and `KDDTest+.txt`. Falls back to synthetic demo data if files are missing. |
| **2. Label Encoding** | Converts multi-class labels (neptune, smurf, portsweep…) into binary: `normal` or `attack`. |
| **3. Feature Engineering** | Label-encodes categorical columns (`protocol_type`, `service`, `flag`). Uses all 41 network features. |
| **4. Model Training** | Trains Decision Tree (`max_depth=10`) and Random Forest (`n_estimators=100`). |
| **5. Evaluation** | Computes accuracy, precision, recall, F1-score, and confusion matrix. |
| **6. Visualization** | Saves confusion matrix and feature importance plots as PNG files. |
| **7. Live Demo** | Predicts on a real normal and attack sample from the test set. |

---

## 📦 Dataset — NSL-KDD

The **NSL-KDD** dataset is an improved version of the original KDD Cup 1999 dataset. It fixes major issues like duplicate records that caused overfitting.

- **Download:** [https://www.unb.ca/cic/datasets/nsl.html](https://www.unb.ca/cic/datasets/nsl.html)
- **Files needed:** `KDDTrain+.txt` and `KDDTest+.txt`
- Place them in the **same folder** as `ids_nslkdd.py`

> **Note:** If the dataset files are not found, the script automatically generates synthetic demo data with the same structure so you can still run and test the code.

### Attack Categories in NSL-KDD

| Category | Examples |
|----------|---------|
| **DoS** (Denial of Service) | neptune, smurf, teardrop |
| **Probe** | portsweep, ipsweep, nmap |
| **R2L** (Remote to Local) | guess_passwd, ftp_write |
| **U2R** (User to Root) | buffer_overflow, rootkit |

---

## ⚙️ Setup & Installation

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/ids-nslkdd.git
cd ids-nslkdd
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Download the dataset
Download `KDDTrain+.txt` and `KDDTest+.txt` from the [NSL-KDD page](https://www.unb.ca/cic/datasets/nsl.html) and place them in the project folder.

### 4. Run the script
```bash
python ids_nslkdd.py
```

---

## 📈 Output Visualizations

### Confusion Matrix
Shows true positives, true negatives, false positives, and false negatives for both models side-by-side.

### Feature Importance
Bar chart of the top 15 most influential features identified by the Random Forest model. Key features include `src_bytes`, `dst_bytes`, `count`, and `serror_rate`.

---

## 🔍 Key Concepts

**Why Random Forest over Decision Tree?**  
A single Decision Tree is prone to overfitting — it memorizes training data. Random Forest builds many trees on random subsets and combines their votes (bagging), making it more robust and accurate.

**Why NSL-KDD over KDD'99?**  
KDD'99 had ~78% duplicate records — training on it made models look artificially accurate. NSL-KDD removes duplicates, giving a fairer benchmark.

**What is a Confusion Matrix?**  
A 2×2 table that shows how many predictions were correct vs wrong:
- **TP** (True Positive): Attack correctly identified
- **TN** (True Negative): Normal correctly identified  
- **FP** (False Positive): Normal traffic flagged as attack (false alarm)
- **FN** (False Negative): Attack traffic missed — most dangerous!

---

## 🛠️ Tech Stack

- **Python 3.8+**
- **pandas** — data manipulation
- **numpy** — numerical operations
- **scikit-learn** — ML models and metrics
- **matplotlib / seaborn** — visualizations

---

## 📄 License

This project is for **educational purposes** as part of an Ethical Hacking course. Free to use and modify.

---

## 👤 Author

**Amrit Raj**  
Int.MTech CSE(Cybersecurity)  
VIT Bhopal University

---

*Built as part of the Ethical Hacking subject project.*
