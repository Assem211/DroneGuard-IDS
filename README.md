# 🛡️ DroneGuard IDS

### Intelligent UAV Intrusion Detection and Security Monitoring System

![Python](https://img.shields.io/badge/Python-3-blue)
![Ubuntu](https://img.shields.io/badge/Ubuntu-24.04-orange)
![Machine Learning](https://img.shields.io/badge/Machine%20Learning-Random%20Forest-green)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-red)
![Database](https://img.shields.io/badge/Database-SQLite-blue)
![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-black)

## 📌 Project Overview

DroneGuard IDS is an intelligent cybersecurity
platform designed to detect, classify, and monitor
suspicious network traffic in Unmanned Aerial
Vehicle (UAV) networks.

The project extends the original UAV-NIDD dataset
by implementing a practical machine learning-based
intrusion detection and security monitoring system.

## 🎯 Problem Statement

UAV networks are vulnerable to cybersecurity threats
that may compromise communication, availability,
and operational security.

The original UAV-NIDD repository provides a dataset
for cybersecurity research. However, a practical
application is needed to analyze traffic, visualize
threats, prioritize incidents, and generate reports.

DroneGuard addresses this gap by providing an
integrated security monitoring platform.

## 💡 Proposed Solution

DroneGuard combines machine learning, automated
security alerts, risk scoring, incident logging,
and interactive visualization into a centralized
Security Operations Center (SOC) dashboard.

## 🚀 Implemented Features

- Machine Learning Intrusion Detection System
- Random Forest Classification
- Decision Tree Classification
- Baseline Model Comparison
- Interactive Security Dashboard
- Automatic Threat Detection and Alerts
- Risk Scoring and Severity Classification
- Automatic Incident Logging
- SQLite Incident Database
- Traffic Replay Simulation
- Global Feature Importance
- Security Report Export
- Automatic Startup using Systemd (optional)

## 🔄 Original Project vs. DroneGuard

| Feature | Original Dataset | DroneGuard |
|---|---|---|
| UAV Security Dataset | Yes | Yes |
| Data Preprocessing Application | No | Yes |
| Machine Learning IDS Application | No | Yes |
| Model Performance Comparison | No | Yes |
| Interactive Security Dashboard | No | Yes |
| Automatic Security Alerts | No | Yes |
| Risk Scoring Engine | No | Yes |
| Incident Logging Database | No | Yes |
| Traffic Replay Simulation | No | Yes |
| Feature Importance Visualization | No | Yes |
| Security Report Export | No | Yes |

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[UAV-NIDD Dataset] --> B[Data Preprocessing]
    B --> C[Machine Learning IDS]
    C --> D{Traffic Classification}
    D -->|Normal| E[Normal Traffic]
    D -->|Suspicious| F[Risk Scoring Engine]
    F --> G[Automatic Security Alert]
    F --> H[SQLite Incident Database]
    E --> I[Security Dashboard]
    G --> I
    H --> I
    I --> J[Security Report Export]
```

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Ubuntu Server | Operating System |
| Python | Application Development |
| Scikit-learn | Machine Learning |
| Pandas | Data Processing |
| NumPy | Numerical Processing |
| Streamlit | Web Dashboard |
| Plotly | Interactive Visualization |
| Matplotlib | Model Evaluation |
| SQLite | Incident Storage |
| Systemd | Optional Service Management |
| Git and GitHub | Version Control |

## 📂 Project Structure

```text
DroneGuard-IDS/
├── app.py
├── train.py
├── database.py
├── risk_engine.py
├── inspect_data.py
├── requirements.txt
├── README.md
├── .gitignore
├── .streamlit/
├── reports/
└── screenshots/
```

## ⚙️ Installation and Setup

### 1. Install System Dependencies

```bash
sudo apt update
sudo apt install -y git python3 python3-pip python3-venv unzip
```

### 2. Clone the Repository

```bash
git clone https://github.com/Assem211/DroneGuard-IDS.git
cd DroneGuard-IDS
```

### 3. Create a Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 4. Download the Original Dataset

```bash
git clone https://github.com/CyberSaR-KAUST/UAV-Intrusion-Detection-Dataset.git original

mkdir -p data models reports logs

unzip -o original/UAV-Case1-Label.zip -d data/uav

cp original/Sample.csv data/Sample.csv
```

### 5. Inspect the Dataset

```bash
python inspect_data.py
```

### 6. Train the Machine Learning Models

```bash
python train.py
```

If automatic label detection fails, specify the
dataset path, target column, and normal traffic
label using the command-line arguments.

### 7. Initialize the Database

```bash
python database.py
```

### 8. Start DroneGuard

```bash
streamlit run app.py --server.address 127.0.0.1
```

Open the following URL:

http://localhost:8501

## 🖥️ Security Dashboard

The DroneGuard dashboard includes five main sections:

### Overview

Displays system information, supported traffic
classes, and the system architecture.

### Security Monitoring

Analyzes recorded UAV network traffic and identifies
potential cybersecurity threats.

### Incident History

Displays automatically recorded security incidents
and their associated severity levels.

### Model Evaluation

Compares machine learning models using multiple
performance metrics and confusion matrices.

### Explainable AI

Visualizes global feature importance to help
understand the model's classification behavior.

## 🚨 Risk Classification

| Risk Score | Severity |
|---|---|
| 90–100 | Critical |
| 70–89 | High |
| 40–69 | Medium |
| 1–39 | Low |
| 0 | Normal |

Risk scores are calculated using project-defined
rules based on predicted traffic class and model
confidence.

## 📊 Model Performance Evaluation

The system evaluates the following models:

- Dummy Classifier (Baseline)
- Decision Tree
- Random Forest

Evaluation metrics include:

- Accuracy
- Precision
- Recall
- Macro F1-Score
- False Positive Rate
- Confusion Matrix
- Training Time
- Detection Time

Generated evaluation results are stored in the
reports directory.

## 🧪 Testing Scenarios

| Test Scenario | Expected Behavior |
|---|---|
| Normal Traffic | Normal Classification |
| Recorded Attack Traffic | Security Alerts |
| Mixed Traffic | Traffic Classification |
| Traffic Replay | Progressive Analysis |
| Invalid CSV | Input Validation Error |
| Incident Logging | Database Record Creation |
| Report Export | Downloadable CSV Report |

## 🔒 Security Considerations

- Defensive analysis of recorded network traffic.
- Local laboratory deployment.
- Sensitive files excluded from version control.
- Original datasets downloaded separately.
- No physical drone or live attacks required.

## ⚠️ Limitations

- Offline traffic analysis rather than live packet capture.
- Traffic replay is a simulation.
- Record-level holdout evaluation.
- Independent capture-session validation is future work.
- Risk scoring is heuristic.
- Global feature importance does not explain individual predictions.

## 🔮 Future Improvements

- Real-time network traffic monitoring.
- Independent capture-session validation.
- Advanced anomaly detection models.
- User authentication and access control.
- Email-based security notifications.
- Integration with SIEM platforms.

## 📚 References

Original UAV-NIDD Dataset:

https://github.com/CyberSaR-KAUST/UAV-Intrusion-Detection-Dataset

Research Paper:

UAV-NIDD: A Dynamic Dataset for Cybersecurity
and Intrusion Detection in UAV Networks.

https://doi.org/10.1109/TNSE.2025.3553442

## 👨‍💻 Developer

**Assem211**

GitHub: https://github.com/Assem211

## 📄 Disclaimer

This project was developed for academic, research,
and defensive cybersecurity purposes.

The original UAV-NIDD dataset belongs to its
respective authors. DroneGuard provides an
independent application implementation based on
the original research.

---

⭐ DroneGuard IDS — Intelligent Security for UAV Networks

<!-- RESULTS -->

## 📈 Experimental Results

### Model Comparison

![Model Comparison](reports/model_comparison.png)

### Confusion Matrix

![Confusion Matrix](reports/confusion_matrix.png)

### Feature Importance

![Feature Importance](reports/feature_importance.png)

[View Detailed Model Evaluation Results](reports/model_comparison.csv)
