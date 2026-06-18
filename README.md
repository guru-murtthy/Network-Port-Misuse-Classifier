# 🛡️ SSH Guardian India - Network Port Security & Intrusion Classifier

[![Streamlit App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://network-port-misuse-classifier-kmtfj7p8qnfnjywvgzsfyu.streamlit.app/)
[![Vercel Deployment](https://img.shields.io/badge/Vercel-Deployed-green?style=flat&logo=vercel)](https://public-beta-green.vercel.app)
[![Deploy to Render](https://render.com/images/deploy-to-render.svg)](https://render.com/deploy?repo=https://github.com/guru-murtthy/Network-Port-Misuse-Classifier)

> [!TIP]
> **Live Web Application (Full Features)**: Interact with the real stateful Python Streamlit dashboard directly at **[Streamlit Community Cloud](https://network-port-misuse-classifier-kmtfj7p8qnfnjywvgzsfyu.streamlit.app/)**.
>
> **Live Web Demo (Static Simulation)**: Interact with the client-side simulation directly in your browser at **[Vercel Demo Link](https://public-beta-green.vercel.app)**.

```text
  ██████╗███████╗██╗  ██╗     ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ ██╗ █████╗ 
 ██╔════╝██╔════╝██║  ██║    ██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗██║██╔══██╗
 ╚█████╗ ███████╗███████║    ██║  ███╗██║   ██║███████║██████╔╝██║  ██║██║███████║
  ╚═══██╗╚════██║██╔══██║    ██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║██║██╔══██║
 ██████╔╝███████║██║  ██║    ╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝██║██║  ██║
 ╚═════╝ ╚══════╝╚═╝  ╚═╝     ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚═╝╚═╝  ╚═╝
```

An indigenous, national-level network security system focused on **SSH (Port 22) monitoring, intrusion detection, and automated mitigation**. Designed for critical infrastructure grids, government networks, and the financial sector, the system integrates real-time log streaming, packet capture telemetry, machine learning classifiers, and automated firewall protection.

---

## 🇮🇳 Indigenous Innovation Highlights

*   **Explainable ML Rules**: Automatically extracts human-auditable firewall heuristics using a **Decision Tree Classifier**, making security decisions transparent for Security Operations Center (SOC) engineers.
*   **High-Accuracy Random Forest**: Deploys a 100-estimator Random Forest model to reduce false positives to **<1.25%** on complex threats.
*   **Offline-First Architecture**: Features a fast, air-gapped IP-to-Country mapper. Functions reliably without external network dependencies, ensuring security in isolated, classified environments.
*   **Bilingual Alerts**: Automatically formats and sends alerts in **English and Hindi** via Slack/Telegram to bridge reporting gaps for local administrators.
*   **Ultra-Lightweight**: Minimal CPU and RAM footprint, fully capable of running on edge devices (like a Raspberry Pi) at the network border.

---

## 🌎 SDG & Compliance Alignment

### Sustainable Development Goals (SDG)
*   **SDG 9 (Industry, Innovation, and Infrastructure)**: Securing national digital pipelines against foreign disruptions, ransomware, and state-sponsored attacks.
*   **SDG 16 (Peace, Justice, and Strong Institutions)**: Defending critical government databases and public utilities from structural cyber threats.

### Regulatory Compliance
*   **CERT-In Guidelines**: Features high-fidelity log structures matching mandatory 180-day security logging audits.
*   **IT Act 2000 (Section 43A & 70)**: Implements proactive safeguards to prevent unauthorized server penetrations and data breaches.

---

## 📂 Project Architecture

```text
├── config/
│   ├── settings.yaml         # Global system parameters, log paths, webhooks
│   └── rules.yaml            # Fallback heuristic rules (Run in parallel with ML)
├── src/
│   ├── collector/
│   │   ├── ssh_logger.py     # Real-time OpenSSH auth syslog parser
│   │   └── packet_capture.py # Scapy Port 22 sniffer & traffic simulator
│   ├── classifier/
│   │   ├── feature_engineering.py # Window aggregator and offline GeoIP mapper
│   │   ├── model_training.py      # Dataset generator and ML training script
│   │   └── decision_tree.py       # Classifier model loading and inference wrapper
│   ├── detector/
│   │   ├── realtime_detector.py   # Aggregates log queues and drives predictions
│   │   └── anomaly_detector.py    # Isolation Forest zero-day anomaly detector
│   ├── responder/
│   │   ├── auto_blocker.py        # iptables firewall rule blocker & registry
│   │   ├── alert_sender.py        # Multi-language Slack/Telegram webhook alerts
│   │   └── incident_logger.py     # Structured JSON SIEM incident ticketing
│   └── dashboard/
│       └── app.py                 # Premium Streamlit web dashboard
├── data/
│   ├── sample_dataset.csv         # Generated connection dataset
│   └── threat_intelligence.csv    # Known threat-intelligence feed
├── models/
│   └── trained_model.pkl          # Serialized scaler and classifier pipelines
├── tests/
│   └── test_classifier.py         # Unit tests for features and predictions
├── docs/
│   ├── architecture.md            # In-depth system specifications
│   └── presentation.md            # Hackathon pitch deck mapping
└── requirements.txt               # Project dependencies
```

---

## 🚀 Installation & Setup Guide

### 1. Prerequisite Checks
Ensure Python 3.10+ is installed on your Linux system.

### 2. Clone the Repository
```bash
git clone https://github.com/guru-murtthy/Network-Port-Misuse-Classifier.git
cd Network-Port-Misuse-Classifier
```

### 3. Setup Virtual Environment & Install Packages
```bash
# Create local virtual environment
python3 -m venv .venv

# Activate and install dependencies
.venv/bin/pip install -r requirements.txt
```

### 4. Generate Data & Train ML Models
Train the classifiers (Decision Tree and Random Forest) on the security dataset:
```bash
PYTHONPATH=src/classifier .venv/bin/python src/classifier/model_training.py
```
*This will create the datasets, train the models, output the decision tree split logic, and save the pipelines to `models/trained_model.pkl`.*

### 5. Run Automated Tests
Verify code features and inference accuracy before launching:
```bash
.venv/bin/python -m unittest discover -s tests/ -p "test_*.py"
```

### 6. Run the Web Dashboard
```bash
.venv/bin/streamlit run src/dashboard/app.py
```
Open your browser to the URL output by Streamlit (usually **[http://localhost:8501](http://localhost:8501)**).

### 7. Deployment on Render (Backend Python Server)
Deploy the full stateful Python Streamlit dashboard as a live web server using Render:
1. Click the **Deploy to Render** button at the top of the README or go to [https://dashboard.render.com](https://dashboard.render.com).
2. Connect your cloned GitHub repository.
3. Render will automatically read the [render.yaml](file:///home/gururaj/Videos/ml-port/render.yaml) file, configuring dependencies, training features, and launching the server on a dynamic port.
4. Click **Create Web Service** to launch the deployment.

---

## 🖥️ Using the Streamlit Interface

The dashboard is structured into four functional tabs:

1.  **Real-Time Monitoring**: Shows key KPIs (Total Alerts, Active Drops, Latency, FP Rate), interactive threat profiles (donut charts), bandwidth bars, and a live SIEM connection feed.
2.  **Firewall Control Console**: View active firewall drop states. You can whitelist or unblock any IP with a single click or inject manual rules.
3.  **Threat Origin Map**: Displays geographical heat maps using offline coordinate lookups.
4.  **Policy & Compliance Rules**: Inspects the tree split logic and lists guidelines matching CERT-In, IT Act 2000, and SDG targets.

### 📡 Active Attack Simulator
Use the **Live Attack Simulator** in the sidebar to test the detection engine:
-   **Brute Force**: Simulates 50 rapid login failures from a suspect external IP.
-   **Credential Stuffing**: Targets the host using 40 distinct user credentials in seconds.
-   **Data Exfiltration**: Simulates an authorized login followed by a large data upload (500MB) from the server.
-   **SSH Tunnel Abuse**: Initiates a long, high-bandwidth interactive tunnel.
-   **Lateral Movement**: Triggers off-hours connections between internal IP ranges.

*Once clicked, the simulator generates real-time telemetry, triggers the ML classifier, logs the incident ticket to `data/incidents.json`, issues Hindi/English alerts, and drops the IP in the Firewall Console.*
