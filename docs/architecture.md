# SSH Guardian India - Architecture & Security Specifications

This document defines the architectural guidelines, dataset structures, and feature engineering details for **SSH Guardian India**, an indigenous cybersecurity framework for Port 22 protection.

---

## 🏗️ System Overview

The system consists of five decoupled layers designed for resilience, speed, and standard compatibility.

```mermaid
graph TD
    A[SSH Port 22 Activity] --> B[Log Parser /var/log/auth.log]
    A --> C[Scapy Packet Sniffer]
    B --> D[Sliding Window Aggregator]
    C --> D
    D --> E[Feature Engineer]
    E --> F[ML Inference Engine]
    F -->|Normal| G[Allow & Log]
    F -->|Attack Detected| H[Response Hub]
    H --> I[JSON Audit Log SIEM]
    H --> J[Multi-lingual Alert Webhooks]
    H --> K[Firewall Blocker iptables]
```

1. **Log Parser**: Tails and extracts authorization events from syslog patterns.
2. **Traffic Capture**: Captures packet sizes and counts on Port 22, tracking network throughput per IP.
3. **Sliding Window Aggregator**: Groups events per source IP address into 60-second sliding time windows.
4. **Machine Learning Inference Engine**: Scales variables and runs Random Forest and Decision Tree classifiers to label traffic.
5. **Mitigation Engine**: Auto-blocks attackers via `iptables`, formats alerts in English/Hindi, and writes JSON incident tickets.

---

## 📊 Feature Engineering Pipeline

A raw log entry is transformed into a set of 12 security features:

| Feature Name | Type | Description | Rationale |
| :--- | :---: | :--- | :--- |
| `auth_attempts` | Float | Number of login attempts in the window | Brute-force threshold indicator |
| `session_duration` | Float | Duration of current session in window (seconds) | Distinguishes rapid scripts from manual logins |
| `bytes_sent` | Float | Bytes uploaded by the server to the IP | Identifies data exfiltration and tunnels |
| `bytes_received` | Float | Bytes downloaded from the IP to the server | Identifies uploads or tunnel interactions |
| `unique_usernames` | Float | Count of distinct usernames attempted | Direct metric for credential stuffing |
| `is_suspicious_country` | Binary | 1 if country is in CN, RU, KP, IR, BY; else 0 | Highlights traffic from foreign threat origins |
| `is_off_hours` | Binary | 1 if access is outside 9 AM - 6 PM IST | Baseline indicator of anomalous timing |
| `high_auth_attempts` | Binary | 1 if attempts > 5 in window | Heuristic flag for brute-forcing |
| `many_usernames` | Binary | 1 if unique usernames > 10 in window | Heuristic flag for credential stuffing |
| `large_transfer` | Binary | 1 if bytes sent > 10MB | Flag for bulk transfers |
| `auth_failed` | Binary | 1 if authorization attempt failed; else 0 | Basic password/key validation failure |
| `attack_rate` | Float | Attempts per second of session duration | Measures attack speed |

---

## 🤖 Classification Engine

We deploy two models trained with class balancing to mitigate the 95%/5% skew of normal/attack traffic in production:

### 1. Decision Tree (Auditable & Interpretable)
- Trained to extract human-readable rules for SOC auditors.
- Operates at high speed, requiring less than 5ms inference latency.
- Rules are exported to `rules.yaml` to run heuristics in parallel with the model.

### 2. Random Forest (High Accuracy)
- Combines 100 estimators to reduce false positives to <1.25%.
- Excels at identifying data exfiltration and stealthy lateral movement.

---

## 🛡️ Response & Blocker Pipeline

When the ML engine classifies traffic with high confidence (>80%) as an attack, the following actions execute in <100ms:

1. **Firewall Rule Insertion**: Executes `iptables -A INPUT -s <IP> -j DROP`.
2. **Notification Dispatch**: Sends Slack/Telegram webhooks in English or Hindi depending on settings.
3. **Structured SIEM Audit**: Appends raw incident telemetry to `data/incidents.json`.
