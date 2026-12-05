# 🛡️ Cloud-Based Network Intrusion Prevention System (NIPS) with Live Dashboard

An enterprise-grade, cloud-connected Network Intrusion Prevention & Detection System (NIPS/NIDS) powered by **Suricata**, **Python Flask**, **Neon PostgreSQL**, and a modern **Security Operations Center (SOC) Live Dashboard**.

---

## 📌 1. Project Overview & Problem Statement

### **Problem Statement**
Modern network infrastructures face continuous threats ranging from automated port scanning and SSH brute-force attempts to web application exploits and DNS tunneling. Traditional static firewalls often lack deep packet inspection (DPI) capabilities required to detect signature-based malicious traffic in real time. 

### **Solution**
This project upgrades a local intrusion detection setup into a cloud-integrated **Network Intrusion Prevention System (NIPS)** featuring:
* **Deep Packet Inspection (DPI)** via Suricata engine in WSL2.
* **Real-time EVE JSON Event Parsing** via a dedicated Python sensor.
* **Cloud Storage & Relational Persistence** hosted on Neon PostgreSQL.
* **Role-Based Access Control (RBAC)** separating Administrators from SOC Analysts.
* **Live Interactive SOC Dashboard** built with dark navy styling, Chart.js visualizations, detailed threat investigation, blocking activity logging, system health monitoring, and a safe demo mode.

---

## 🏗️ 2. System Architecture

```text
       +-------------------------------------------------------+
       |                  Network Traffic                      |
       +-------------------------------------------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |             Suricata Engine (WSL2 / Ubuntu)           |
       |      - Inspects packets using signatures & rules      |
       |      - Logs alerts to /var/log/suricata/eve.json      |
       +-------------------------------------------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |              Python Suricata Sensor                   |
       |      - Tails eve.json in real time                    |
       |      - Extracts flow metadata & maps severity         |
       |      - Performs deduplication & retries               |
       +-------------------------------------------------------+
                                   | HTTP POST (/api/alert)
                                   v
       +-------------------------------------------------------+
       |                 Flask REST API Backend                |
       |      - Manages session auth & RBAC (Admin / User)     |
       |      - Serves stats, charts, health, and logs         |
       +-------------------------------------------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |                Neon PostgreSQL Database               |
       |      - Table: alerts                                  |
       |      - Table: users                                   |
       |      - Table: blocking_events                         |
       |      - Table: audit_logs & login_logs                 |
       +-------------------------------------------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |            SOC Live Monitoring Dashboard              |
       |      - Dynamic Chart.js Analytics                     |
       |      - Threat Investigation & Incident Response Plans |
       |      - Safe Demo Mode & System Status Panel           |
       +-------------------------------------------------------+
```

---

## 🚀 3. Technologies Used

* **Frontend**: HTML5, Modern CSS3 Flexbox/Grid (Dark Navy SOC Theme), JavaScript (ES6+), FontAwesome Icons, Chart.js.
* **Backend**: Python 3.12, Flask, Werkzeug Security (SHA256 password hashing & session management).
* **Database**: Neon Serverless PostgreSQL (`psycopg2-binary`).
* **Sensor & Detection Engine**: Suricata NIPS/NIDS (AF_PACKET mode), Python `requests`, `eve.json` tailing.
* **OS / Environment**: Windows 11 with WSL2 (Ubuntu Linux).

---

## 🔑 4. Authentication & User Roles

| Role | Access Level | Capabilities |
| :--- | :--- | :--- |
| **Admin** | Full Control | View Dashboard, Manage Users, View Security Audit Logs, Purge Demo Data, View System Health. |
| **Normal User** | Analyst Access | View Dashboard, View Live Threat Alerts, Investigate Alert Telemetry, View System Status. Cannot modify users or delete security records. |

### Default Admin Credentials:
* **Username**: `admin`
* **Password**: `admin123`

---

## 📡 5. REST API Documentation

| Endpoint | Method | Role | Description |
| :--- | :--- | :--- | :--- |
| `/api/auth/login` | `POST` | Public | Authenticates account credentials and establishes session. |
| `/api/auth/logout` | `POST` | User/Admin | Logs out current session. |
| `/api/auth/me` | `GET` | Public | Returns current authenticated profile metadata. |
| `/api/alert` | `POST` | Sensor/API | Receives threat alert from sensor and writes to Neon PostgreSQL. |
| `/api/alerts` | `GET` | User/Admin | Retrieves paginated and filtered alerts list. |
| `/api/alerts/<id>` | `GET` | User/Admin | Fetches detailed threat payload and SOC incident response plan. |
| `/api/stats` | `GET` | User/Admin | Returns card statistics (Total, High, Med, Low, Blocked, Allowed). |
| `/api/charts` | `GET` | User/Admin | Returns Chart.js telemetry (Severity, Action, Top IPs, Top Signatures, Timeline). |
| `/api/system-health` | `GET` | User/Admin | Verifies live component connectivity (Suricata, Sensor, Flask, Neon DB). |
| `/api/blocking-activity` | `GET` | User/Admin | Fetches list of blocked traffic events and verification status. |
| `/api/demo/generate` | `POST` | User/Admin | Injects realistic test threat scenarios tagged with `is_demo = TRUE`. |
| `/api/demo/clear` | `POST` | **Admin Only** | Deletes ONLY demo alerts, preserving real Suricata records. |
| `/api/users` | `GET/POST` | **Admin Only** | Lists or creates user accounts. |
| `/api/users/<id>` | `DELETE` | **Admin Only** | Deletes specified user account. |
| `/api/audit-logs` | `GET` | **Admin Only** | Fetches security audit trail. |

---

## 🛠️ 6. Quick Start & Installation Guide

### Prerequisites
1. Python 3.10+ installed on Windows / WSL.
2. PostgreSQL (Neon database URL configured in `.env`).
3. Suricata installed in WSL (`sudo apt install suricata`).

### Setup Steps

1. **Clone & Setup Environment**:
   ```bash
   cd c:\Users\asus\OneDrive\Cloud
   python -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt # (Flask, psycopg2-binary, python-dotenv, requests, werkzeug)
   ```

2. **Database Initialization**:
   ```bash
   python init_db.py
   ```

3. **Start Flask Server**:
   ```bash
   python app.py
   ```
   *Dashboard available at:* `http://127.0.0.1:5000`

4. **Start Suricata Sensor (WSL Ubuntu)**:
   ```bash
   wsl -u root python3 /home/asus/suricata_sensor.py
   ```

---

## 🛡️ 7. Inline IPS & WSL2 Prevention Limitations

In single virtual interface WSL2 environments:
* Suricata runs in **AF_PACKET IDS Tap Mode** by default to capture and analyze network packets without kernel queue interruption.
* Rules with `drop` action log `action: drop` in EVE JSON. The dashboard categorizes these as **Reported Drop Actions**.
* Simulated demo events are clearly tagged (`Simulated Demo Event`).
* The system maintains strict distinction between detected alerts, reported drop actions, and physical kernel drops to ensure 100% technical accuracy during project evaluation.
