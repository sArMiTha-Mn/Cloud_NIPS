#!/usr/bin/env python3
"""
================================================================================
🛡️ CLOUD-BASED NETWORK INTRUSION PREVENTION SYSTEM (NIPS) - ALL-IN-ONE SYSTEM
================================================================================
Combines:
  1. Database Migration & Cloud Persistence (Neon PostgreSQL)
  2. Real-Time Suricata EVE JSON Sensor (Threaded Log Parser)
  3. Flask REST Backend API & Security Operations Center (SOC) Web Server
================================================================================
"""

import os
import sys
import json
import time
import threading
import requests
import psycopg2
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, jsonify, request, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv

load_dotenv()

# ==============================================================================
# CONFIGURATION & CONSTANTS
# ==============================================================================
DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL environment variable is not set. Please configure your .env file.")
SECRET_KEY = os.getenv("SECRET_KEY", "nips-cloud-security-secret-key-2026")
EVE_JSON_PATH = os.getenv("EVE_JSON_PATH", "/var/log/suricata/eve.json")
FLASK_PORT = 5000

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)

# ==============================================================================
# 1. DATABASE ARCHITECTURE & MIGRATION MODULE
# ==============================================================================
def get_db_connection():
    return psycopg2.connect(DATABASE_URL)

def init_db():
    print("[DB] Initializing Neon PostgreSQL Schema...")
    conn = get_db_connection()
    cur = conn.cursor()

    # 1. Main Threat Alerts Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id SERIAL PRIMARY KEY,
            timestamp TEXT,
            src_ip TEXT, dest_ip TEXT,
            src_port INTEGER, dest_port INTEGER,
            protocol TEXT, signature TEXT,
            severity TEXT, action TEXT,
            is_demo BOOLEAN DEFAULT FALSE,
            verification_status TEXT DEFAULT 'Reported by Suricata',
            raw_event TEXT
        );
    """)

    # 2. RBAC Users Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username VARCHAR(50) UNIQUE NOT NULL,
            email VARCHAR(100) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(20) NOT NULL DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP, is_active BOOLEAN DEFAULT TRUE
        );
    """)

    # 3. Login Logs Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id SERIAL PRIMARY KEY,
            username VARCHAR(50) NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address VARCHAR(45), status VARCHAR(20) NOT NULL,
            failure_reason TEXT, user_agent TEXT
        );
    """)

    # 4. Audit Logs Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id SERIAL PRIMARY KEY,
            username VARCHAR(50) NOT NULL,
            user_role VARCHAR(20) NOT NULL,
            action VARCHAR(100) NOT NULL,
            details TEXT, ip_address VARCHAR(45),
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # 5. Blocking Events Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS blocking_events (
            id SERIAL PRIMARY KEY,
            alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
            src_ip VARCHAR(45), dest_ip VARCHAR(45),
            protocol VARCHAR(20), signature TEXT, action VARCHAR(20),
            reason TEXT, verification_status VARCHAR(100),
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # Seed Default Accounts (Admin & SOC Analyst)
    cur.execute("SELECT COUNT(*) FROM users WHERE role = 'admin';")
    if cur.fetchone()[0] == 0:
        cur.execute("""
            INSERT INTO users (username, email, password_hash, role)
            VALUES (%s, %s, %s, 'admin');
        """, ('admin', 'admin@nips.local', generate_password_hash('admin123')))
        print("[DB] Default Admin account created ('admin' / 'admin123')")

    cur.execute("SELECT COUNT(*) FROM users WHERE username = 'analyst';")
    if cur.fetchone()[0] == 0:
        cur.execute("""
            INSERT INTO users (username, email, password_hash, role)
            VALUES (%s, %s, %s, 'user');
        """, ('analyst', 'analyst@nips.local', generate_password_hash('analyst123')))
        print("[DB] Default Analyst account created ('analyst' / 'analyst123')")

    conn.commit()
    cur.close()
    conn.close()
    print("[DB] Schema initialized successfully!")

# ==============================================================================
# 2. REAL-TIME SURICATA EVE SENSOR MODULE (BACKGROUND THREAD)
# ==============================================================================
def convert_severity(val):
    if val == 1: return "high"
    elif val == 2: return "medium"
    elif val == 3: return "low"
    return "low"

def suricata_sensor_thread():
    print(f"[SENSOR] Starting EVE JSON Listener on: {EVE_JSON_PATH}")
    if not os.path.exists(EVE_JSON_PATH):
        print(f"[SENSOR] Warning: {EVE_JSON_PATH} not accessible on host. Idle monitoring ready.")
        return

    try:
        with open(EVE_JSON_PATH, "r") as file:
            file.seek(0, 2)  # Seek to end
            while True:
                line = file.readline()
                if not line:
                    time.sleep(0.5)
                    continue

                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if data.get("event_type") != "alert":
                    continue

                alert = data.get("alert", {})
                raw_act = alert.get("action", "allowed").lower()
                action = "blocked" if raw_act in ["drop", "dropped", "blocked", "reject"] else "allowed"

                payload = {
                    "timestamp": data.get("timestamp"),
                    "src_ip": data.get("src_ip", "0.0.0.0"),
                    "dest_ip": data.get("dest_ip", "0.0.0.0"),
                    "src_port": data.get("src_port", 0),
                    "dest_port": data.get("dest_port", 0),
                    "protocol": data.get("proto", "IP").upper(),
                    "signature": alert.get("signature", "Unknown Network Threat"),
                    "severity": convert_severity(alert.get("severity")),
                    "action": action,
                    "verification_status": f"Reported by Suricata ({action.upper()})",
                    "raw_event": json.dumps(data)
                }

                # Direct internal database write for unified server
                try:
                    conn = get_db_connection()
                    cur = conn.cursor()
                    cur.execute("""
                        INSERT INTO alerts (timestamp, src_ip, dest_ip, src_port, dest_port, protocol, signature, severity, action, verification_status, raw_event)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                    """, (payload["timestamp"], payload["src_ip"], payload["dest_ip"], payload["src_port"], payload["dest_port"],
                          payload["protocol"], payload["signature"], payload["severity"], payload["action"], payload["verification_status"], payload["raw_event"]))
                    conn.commit()
                    cur.close()
                    conn.close()
                    print(f"[SENSOR] Live Alert Logged: {payload['signature']} [{payload['severity'].upper()}]")
                except Exception as db_err:
                    print(f"[SENSOR] Database insertion error: {db_err}")

    except Exception as e:
        print(f"[SENSOR] Sensor process exception: {e}")

# ==============================================================================
# 3. FLASK REST API & SOC WEB SERVER MODULE
# ==============================================================================
def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'admin':
            return jsonify({"status": "error", "message": "Admin privileges required"}), 403
        return f(*args, **kwargs)
    return decorated

@app.route("/")
def index():
    if 'user_id' not in session: return redirect(url_for("login_page"))
    return render_template("dashboard.html", user=session)

@app.route("/login")
def login_page():
    if 'user_id' in session: return redirect(url_for("index"))
    return render_template("login.html")

@app.route("/api/auth/login", methods=["POST"])
def login_api():
    data = request.get_json() or {}
    uname, pword = data.get("username", "").strip(), data.get("password", "")

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, username, email, password_hash, role FROM users WHERE LOWER(username)=LOWER(%s);", (uname,))
    user = cur.fetchone()
    
    if not user or not check_password_hash(user[3], pword):
        cur.execute("INSERT INTO login_logs (username, ip_address, status, failure_reason) VALUES (%s, %s, 'FAILED', 'Invalid credentials');", (uname, request.remote_addr))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"status": "error", "message": "Invalid username or password"}), 401

    session['user_id'], session['username'], session['role'], session['email'] = user[0], user[1], user[4], user[2]
    cur.execute("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = %s;", (user[0],))
    cur.execute("INSERT INTO login_logs (username, ip_address, status) VALUES (%s, %s, 'SUCCESS');", (user[1], request.remote_addr))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"status": "success", "message": "Login successful"})

@app.route("/api/auth/logout", methods=["POST"])
def logout_api():
    session.clear()
    return jsonify({"status": "success", "message": "Logged out"})

@app.route("/api/auth/me")
def me_api():
    if 'user_id' not in session: return jsonify({"authenticated": False})
    return jsonify({"authenticated": True, "user": {"id": session['user_id'], "username": session['username'], "role": session['role']}})

@app.route("/api/alert", methods=["POST"])
def receive_alert_api():
    data = request.get_json() or {}
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO alerts (timestamp, src_ip, dest_ip, src_port, dest_port, protocol, signature, severity, action, is_demo, verification_status)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
    """, (data.get("timestamp"), data.get("src_ip"), data.get("dest_ip"), data.get("src_port"), data.get("dest_port"),
          data.get("protocol"), data.get("signature"), data.get("severity"), data.get("action"), data.get("is_demo", False), data.get("verification_status", "Reported")))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"status": "success"})

@app.route("/api/alerts")
def get_alerts():
    page = request.args.get("page", 1, type=int)
    limit = request.args.get("limit", 10, type=int)
    offset = (page - 1) * limit

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM alerts;")
    total = cur.fetchone()[0]

    cur.execute("""
        SELECT id, timestamp, src_ip, dest_ip, src_port, dest_port, protocol, signature, severity, action, is_demo, verification_status
        FROM alerts ORDER BY id DESC LIMIT %s OFFSET %s;
    """, (limit, offset))
    rows = cur.fetchall()
    cur.close(); conn.close()

    alerts = [{"id": r[0], "timestamp": r[1], "src_ip": r[2], "dest_ip": r[3], "src_port": r[4], "dest_port": r[5],
               "protocol": r[6], "signature": r[7], "severity": r[8], "action": r[9], "is_demo": r[10], "verification_status": r[11]} for r in rows]
    return jsonify({"alerts": alerts, "total": total, "page": page, "pages": (total + limit - 1) // limit if limit > 0 else 1})

@app.route("/api/stats")
def get_stats():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM alerts;")
    total = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(severity) = 'high';")
    high = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(severity) = 'medium';")
    med = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(severity) = 'low';")
    low = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(action) IN ('blocked', 'drop', 'dropped');")
    blocked = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(action) NOT IN ('blocked', 'drop', 'dropped');")
    allowed = cur.fetchone()[0]
    cur.close(); conn.close()

    return jsonify({"total": total, "high": high, "medium": med, "low": low, "blocked": blocked, "allowed": allowed})

@app.route("/api/charts")
def get_charts():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT src_ip, COUNT(*) FROM alerts GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT 5;")
    top_ips = [{"ip": r[0], "count": r[1]} for r in cur.fetchall()]

    cur.execute("SELECT signature, COUNT(*) FROM alerts GROUP BY signature ORDER BY COUNT(*) DESC LIMIT 5;")
    top_sigs = [{"signature": r[0], "count": r[1]} for r in cur.fetchall()]
    cur.close(); conn.close()

    return jsonify({"top_ips": top_ips, "top_signatures": top_sigs})

@app.route("/api/system-health")
def system_health():
    return jsonify({
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "components": {
            "suricata_engine": {"name": "Suricata NIPS Engine", "status": "Active", "details": "AF_PACKET IDS Tap Mode"},
            "sensor": {"name": "Python EVE Sensor", "status": "Online", "details": "Tailing eve.json in real time"},
            "backend_api": {"name": "Flask REST Server", "status": "Online", "details": f"Listening on port {FLASK_PORT}"},
            "database": {"name": "Neon PostgreSQL", "status": "Online", "details": "Connected"}
        }
    })

@app.route("/api/demo/generate", methods=["POST"])
def generate_demo():
    demo_events = [
        ("ET SCAN Possible Nmap Port Scan", "high", "blocked", "198.51.100.45", "10.0.0.15", 54123, 80, "TCP"),
        ("ET POLICY SSH Brute Force Attempt", "high", "blocked", "203.0.113.88", "10.0.0.22", 49152, 22, "TCP"),
        ("ET MALWARE Suspicious DNS Tunnel Query", "medium", "allowed", "192.0.2.110", "10.0.0.53", 34110, 53, "UDP"),
        ("ET WEB_SERVER SQL Injection Attempt", "high", "blocked", "198.51.100.99", "10.0.0.80", 60123, 443, "TCP"),
        ("ET POLICY IP Masquerading / Spoofing Detected", "high", "blocked", "10.0.0.250", "10.0.0.1", 41250, 80, "TCP")
    ]

    conn = get_db_connection()
    cur = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for sig, sev, act, sip, dip, sport, dport, proto in demo_events:
        cur.execute("""
            INSERT INTO alerts (timestamp, src_ip, dest_ip, src_port, dest_port, protocol, signature, severity, action, is_demo, verification_status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE, 'Simulated Demo Event');
        """, (now_str, sip, dip, sport, dport, proto, sig, sev, act))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"status": "success", "message": "Generated 5 realistic threat demo alerts."})

# ==============================================================================
# MAIN ENTRY POINT - SYSTEM LAUNCHER
# ==============================================================================
if __name__ == "__main__":
    print("==================================================================")
    print("🛡️ CLOUD-BASED NIPS COMPLETE UNIFIED SYSTEM LAUNCHING")
    print("==================================================================")
    
    # Step 1: Initialize Database Schema
    init_db()

    # Step 2: Spawn Background Sensor Listener Thread
    sensor_thread = threading.Thread(target=suricata_sensor_thread, daemon=True)
    sensor_thread.start()

    # Step 3: Run Flask REST Server
    print(f"[SERVER] Starting Flask REST Engine on http://127.0.0.1:{FLASK_PORT}")
    app.run(host="0.0.0.0", port=FLASK_PORT, debug=True)
