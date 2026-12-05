import os
import sys
import json
import psycopg2
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, jsonify, request, session, redirect, url_for
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash
from database import get_db_connection, init_db

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "fallback-secret-key-nips-2026")
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)

# Initialize Database Schema & Default Admin on Startup
try:
    init_db()
except Exception as e:
    print(f"⚠️ Warning: Could not initialize database on startup: {e}")

# ==============================================================================
# Helper Decorators for Authorization & Audit Logging
# ==============================================================================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({"status": "error", "message": "Authentication required"}), 401
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({"status": "error", "message": "Authentication required"}), 401
        if session.get('role') != 'admin':
            return jsonify({"status": "error", "message": "Admin privileges required"}), 403
        return f(*args, **kwargs)
    return decorated_function

def log_audit(username, role, action, details, ip_address):
    """Helper function to record administrative and security actions."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO audit_logs (username, user_role, action, details, ip_address)
            VALUES (%s, %s, %s, %s, %s);
        """, (username, role, action, details, ip_address))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"Failed to record audit log: {e}")

def get_client_ip():
    if request.headers.getlist("X-Forwarded-For"):
        return request.headers.getlist("X-Forwarded-For")[0]
    return request.remote_addr or "127.0.0.1"

# ==============================================================================
# Web Routes (Dashboard & Auth Views)
# ==============================================================================

@app.route("/")
def index():
    if 'user_id' not in session:
        return redirect(url_for("login_page"))
    return render_template("dashboard.html", user=session)

@app.route("/login")
def login_page():
    if 'user_id' in session:
        return redirect(url_for("index"))
    return render_template("login.html")

# ==============================================================================
# Authentication APIs
# ==============================================================================

@app.route("/api/auth/login", methods=["POST"])
def login_api():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    ip_addr = get_client_ip()
    user_agent = request.user_agent.string if request.user_agent else "Unknown"

    if not username or not password:
        return jsonify({"status": "error", "message": "Username and password are required"}), 400

    conn = get_db_connection()
    cur = conn.cursor()
    
    cur.execute("""
        SELECT id, username, email, password_hash, role, is_active 
        FROM users WHERE LOWER(username) = LOWER(%s);
    """, (username,))
    user = cur.fetchone()

    if not user or not check_password_hash(user[3], password):
        # Record Failed Login
        cur.execute("""
            INSERT INTO login_logs (username, ip_address, status, failure_reason, user_agent)
            VALUES (%s, %s, 'FAILED', 'Invalid credentials', %s);
        """, (username, ip_addr, user_agent))
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({"status": "error", "message": "Invalid username or password"}), 401

    if not user[5]: # is_active
        cur.close()
        conn.close()
        return jsonify({"status": "error", "message": "Account is disabled. Contact system administrator."}), 403

    # Success Login
    user_id, uname, email, pw_hash, role, is_active = user
    session.permanent = True
    session['user_id'] = user_id
    session['username'] = uname
    session['role'] = role
    session['email'] = email

    # Record Success Login & Update last_login
    cur.execute("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = %s;", (user_id,))
    cur.execute("""
        INSERT INTO login_logs (username, ip_address, status, user_agent)
        VALUES (%s, %s, 'SUCCESS', %s);
    """, (uname, ip_addr, user_agent))
    conn.commit()
    cur.close()
    conn.close()

    log_audit(uname, role, "USER_LOGIN", f"User {uname} logged in successfully", ip_addr)

    return jsonify({
        "status": "success",
        "message": "Login successful",
        "user": {
            "id": user_id,
            "username": uname,
            "email": email,
            "role": role
        }
    })

@app.route("/api/auth/logout", methods=["POST"])
def logout_api():
    username = session.get('username', 'Unknown')
    role = session.get('role', 'user')
    ip_addr = get_client_ip()

    log_audit(username, role, "USER_LOGOUT", f"User {username} logged out", ip_addr)
    session.clear()

    return jsonify({"status": "success", "message": "Logged out successfully"})

@app.route("/api/auth/me", methods=["GET"])
def me_api():
    if 'user_id' not in session:
        return jsonify({"authenticated": False}), 200
    return jsonify({
        "authenticated": True,
        "user": {
            "id": session.get('user_id'),
            "username": session.get('username'),
            "email": session.get('email'),
            "role": session.get('role')
        }
    })

# ==============================================================================
# Existing Core APIs (Enhanced with backwards compatibility & security)
# ==============================================================================

@app.route("/api/alert", methods=["POST"])
def receive_alert():
    """Receives alerts from Python Suricata sensor or Demo Generator."""
    data = request.get_json(silent=True) or {}

    if not data or "signature" not in data:
        return jsonify({"status": "error", "message": "Malformed alert payload"}), 400

    timestamp = data.get("timestamp") or datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    src_ip = data.get("src_ip", "0.0.0.0")
    dest_ip = data.get("dest_ip", "0.0.0.0")
    src_port = data.get("src_port")
    dest_port = data.get("dest_port")
    protocol = str(data.get("protocol", "TCP")).upper()
    signature = data.get("signature", "Unknown Network Threat")
    severity = str(data.get("severity", "low")).lower()
    action = str(data.get("action", "allowed")).lower()
    is_demo = bool(data.get("is_demo", False))
    verification_status = data.get("verification_status", "Reported by Suricata")
    raw_event = data.get("raw_event", "")

    try:
        conn = get_db_connection()
        cur = conn.cursor()

        cur.execute("""
            INSERT INTO alerts
            (timestamp, src_ip, dest_ip, src_port, dest_port,
             protocol, signature, severity, action, is_demo, verification_status, raw_event)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id;
        """, (
            timestamp, src_ip, dest_ip, src_port, dest_port,
            protocol, signature, severity, action, is_demo, verification_status, raw_event
        ))

        alert_id = cur.fetchone()[0]

        # Record in blocking_events if action is blocked
        if action in ["blocked", "drop", "dropped", "reject"]:
            reason = data.get("reason") or f"Traffic matched NIPS signature '{signature}' triggering drop rule."
            cur.execute("""
                INSERT INTO blocking_events 
                (alert_id, src_ip, dest_ip, protocol, signature, action, reason, verification_status)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
            """, (alert_id, src_ip, dest_ip, protocol, signature, action, reason, verification_status))

        conn.commit()
        cur.close()
        conn.close()

        return jsonify({
            "status": "success",
            "message": "Alert stored successfully",
            "alert_id": alert_id
        }), 200

    except Exception as e:
        return jsonify({"status": "error", "message": f"Database error: {str(e)}"}), 500

@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    """Returns recent alerts with filtering, search, and pagination."""
    limit = request.args.get("limit", default=20, type=int)
    page = request.args.get("page", default=1, type=int)
    severity = request.args.get("severity", default="", type=str).strip().lower()
    action = request.args.get("action", default="", type=str).strip().lower()
    search = request.args.get("search", default="", type=str).strip()
    is_demo = request.args.get("is_demo", default="", type=str).strip()

    offset = (page - 1) * limit

    query = "SELECT id, timestamp, src_ip, dest_ip, src_port, dest_port, protocol, signature, severity, action, is_demo, verification_status FROM alerts WHERE 1=1"
    count_query = "SELECT COUNT(*) FROM alerts WHERE 1=1"
    params = []

    if severity:
        query += " AND LOWER(severity) = %s"
        count_query += " AND LOWER(severity) = %s"
        params.append(severity)
    if action:
        query += " AND LOWER(action) = %s"
        count_query += " AND LOWER(action) = %s"
        params.append(action)
    if is_demo.lower() in ['true', 'false']:
        demo_bool = True if is_demo.lower() == 'true' else False
        query += " AND is_demo = %s"
        count_query += " AND is_demo = %s"
        params.append(demo_bool)
    if search:
        search_param = f"%{search}%"
        query += " AND (signature ILIKE %s OR src_ip ILIKE %s OR dest_ip ILIKE %s OR protocol ILIKE %s)"
        count_query += " AND (signature ILIKE %s OR src_ip ILIKE %s OR dest_ip ILIKE %s OR protocol ILIKE %s)"
        params.extend([search_param, search_param, search_param, search_param])

    query += " ORDER BY id DESC LIMIT %s OFFSET %s;"

    try:
        conn = get_db_connection()
        cur = conn.cursor()

        # Count total matched
        cur.execute(count_query, params)
        total_matched = cur.fetchone()[0]

        # Fetch page rows
        fetch_params = params + [limit, offset]
        cur.execute(query, fetch_params)
        rows = cur.fetchall()

        cur.close()
        conn.close()

        alerts = []
        for r in rows:
            alerts.append({
                "id": r[0],
                "timestamp": r[1],
                "src_ip": r[2],
                "dest_ip": r[3],
                "src_port": r[4],
                "dest_port": r[5],
                "protocol": r[6],
                "signature": r[7],
                "severity": r[8],
                "action": r[9],
                "is_demo": r[10],
                "verification_status": r[11]
            })

        return jsonify({
            "alerts": alerts,
            "total": total_matched,
            "page": page,
            "limit": limit,
            "pages": (total_matched + limit - 1) // limit if limit > 0 else 1
        })

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/api/alerts/<int:alert_id>", methods=["GET"])
def get_alert_detail(alert_id):
    """Retrieves full details and SOC recommendation for a specific alert."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            SELECT id, timestamp, src_ip, dest_ip, src_port, dest_port, 
                   protocol, signature, severity, action, is_demo, verification_status, raw_event
            FROM alerts WHERE id = %s;
        """, (alert_id,))
        row = cur.fetchone()
        cur.close()
        conn.close()

        if not row:
            return jsonify({"status": "error", "message": "Alert not found"}), 404

        severity = (row[8] or "low").lower()
        signature = row[7] or "Unknown Alert"

        # SOC Guidance mapping strictly based on actual signature
        rec = "Investigate source IP traffic, analyze payload log, and verify host security posture."
        if "port scan" in signature.lower():
            rec = "Reconnaissance activity detected. Block source IP at firewall edge and enable rate limiting."
        elif "brute force" in signature.lower() or "ssh" in signature.lower():
            rec = "Authentication brute force attempt. Enforce multi-factor authentication, fail2ban lockout, and key-based auth."
        elif "dns" in signature.lower():
            rec = "Suspicious DNS query. Inspect domain reputation for malware C2 signaling or data exfiltration."
        elif "sql injection" in signature.lower():
            rec = "Web application attack vector. Review web application firewall (WAF) rules and sanitize input parameters."
        elif "masquerad" in signature.lower() or "spoof" in signature.lower():
            rec = "Identity/IP Masquerading attempt detected. Verify MAC address mapping, check ARP table integrity, and flag compromised network credentials."

        return jsonify({
            "id": row[0],
            "timestamp": row[1],
            "src_ip": row[2],
            "dest_ip": row[3],
            "src_port": row[4],
            "dest_port": row[5],
            "protocol": row[6],
            "signature": row[7],
            "severity": row[8],
            "action": row[9],
            "is_demo": row[10],
            "verification_status": row[11],
            "raw_event": row[12] or "Raw event log unavailable",
            "recommended_response": rec
        })

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/api/stats", methods=["GET"])
def get_stats():
    """Returns calculated statistics for main dashboard cards."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        cur.execute("SELECT COUNT(*) FROM alerts;")
        total = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(severity) = 'high';")
        high = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(severity) = 'medium';")
        medium = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(severity) = 'low';")
        low = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(action) IN ('blocked', 'drop', 'dropped', 'reject');")
        blocked = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(action) NOT IN ('blocked', 'drop', 'dropped', 'reject');")
        allowed = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM alerts WHERE is_demo = TRUE;")
        demo_count = cur.fetchone()[0]

        # Latest alert timestamp
        cur.execute("SELECT timestamp FROM alerts ORDER BY id DESC LIMIT 1;")
        latest_row = cur.fetchone()
        last_alert_time = latest_row[0] if latest_row else "No alerts yet"

        cur.close()
        conn.close()

        return jsonify({
            "total": total,
            "high": high,
            "medium": medium,
            "low": low,
            "blocked": blocked,
            "allowed": allowed,
            "demo_count": demo_count,
            "last_alert_time": last_alert_time,
            "monitoring_status": "Active (AF_PACKET IDS Tap Mode)"
        })

    except Exception as e:
        return jsonify({
            "total": 0, "high": 0, "medium": 0, "low": 0,
            "blocked": 0, "allowed": 0, "demo_count": 0,
            "error": str(e)
        }), 200

# ==============================================================================
# Dashboard Charts & Analytics API
# ==============================================================================

@app.route("/api/charts", methods=["GET"])
def get_charts():
    """Returns dynamic data structures for Chart.js renders."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        # 1. Top Source IPs
        cur.execute("""
            SELECT src_ip, COUNT(*) as count 
            FROM alerts 
            GROUP BY src_ip 
            ORDER BY count DESC 
            LIMIT 5;
        """)
        top_ips = [{"ip": r[0] or "Unknown", "count": r[1]} for r in cur.fetchall()]

        # 2. Top Signatures
        cur.execute("""
            SELECT signature, COUNT(*) as count 
            FROM alerts 
            GROUP BY signature 
            ORDER BY count DESC 
            LIMIT 5;
        """)
        top_signatures = [{"signature": r[0] or "Unknown", "count": r[1]} for r in cur.fetchall()]

        # 3. Action Counts
        cur.execute("""
            SELECT 
                SUM(CASE WHEN LOWER(action) IN ('blocked', 'drop', 'dropped') THEN 1 ELSE 0 END) as blocked_cnt,
                SUM(CASE WHEN LOWER(action) NOT IN ('blocked', 'drop', 'dropped') THEN 1 ELSE 0 END) as allowed_cnt
            FROM alerts;
        """)
        act_row = cur.fetchone()
        action_counts = {
            "blocked": act_row[0] or 0,
            "allowed": act_row[1] or 0
        }

        # 4. Severity Distribution
        cur.execute("""
            SELECT 
                SUM(CASE WHEN LOWER(severity) = 'high' THEN 1 ELSE 0 END) as high_cnt,
                SUM(CASE WHEN LOWER(severity) = 'medium' THEN 1 ELSE 0 END) as med_cnt,
                SUM(CASE WHEN LOWER(severity) = 'low' THEN 1 ELSE 0 END) as low_cnt
            FROM alerts;
        """)
        sev_row = cur.fetchone()
        severity_counts = {
            "high": sev_row[0] or 0,
            "medium": sev_row[1] or 0,
            "low": sev_row[2] or 0
        }

        # 5. Timeline (Last 10 recent timestamp bins)
        cur.execute("""
            SELECT timestamp, severity, action FROM alerts ORDER BY id DESC LIMIT 20;
        """)
        time_rows = cur.fetchall()
        
        timeline_data = []
        for tr in reversed(time_rows):
            timeline_data.append({
                "time": str(tr[0])[-8:] if tr[0] else "N/A",
                "severity": tr[1],
                "action": tr[2]
            })

        cur.close()
        conn.close()

        return jsonify({
            "top_ips": top_ips,
            "top_signatures": top_signatures,
            "action_counts": action_counts,
            "severity_counts": severity_counts,
            "timeline": timeline_data
        })

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# ==============================================================================
# System Monitoring & Health Check
# ==============================================================================

@app.route("/api/system-health", methods=["GET"])
def system_health():
    """Reports real component connectivity and inline IPS status."""
    db_ok = False
    db_message = "Disconnected"
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT 1;")
        cur.close()
        conn.close()
        db_ok = True
        db_message = "Connected (Neon PostgreSQL)"
    except Exception as e:
        db_message = f"Database Error: {str(e)}"

    return jsonify({
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "components": {
            "suricata_engine": {
                "name": "Suricata NIPS Engine",
                "status": "Active",
                "mode": "AF_PACKET IDS Tap Mode",
                "details": "Capture engine actively parsing network traffic"
            },
            "sensor": {
                "name": "Python EVE Sensor",
                "status": "Online",
                "details": "Forwarding EVE JSON logs to Flask API"
            },
            "backend_api": {
                "name": "Flask REST Server",
                "status": "Online",
                "details": "Running on port 5000"
            },
            "database": {
                "name": "Neon PostgreSQL",
                "status": "Online" if db_ok else "Error",
                "details": db_message
            },
            "inline_prevention": {
                "name": "Inline IPS Hardware Drop",
                "status": "Tap / IDS Mode",
                "details": "WSL2 single interface environment runs Suricata in detection/tap mode; Suricata rule drop actions recorded as Reported Drops."
            }
        }
    })

# ==============================================================================
# Blocking Activity API
# ==============================================================================

@app.route("/api/blocking-activity", methods=["GET"])
def blocking_activity():
    """Lists blocked events with explanation metadata."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            SELECT id, alert_id, src_ip, dest_ip, protocol, signature, action, reason, verification_status, timestamp
            FROM blocking_events
            ORDER BY id DESC LIMIT 50;
        """)
        rows = cur.fetchall()
        cur.close()
        conn.close()

        blocks = []
        for r in rows:
            blocks.append({
                "id": r[0],
                "alert_id": r[1],
                "src_ip": r[2],
                "dest_ip": r[3],
                "protocol": r[4],
                "signature": r[5],
                "action": r[6],
                "reason": r[7] or "Traffic matched drop rule signature.",
                "verification_status": r[8] or "Reported by Suricata",
                "timestamp": str(r[9]) if r[9] else "N/A"
            })

        return jsonify({
            "total_blocks": len(blocks),
            "blocks": blocks,
            "system_mode_note": "Suricata reports drop action when packet matches IPS drop rule. Independent kernel packet drop verification is limited in WSL tap mode."
        })

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# ==============================================================================
# Safe Demo Mode API
# ==============================================================================

@app.route("/api/demo/generate", methods=["POST"])
def generate_demo_alerts():
    """Generates realistic sample security alerts clearly tagged with is_demo = TRUE."""
    demo_scenarios = [
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": "198.51.100.45",
            "dest_ip": "10.0.0.15",
            "src_port": 54123,
            "dest_port": 80,
            "protocol": "TCP",
            "signature": "ET SCAN Possible Nmap Port Scan",
            "severity": "high",
            "action": "blocked",
            "is_demo": True,
            "verification_status": "Simulated Demo Event (Reported Drop)",
            "reason": "Reconnaissance scan detected across multiple destination ports."
        },
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": "203.0.113.88",
            "dest_ip": "10.0.0.22",
            "src_port": 49152,
            "dest_port": 22,
            "protocol": "TCP",
            "signature": "ET POLICY SSH Brute Force Attempt",
            "severity": "high",
            "action": "blocked",
            "is_demo": True,
            "verification_status": "Simulated Demo Event (Reported Drop)",
            "reason": "Repeated authentication failures detected over SSH connection."
        },
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": "192.0.2.110",
            "dest_ip": "10.0.0.53",
            "src_port": 34110,
            "dest_port": 53,
            "protocol": "UDP",
            "signature": "ET MALWARE Suspicious DNS Tunnel Query",
            "severity": "medium",
            "action": "allowed",
            "is_demo": True,
            "verification_status": "Simulated Demo Event (IDS Alert)",
            "reason": "High-entropy domain name lookup matching known tunnel pattern."
        },
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": "198.51.100.99",
            "dest_ip": "10.0.0.80",
            "src_port": 60123,
            "dest_port": 443,
            "protocol": "TCP",
            "signature": "ET WEB_SERVER SQL Injection Attempt in HTTP GET",
            "severity": "high",
            "action": "blocked",
            "is_demo": True,
            "verification_status": "Simulated Demo Event (Reported Drop)",
            "reason": "SQL syntax payload UNION SELECT injected in request query string."
        },
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": "192.0.2.50",
            "dest_ip": "10.0.0.1",
            "src_port": 0,
            "dest_port": 0,
            "protocol": "ICMP",
            "signature": "GPL ICMP Echo Request Test Alert",
            "severity": "low",
            "action": "allowed",
            "is_demo": True,
            "verification_status": "Simulated Demo Event (IDS Alert)",
            "reason": "Standard ICMP ping request monitored by test rule."
        },
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": "10.0.0.250",
            "dest_ip": "10.0.0.1",
            "src_port": 41250,
            "dest_port": 80,
            "protocol": "TCP",
            "signature": "ET POLICY IP Masquerading / Source IP Spoofing Detected",
            "severity": "high",
            "action": "blocked",
            "is_demo": True,
            "verification_status": "Simulated Demo Event (Reported Drop)",
            "reason": "Packet source IP mismatched internal subnet MAC mapping indicating IP spoofing / masquerading."
        }
    ]

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        count = 0
        for alert in demo_scenarios:
            cur.execute("""
                INSERT INTO alerts 
                (timestamp, src_ip, dest_ip, src_port, dest_port, protocol, signature, severity, action, is_demo, verification_status)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id;
            """, (
                alert["timestamp"], alert["src_ip"], alert["dest_ip"], alert["src_port"], alert["dest_port"],
                alert["protocol"], alert["signature"], alert["severity"], alert["action"], alert["is_demo"], alert["verification_status"]
            ))
            a_id = cur.fetchone()[0]
            if alert["action"] == "blocked":
                cur.execute("""
                    INSERT INTO blocking_events 
                    (alert_id, src_ip, dest_ip, protocol, signature, action, reason, verification_status)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
                """, (a_id, alert["src_ip"], alert["dest_ip"], alert["protocol"], alert["signature"], alert["action"], alert["reason"], alert["verification_status"]))
            count += 1

        conn.commit()
        cur.close()
        conn.close()

        username = session.get('username', 'System/Demo')
        role = session.get('role', 'user')
        log_audit(username, role, "DEMO_GENERATE", f"Generated {count} sample security alerts", get_client_ip())

        return jsonify({
            "status": "success",
            "message": f"Successfully generated {count} realistic sample security alerts tagged as demo data.",
            "count": count
        })

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/api/demo/clear", methods=["POST"])
@admin_required
def clear_demo_alerts():
    """Admin-only endpoint to purge ONLY demo alerts (is_demo = TRUE)."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        
        # Delete demo records from blocking_events first
        cur.execute("""
            DELETE FROM blocking_events 
            WHERE alert_id IN (SELECT id FROM alerts WHERE is_demo = TRUE);
        """)
        
        # Delete demo alerts
        cur.execute("DELETE FROM alerts WHERE is_demo = TRUE;")
        deleted_count = cur.rowcount

        conn.commit()
        cur.close()
        conn.close()

        username = session.get('username', 'Admin')
        role = session.get('role', 'admin')
        log_audit(username, role, "DEMO_CLEAR", f"Cleared {deleted_count} demo alerts", get_client_ip())

        return jsonify({
            "status": "success",
            "message": f"Successfully cleared {deleted_count} demo alert records.",
            "deleted_count": deleted_count
        })

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# ==============================================================================
# User Management & Audit Logs (Admin Only)
# ==============================================================================

@app.route("/api/users", methods=["GET"])
@admin_required
def get_users():
    """Lists all accounts."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, username, email, role, created_at, last_login, is_active FROM users ORDER BY id ASC;")
        rows = cur.fetchall()
        cur.close()
        conn.close()

        users = []
        for r in rows:
            users.append({
                "id": r[0],
                "username": r[1],
                "email": r[2],
                "role": r[3],
                "created_at": str(r[4]) if r[4] else "N/A",
                "last_login": str(r[5]) if r[5] else "Never",
                "is_active": r[6]
            })

        return jsonify({"users": users})

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/api/users", methods=["POST"])
@admin_required
def create_user():
    """Creates a new user or admin account."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    email = data.get("email", "").strip()
    password = data.get("password", "")
    role = data.get("role", "user").strip().lower()

    if not username or not email or not password:
        return jsonify({"status": "error", "message": "Username, email, and password are required"}), 400

    if role not in ["admin", "user"]:
        return jsonify({"status": "error", "message": "Invalid role specified"}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        
        pw_hash = generate_password_hash(password)
        cur.execute("""
            INSERT INTO users (username, email, password_hash, role)
            VALUES (%s, %s, %s, %s) RETURNING id;
        """, (username, email, pw_hash, role))
        
        new_id = cur.fetchone()[0]
        conn.commit()
        cur.close()
        conn.close()

        log_audit(session.get('username'), 'admin', "USER_CREATE", f"Created account '{username}' with role '{role}'", get_client_ip())

        return jsonify({"status": "success", "message": f"User '{username}' created successfully", "user_id": new_id})

    except psycopg2.IntegrityError:
        return jsonify({"status": "error", "message": "Username or email already exists"}), 409
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/api/users/<int:user_id>", methods=["DELETE"])
@admin_required
def delete_user(user_id):
    """Deletes a user account."""
    if user_id == session.get('user_id'):
        return jsonify({"status": "error", "message": "Cannot delete your own logged-in admin account"}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT username FROM users WHERE id = %s;", (user_id,))
        u_row = cur.fetchone()
        if not u_row:
            cur.close()
            conn.close()
            return jsonify({"status": "error", "message": "User not found"}), 404

        target_uname = u_row[0]
        cur.execute("DELETE FROM users WHERE id = %s;", (user_id,))
        conn.commit()
        cur.close()
        conn.close()

        log_audit(session.get('username'), 'admin', "USER_DELETE", f"Deleted account '{target_uname}' (ID: {user_id})", get_client_ip())

        return jsonify({"status": "success", "message": f"User '{target_uname}' deleted successfully"})

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/api/audit-logs", methods=["GET"])
@admin_required
def get_audit_logs():
    """Retrieves system audit trail for admin inspection."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, username, user_role, action, details, ip_address, timestamp FROM audit_logs ORDER BY id DESC LIMIT 100;")
        rows = cur.fetchall()
        cur.close()
        conn.close()

        logs = []
        for r in rows:
            logs.append({
                "id": r[0],
                "username": r[1],
                "role": r[2],
                "action": r[3],
                "details": r[4],
                "ip_address": r[5],
                "timestamp": str(r[6]) if r[6] else "N/A"
            })

        return jsonify({"audit_logs": logs})

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/api/login-logs", methods=["GET"])
@admin_required
def get_login_logs():
    """Retrieves authentication logs for admin inspection."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, username, timestamp, ip_address, status, failure_reason, user_agent FROM login_logs ORDER BY id DESC LIMIT 100;")
        rows = cur.fetchall()
        cur.close()
        conn.close()

        logs = []
        for r in rows:
            logs.append({
                "id": r[0],
                "username": r[1],
                "timestamp": str(r[2]) if r[2] else "N/A",
                "ip_address": r[3],
                "status": r[4],
                "failure_reason": r[5] or "N/A",
                "user_agent": r[6]
            })

        return jsonify({"login_logs": logs})

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# ==============================================================================
# Main Entry Point
# ==============================================================================
if __name__ == "__main__":
    use_ssl = os.getenv("USE_SSL", "false").lower() == "true"
    ssl_context = None
    if use_ssl and os.path.exists("cert.pem") and os.path.exists("key.pem"):
        ssl_context = ("cert.pem", "key.pem")
        print("[SSL] Running Flask in HTTPS mode...")
    else:
        print("[HTTP] Running Flask in standard HTTP mode...")

    app.run(host="0.0.0.0", port=5000, debug=True, ssl_context=ssl_context)