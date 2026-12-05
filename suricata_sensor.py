#!/usr/bin/env python3
"""
Suricata EVE JSON Sensor for Cloud-Based NIPS
Reads Suricata eve.json events and forwards alerts to Flask Backend.
"""

import json
import os
import sys
import time
import requests
from collections import deque

LOG_FILE = os.getenv("EVE_JSON_PATH", "/var/log/suricata/eve.json")
FLASK_URL = os.getenv("FLASK_URL", "http://127.0.0.1:5000/api/alert")

# Deduplication buffer (keep last 500 event signatures to prevent duplicate rapid events)
RECENT_EVENTS = deque(maxlen=500)

def convert_severity(val):
    if val == 1:
        return "high"
    elif val == 2:
        return "medium"
    elif val == 3:
        return "low"
    elif isinstance(val, str):
        v = val.lower()
        if v in ["high", "medium", "low"]:
            return v
    return "low"

def compute_event_key(data, alert):
    return f"{data.get('timestamp')}_{data.get('src_ip')}_{data.get('dest_ip')}_{alert.get('signature')}"

def start_sensor():
    print("========================================")
    print("🚀 SURICATA NIPS SENSOR STARTED")
    print("========================================")
    print(f"Log File Path: {LOG_FILE}")
    print(f"Target Flask API: {FLASK_URL}")
    print("Monitoring EVE JSON for threat events...")
    print("----------------------------------------")

    if not os.path.exists(LOG_FILE):
        print(f"❌ Error: EVE JSON log file not found at '{LOG_FILE}'.")
        print("Please check Suricata installation and path.")
        sys.exit(1)

    try:
        with open(LOG_FILE, "r") as file:
            # Move to end of file to monitor new events
            file.seek(0, 2)

            while True:
                line = file.readline()
                if not line:
                    time.sleep(0.5)
                    continue

                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue

                # Process only alert events
                if data.get("event_type") != "alert":
                    continue

                alert = data.get("alert", {})
                event_key = compute_event_key(data, alert)

                # Deduplication check
                if event_key in RECENT_EVENTS:
                    continue
                RECENT_EVENTS.append(event_key)

                severity = convert_severity(alert.get("severity"))
                raw_action = alert.get("action", "allowed").lower()

                # Map action
                if raw_action in ["drop", "dropped", "blocked", "reject"]:
                    action = "blocked"
                    verification_status = "Reported by Suricata (IPS Action: Drop)"
                else:
                    action = "allowed"
                    verification_status = "Reported by Suricata (IDS Action: Alert)"

                alert_payload = {
                    "timestamp": data.get("timestamp"),
                    "src_ip": data.get("src_ip", "0.0.0.0"),
                    "dest_ip": data.get("dest_ip", "0.0.0.0"),
                    "src_port": data.get("src_port", 0),
                    "dest_port": data.get("dest_port", 0),
                    "protocol": data.get("proto", "IP").upper(),
                    "signature": alert.get("signature", "Unknown Security Alert"),
                    "severity": severity,
                    "action": action,
                    "verification_status": verification_status,
                    "raw_event": json.dumps(data)
                }

                print(f"\n🚨 ALERT DETECTED [{severity.upper()}] - {alert_payload['signature']}")
                print(f"   Flow: {alert_payload['src_ip']}:{alert_payload['src_port']} -> {alert_payload['dest_ip']}:{alert_payload['dest_port']} ({alert_payload['protocol']})")
                print(f"   Action: {action.upper()} | Status: {verification_status}")

                # Forward alert to Flask API with retry logic
                try:
                    res = requests.post(FLASK_URL, json=alert_payload, timeout=3, verify=False)
                    if res.status_code == 200:
                        print("   ✅ Forwarded successfully to Flask backend.")
                    else:
                        print(f"   ⚠️ Flask API returned status code {res.status_code}: {res.text}")
                except requests.RequestException as err:
                    print(f"   ❌ Network error forwarding alert to Flask: {err}")

    except PermissionError:
        print("❌ Permission denied reading eve.json. Run script with sudo / admin privileges.")
    except Exception as e:
        print(f"❌ Unexpected sensor error: {e}")

if __name__ == "__main__":
    start_sensor()
