import os
import psycopg2
from dotenv import load_dotenv

load_dotenv()

connection = psycopg2.connect(os.getenv("DATABASE_URL"))
cursor = connection.cursor()

alerts = [
    (
        "2026-09-10 10:35:00",
        "192.0.2.15",
        "198.51.100.10",
        4567,
        80,
        "TCP",
        "Possible Port Scan Detected",
        "high",
        "blocked"
    ),
    (
        "2026-09-10 10:36:00",
        "192.0.2.20",
        "198.51.100.15",
        5234,
        443,
        "TCP",
        "Suspicious Network Activity",
        "medium",
        "allowed"
    ),
    (
        "2026-09-10 10:37:00",
        "192.0.2.25",
        "198.51.100.20",
        3456,
        53,
        "UDP",
        "Unusual DNS Request",
        "low",
        "allowed"
    ),
    (
        "2026-09-10 10:38:00",
        "192.0.2.30",
        "198.51.100.25",
        6000,
        22,
        "TCP",
        "Brute Force Attempt",
        "high",
        "blocked"
    )
]

for alert in alerts:

    cursor.execute("""
    INSERT INTO alerts
    (timestamp, src_ip, dest_ip, src_port, dest_port,
     protocol, signature, severity, action)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
    """, alert)

connection.commit()

cursor.close()
connection.close()

print("✅ 4 test alerts added successfully!")