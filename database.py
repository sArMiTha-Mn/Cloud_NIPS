import os
import socket
import struct
from urllib.parse import urlparse
import psycopg2
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
_CACHED_HOSTADDR = None


def _resolve_a_record(hostname, dns_server="8.8.8.8", timeout=3.0):
    """Resolve an IPv4 A record directly via a public DNS server when system DNS fails."""
    tx_id = 0x1A2B
    header = struct.pack(">HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in hostname.strip(".").split(".")
    ) + b"\x00"
    packet = header + qname + struct.pack(">HH", 1, 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (dns_server, 53))
        resp, _ = sock.recvfrom(1024)
    finally:
        sock.close()

    if len(resp) < 12:
        return None

    _, flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", resp[:12])
    if (flags & 0x000F) != 0 or ancount == 0:
        return None

    offset = 12
    for _ in range(qdcount):
        while offset < len(resp):
            length = resp[offset]
            if length == 0:
                offset += 1
                break
            if (length & 0xC0) == 0xC0:
                offset += 2
                break
            offset += 1 + length
        offset += 4

    for _ in range(ancount):
        if offset >= len(resp):
            break
        if (resp[offset] & 0xC0) == 0xC0:
            offset += 2
        else:
            while offset < len(resp) and resp[offset] != 0:
                offset += 1 + resp[offset]
            offset += 1
        if offset + 10 > len(resp):
            break
        rtype, rclass, _, rdlength = struct.unpack(">HHIH", resp[offset:offset + 10])
        offset += 10
        if rtype == 1 and rclass == 1 and rdlength == 4 and offset + 4 <= len(resp):
            return socket.inet_ntoa(resp[offset:offset + 4])
        offset += rdlength
    return None


def _get_fallback_hostaddr():
    """Return cached or freshly resolved IPv4 address for DATABASE_URL host."""
    global _CACHED_HOSTADDR
    if _CACHED_HOSTADDR:
        return _CACHED_HOSTADDR
    hostname = urlparse(DATABASE_URL or "").hostname
    if not hostname:
        return None
    for dns in ("8.8.8.8", "1.1.1.1"):
        try:
            ip = _resolve_a_record(hostname, dns_server=dns)
            if ip:
                _CACHED_HOSTADDR = ip
                return ip
        except OSError:
            continue
    return None


def get_db_connection():
    """Returns a new database connection, falling back to public DNS if system DNS refuses query."""
    global _CACHED_HOSTADDR
    if _CACHED_HOSTADDR:
        try:
            return psycopg2.connect(DATABASE_URL, hostaddr=_CACHED_HOSTADDR)
        except psycopg2.OperationalError:
            _CACHED_HOSTADDR = None

    try:
        return psycopg2.connect(DATABASE_URL)
    except psycopg2.OperationalError as err:
        err_msg = str(err).lower()
        if "could not translate host name" in err_msg or "name or service not known" in err_msg:
            hostaddr = _get_fallback_hostaddr()
            if hostaddr:
                return psycopg2.connect(DATABASE_URL, hostaddr=hostaddr)
        raise

def init_db():
    """Initializes all required tables and default admin account in Neon PostgreSQL."""
    connection = get_db_connection()
    cursor = connection.cursor()

    # 1. Main Alerts Table (Preserving existing schema & adding metadata columns)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id SERIAL PRIMARY KEY,
            timestamp TEXT,
            src_ip TEXT,
            dest_ip TEXT,
            src_port INTEGER,
            dest_port INTEGER,
            protocol TEXT,
            signature TEXT,
            severity TEXT,
            action TEXT,
            is_demo BOOLEAN DEFAULT FALSE,
            verification_status TEXT DEFAULT 'Reported by Suricata',
            raw_event TEXT
        );
    """)

    # Ensure missing columns exist in existing database without altering data
    cursor.execute("""
        DO $$ 
        BEGIN 
            IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='alerts' AND column_name='is_demo') THEN
                ALTER TABLE alerts ADD COLUMN is_demo BOOLEAN DEFAULT FALSE;
            END IF;
            IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='alerts' AND column_name='verification_status') THEN
                ALTER TABLE alerts ADD COLUMN verification_status TEXT DEFAULT 'Reported by Suricata';
            END IF;
            IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='alerts' AND column_name='raw_event') THEN
                ALTER TABLE alerts ADD COLUMN raw_event TEXT;
            END IF;
        END $$;
    """)

    # 2. Users Table (Role-based access control)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username VARCHAR(50) UNIQUE NOT NULL,
            email VARCHAR(100) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(20) NOT NULL DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            is_active BOOLEAN DEFAULT TRUE
        );
    """)

    # 3. Login Logs Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id SERIAL PRIMARY KEY,
            username VARCHAR(50) NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address VARCHAR(45),
            status VARCHAR(20) NOT NULL,
            failure_reason TEXT,
            user_agent TEXT
        );
    """)

    # 4. Audit Logs Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id SERIAL PRIMARY KEY,
            username VARCHAR(50) NOT NULL,
            user_role VARCHAR(20) NOT NULL,
            action VARCHAR(100) NOT NULL,
            details TEXT,
            ip_address VARCHAR(45),
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # 5. Blocking Events Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS blocking_events (
            id SERIAL PRIMARY KEY,
            alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
            src_ip VARCHAR(45),
            dest_ip VARCHAR(45),
            protocol VARCHAR(20),
            signature TEXT,
            action VARCHAR(20),
            reason TEXT,
            verification_status VARCHAR(100),
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # 6. System Status Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS system_status (
            id SERIAL PRIMARY KEY,
            component_name VARCHAR(50) UNIQUE NOT NULL,
            status VARCHAR(20) NOT NULL,
            last_check TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            details TEXT
        );
    """)

    # Seed Default Accounts (Admin & Analyst) if missing
    cursor.execute("SELECT COUNT(*) FROM users WHERE role = 'admin';")
    admin_count = cursor.fetchone()[0]

    if admin_count == 0:
        admin_username = os.getenv("ADMIN_USERNAME", "admin")
        admin_email = os.getenv("ADMIN_EMAIL", "admin@nips.local")
        admin_password = os.getenv("ADMIN_PASSWORD", "admin123")
        hashed_password = generate_password_hash(admin_password)

        cursor.execute("""
            INSERT INTO users (username, email, password_hash, role)
            VALUES (%s, %s, %s, 'admin');
        """, (admin_username, admin_email, hashed_password))
        print(f"Created default admin account: {admin_username}")

    cursor.execute("SELECT COUNT(*) FROM users WHERE username = 'analyst';")
    analyst_count = cursor.fetchone()[0]

    if analyst_count == 0:
        analyst_username = "analyst"
        analyst_email = "analyst@nips.local"
        analyst_password = "analyst123"
        hashed_analyst_pw = generate_password_hash(analyst_password)

        cursor.execute("""
            INSERT INTO users (username, email, password_hash, role)
            VALUES (%s, %s, %s, 'user');
        """, (analyst_username, analyst_email, hashed_analyst_pw))
        print(f"Created default analyst account: {analyst_username}")

    connection.commit()
    cursor.close()
    connection.close()
    print("Database schema initialized and migration complete!")

if __name__ == "__main__":
    init_db()