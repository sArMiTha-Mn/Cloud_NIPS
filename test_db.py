from database import get_db_connection

try:
    connection = get_db_connection()
    print("[OK] Successfully connected to Neon PostgreSQL!")
    connection.close()
except Exception as e:
    print("[ERROR] Connection failed:", e)
