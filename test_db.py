import os
import psycopg2
from dotenv import load_dotenv

load_dotenv()

database_url = os.getenv("DATABASE_URL")

try:
    connection = psycopg2.connect(database_url)
    print("✅ Successfully connected to Neon PostgreSQL!")
    connection.close()
except Exception as e:
    print("❌ Connection failed")
    print(e)