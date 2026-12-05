import requests
import json

BASE_URL = "http://127.0.0.1:5000"

def test_endpoints():
    print("--- 1. Testing /api/stats ---")
    r = requests.get(f"{BASE_URL}/api/stats")
    print("Stats Response:", r.status_code, r.json())
    assert r.status_code == 200

    print("\n--- 2. Testing /api/alerts ---")
    r = requests.get(f"{BASE_URL}/api/alerts?limit=5")
    print("Alerts Count:", len(r.json().get("alerts", [])))
    assert r.status_code == 200

    print("\n--- 3. Testing /api/demo/generate ---")
    r = requests.post(f"{BASE_URL}/api/demo/generate")
    print("Demo Generate Response:", r.status_code, r.json())
    assert r.status_code == 200

    print("\n--- 4. Testing /api/auth/login (Admin) ---")
    session = requests.Session()
    r = session.post(f"{BASE_URL}/api/auth/login", json={"username": "admin", "password": "admin123"})
    print("Login Response:", r.status_code, r.json())
    assert r.status_code == 200

    print("\n--- 5. Testing authenticated /api/users ---")
    r = session.get(f"{BASE_URL}/api/users")
    print("Users Response:", r.status_code, r.json())
    assert r.status_code == 200

    print("\n--- 6. Testing /api/system-health ---")
    r = requests.get(f"{BASE_URL}/api/system-health")
    print("System Health Response:", r.status_code, r.json())
    assert r.status_code == 200

    print("\n✅ ALL API ENDPOINT TESTS PASSED SUCCESSFULLY!")

if __name__ == "__main__":
    test_endpoints()
