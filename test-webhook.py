#!/usr/bin/env python3
import requests
import json
import hashlib
import hmac
import sys

WEBHOOK_URL = "http://localhost:8080/webhook"
SECRET = ""

payload = {
    "ref": "refs/heads/main",
    "repository": {
        "name": "test-repo"
    },
    "head_commit": {
        "id": "abc123",
        "message": "Test commit",
        "timestamp": "2024-01-15T10:00:00Z",
        "added": [],
        "modified": ["src/main.py", "requirements.txt"]
    },
    "commits": [
        {
            "id": "abc123",
            "added": [],
            "modified": ["src/main.py", "requirements.txt"],
            "removed": []
        }
    ]
}

headers = {
    "X-GitHub-Event": "push",
    "Content-Type": "application/json"
}

if SECRET:
    signature = hmac.new(
        SECRET.encode(),
        json.dumps(payload).encode(),
        hashlib.sha256
    ).hexdigest()
    headers["X-Hub-Signature-256"] = f"sha256={signature}"

try:
    response = requests.post(WEBHOOK_URL, json=payload, headers=headers)
    print(f"Status: {response.status_code}")
    print(f"Response: {response.text}")
except Exception as e:
    print(f"Error: {e}")
