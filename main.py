import sqlite3
import time
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import urlparse

import joblib
import pandas as pd
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, field_validator
from model import extract_features

app = FastAPI(title="Cloud-Based Phishing Detection API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

model = joblib.load("phishing_model.joblib")
DB_PATH = "security_audit.db"

# Simple in-memory rate limit: max 30 requests per 60 seconds per IP
RATE_LIMIT_MAX = 30
RATE_LIMIT_WINDOW = 60
request_timestamps: dict[str, list[float]] = defaultdict(list)


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            role TEXT NOT NULL,
            target_url TEXT NOT NULL,
            threat_probability REAL NOT NULL,
            is_phishing INTEGER NOT NULL,
            entropy REAL NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def write_audit(client_ip: str, role: str, action: str, status: str):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO audit_events (timestamp, client_ip, role, action, status) VALUES (?, ?, ?, ?, ?)",
        (datetime.now(timezone.utc).isoformat(), client_ip, role, action, status),
    )
    conn.commit()
    conn.close()


init_db()


class URLRequest(BaseModel):
    url: str

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or len(cleaned) > 2048:
            raise ValueError("URL must be non-empty and under 2048 characters.")
        if not cleaned.startswith(("http://", "https://")):
            cleaned = "http://" + cleaned
        parsed = urlparse(cleaned)
        if not parsed.netloc:
            raise ValueError("Invalid URL structure.")
        return cleaned


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    recent = [t for t in request_timestamps[client_ip] if now - t < RATE_LIMIT_WINDOW]
    if len(recent) >= RATE_LIMIT_MAX:
        write_audit(client_ip, "unknown", request.url.path, "RATE_LIMITED")
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again shortly.")
    recent.append(now)
    request_timestamps[client_ip] = recent
    return await call_next(request)


@app.get("/")
def serve_dashboard():
    return FileResponse("index.html")


@app.post("/predict")
def predict_url(
    payload: URLRequest,
    request: Request,
    x_role: str = Header(default="analyst"),
):
    role = x_role.lower().strip()
    if role not in {"analyst", "admin"}:
        raise HTTPException(status_code=403, detail="Invalid role. Use 'analyst' or 'admin'.")

    client_ip = request.client.host if request.client else "unknown"
    features = extract_features(payload.url)
    X_input = pd.DataFrame([features])
    prob_phishing = float(model.predict_proba(X_input)[0][1]) * 100.0
    is_phishing = prob_phishing >= 50.0

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO scan_logs (timestamp, role, target_url, threat_probability, is_phishing, entropy)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            datetime.now(timezone.utc).isoformat(),
            role,
            payload.url,
            round(prob_phishing, 2),
            int(is_phishing),
            features["entropy"],
        ),
    )
    conn.commit()
    conn.close()
    write_audit(client_ip, role, "URL_SCAN", "SUCCESS")

    return {
        "target_url": payload.url,
        "is_phishing": is_phishing,
        "threat_probability": round(prob_phishing, 2),
        "role": role,
        "lexical_telemetry": {
            "entropy_score": features["entropy"],
            "url_length": features["url_length"],
            "has_ip_address": bool(features["has_ip"]),
            "special_characters_count": (
                features["count_at"] + features["count_hyphens"] + features["count_dots"]
            ),
        },
    }


@app.get("/logs")
def get_logs(x_role: str = Header(default="analyst")):
    role = x_role.lower().strip()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    scans = cur.execute(
        "SELECT id, timestamp, role, target_url, threat_probability, is_phishing, entropy FROM scan_logs ORDER BY id DESC LIMIT 20"
    ).fetchall()
    audits = (
        cur.execute(
            "SELECT id, timestamp, client_ip, role, action, status FROM audit_events ORDER BY id DESC LIMIT 20"
        ).fetchall()
        if role == "admin"
        else []
    )
    conn.close()
    return {"scans": scans, "audit_events": audits}