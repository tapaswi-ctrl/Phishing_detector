# Cloud-Based Intelligent Phishing Detection & Cybersecurity Awareness System

A cloud-ready web application that detects phishing URLs in real time using Machine Learning, lexical telemetry, and layered cybersecurity controls.

---

## System Architecture (3-Tier Cloud Design)

```text
+-----------------------------------------------------------------+
|                       1. CLIENT LAYER                           |
|   Threat Intelligence Dashboard (index.html - HTML/CSS/JS)      |
+-----------------------------------------------------------------+
                                 | HTTPS (REST API / JSON)
                                 v
+-----------------------------------------------------------------+
|                 2. CLOUD APPLICATION / API TIER                 |
|  +-----------------------------------------------------------+  |
|  | Reverse Proxy / Cloud Load Balancer (HTTPS & Rate Limit)  |  |
|  +-----------------------------------------------------------+  |
|  | FastAPI Backend (main.py - Dockerized Python 3.13)        |  |
|  |   - Input Validation (Pydantic) & Rate Limiting           |  |
|  |   - Role-Based Access Control (analyst / admin)           |  |
|  |   - Lexical Feature Extractor (model.py)                  |  |
|  |   - ML Inference Engine (phishing_model.joblib)           |  |
|  +-----------------------------------------------------------+  |
+-----------------------------------------------------------------+
                                 |
         +-----------------------+-----------------------+
         | Scan & Audit Logs                             | Model Artifact
         v                                               v
+---------------------------------+             +-----------------+
|        3. DATA LAYER            |             | STORAGE LAYER   |
|  +---------------------------+  |             |  +-----------+  |
|  | SQLite (Local Dev)        |  |             |  | S3 / Blob |  |
|  | PostgreSQL / MySQL (Cloud)|  |             |  | (Model    |  |
|  |   - scan_logs             |  |             |  |  .joblib) |  |
|  |   - audit_events          |  |             |  +-----------+  |
|  +---------------------------+  |             +-----------------+
+---------------------------------+
```

### Architecture Breakdown
1. **Client Layer (`index.html`):** Dark-mode Threat Intelligence Dashboard that submits URLs to `/predict` and displays threat probability scores, lexical telemetry (Shannon entropy, URL length, special character counts), and live scan history.
2. **Application & API Tier (`main.py`, `model.py`, `Dockerfile`):**
   - **FastAPI Backend:** Exposes `/predict` for real-time URL classification and `/logs` for scan and audit history, with interactive Swagger docs at `/docs`.
   - **ML Inference Engine:** Extracts 11 lexical features (including Shannon entropy and raw IP detection) without scraping live sites, then scores URLs using a serialized `scikit-learn` Random Forest model (`phishing_model.joblib`).
3. **Data & Storage Layer (`security_audit.db`):** Stores persistent scan history (`scan_logs`) and security audit trails (`audit_events`). Uses SQLite locally for rapid development and swaps cleanly to managed **PostgreSQL** or **MySQL** in cloud production, with model artifacts hosted in cloud object storage (e.g., AWS S3).

---

## Cybersecurity Controls
- **Strict Input Validation:** Pydantic validates URL format, scheme, and length before inference.
- **Rate Limiting:** Per-IP request throttling (30 requests/minute) returning `429 Too Many Requests` to mitigate abuse and brute-force scanning.
- **Role-Based Access Control (RBAC):** Enforces `x-role` access levels (`analyst` for scanning and scan history; `admin` for full security audit logs).
- **Audit Logging:** Records client IP, timestamp, role, action, and status for every scan and rate-limit event.
- **Transport Security:** Designed for HTTPS/TLS termination via cloud load balancer or Nginx reverse proxy.

---

## Tech Stack
| Layer | Technology |
| :--- | :--- |
| **Language** | Python 3.13 |
| **Machine Learning** | scikit-learn, Pandas, NumPy, Joblib |
| **Backend API** | FastAPI, Uvicorn |
| **Frontend** | HTML5, CSS3, JavaScript |
| **Database** | SQLite (Local) / PostgreSQL or MySQL (Cloud) |
| **Cloud & DevOps** | Docker (AWS App Runner / ECS, Azure App Service, GCP Cloud Run) |

---

## Project Structure
```text
Phishing_detector/
├── model.py                # Lexical feature extraction & Shannon entropy
├── train_model.py          # Random Forest training & evaluation script
├── phishing_model.joblib   # Serialized ML model
├── main.py                 # FastAPI app, security middleware & DB logging
├── index.html              # Threat Intelligence Dashboard UI
├── security_audit.db       # SQLite database (scan_logs & audit_events)
├── requirements.txt        # Python dependencies
├── Dockerfile              # Container build configuration
└── README.md               # Project documentation
```

---

## API Endpoints
- `GET /` — Serves the Threat Intelligence Dashboard (`index.html`).
- `POST /predict` — Accepts `{"url": "<target_url>"}` with header `x-role: analyst | admin`, returns threat probability, phishing status, and lexical telemetry.
- `GET /logs` — Returns recent scan history (`analyst` & `admin`) and security audit events (`admin` only).
- `GET /docs` — Interactive Swagger UI documentation.

---

## Quick Start (Local)
1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
2. **Train the model:**
   ```bash
   python train_model.py
   ```
3. **Start the server:**
   ```bash
   uvicorn main:app --reload
   ```
4. **Open in browser:**
   - **Dashboard:** `http://127.0.0.1:8000`
   - **API Documentation:** `http://127.0.0.1:8000/docs`

---

## Cloud Deployment (Docker)
Build and run the containerized service locally or push to AWS, Azure, or GCP:
```bash
docker build -t phishing-detector .
docker run -p 8000:8000 phishing-detector
```