# FindIt.AI — AI Powered Lost & Found and Ownership Verification Platform

FindIt.AI is an AI-powered platform that helps people recover lost belongings by matching lost and found reports using images, descriptions, timestamps, and locations, while verifying ownership, detecting suspicious claims, notifying users, and coordinating safe item recovery.

> **Current Milestone:** Stage 1 — Project Foundation and Architecture

---

## Architecture Overview

- **Frontend (`frontend/`)**: Multi-page HTML5, CSS3, and Vanilla JavaScript interface wired to communicate with the FastAPI backend API (`/api/v1`).
- **Backend (`backend/`)**: FastAPI application providing configuration management, structured error handling, Firebase integration scaffolding, security utilities, and REST routes.
- **AI Agents (`ai_agents/`)**: Modular agent interfaces for image analysis, lost/found matching, ownership verification, fraud detection, notifications, and recovery coordination.
- **Workflows (`workflows/`)**: Automation definitions for n8n webhook pipelines.
- **Tests (`tests/`)**: Pytest suite validating configuration, error handling, and health-check endpoints.

---

## Folder Structure

```text
FindIt.AI/
├── frontend/                  # HTML5, CSS3, Vanilla JS multi-page web client
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── report-lost.html
│   ├── report-found.html
│   ├── matches.html
│   ├── verification.html
│   ├── notifications.html
│   ├── admin.html
│   ├── css/
│   ├── js/
│   └── assets/
├── backend/                   # FastAPI application, Firebase & security core
│   ├── __init__.py
│   ├── main.py
│   ├── config.py
│   ├── errors.py
│   ├── firebase.py
│   ├── database.py
│   ├── auth.py
│   ├── security.py
│   ├── routes/
│   ├── services/
│   └── models/
├── ai_agents/                 # Specialized AI agent modules
│   ├── __init__.py
│   ├── image_agent.py
│   ├── matching_agent.py
│   ├── verification_agent.py
│   ├── fraud_agent.py
│   ├── notification_agent.py
│   └── recovery_agent.py
├── workflows/                 # n8n automation workflow definitions
├── tests/                     # Pytest test suite
├── requirements.txt
├── pyproject.toml
├── .env.example
├── .gitignore
└── README.md
```

---

## Prerequisites

- Python 3.11+
- Git
- (Optional for later stages) Firebase project service account JSON, Google Gemini API key, Google Cloud Vision credentials, Google Maps API key, and n8n instance.

---

## Setup & Installation (Windows PowerShell)

1. **Create and activate a virtual environment**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

2. **Install dependencies**

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

3. **Configure environment variables**

```powershell
Copy-Item .env.example .env
```

Edit `.env` to add your Firebase service account JSON (`FIREBASE_CREDENTIALS_PATH`, `FIREBASE_PROJECT_ID`, `FIREBASE_STORAGE_BUCKET`, `FIREBASE_WEB_API_KEY`, `FIREBASE_AUTH_DOMAIN`) or local Firebase Emulator Suite hosts (`FIRESTORE_EMULATOR_HOST=127.0.0.1:8080`).

---

## Cloud Firestore Database Schema (Stage 4A)

All Firestore access runs strictly on the FastAPI backend via Firebase Admin SDK (`backend/firebase.py`, `backend/database.py`, `backend/services/report_service.py`). The frontend never reads or writes Firestore directly.

### Collections

1. **`users`**: Authenticated user profiles (`uid`, `email`, `display_name`, `role` in `student|finder|admin`, `email_verified`, `created_at_utc`). Passwords are never stored.
2. **`lost_reports`**: Lost item reports (`report_id`, `owner_uid`, `item_name`, `category`, `description`, `image_id`, `location`, `event_date`, `event_time`, `status` in `active|recovered|closed`, `visibility` in `public_summary|private`, `private_traits`, `created_at`, `updated_at`).
3. **`found_reports`**: Found item reports (`report_id`, `owner_uid`, `item_name`, `category`, `description`, `image_id`, `location`, `event_date`, `event_time`, `status` in `active|recovered|closed`, `visibility` in `public_summary|private`, `private_details`, `created_at`, `updated_at`).
4. **`security_activity_logs`**: Redacted audit events (`event_type`, `actor_uid`, `actor_role`, `ip_address`, `outcome`, `target_id`, `metadata`, `timestamp_utc`).
5. **`security_alerts`**: Fraud & security alerts (`alert_type`, `severity`, `target_uid`, `ip_address`, `summary`, `details`, `status`, `requires_human_review`, `auto_ban_applied`, `created_at_utc`).
6. **`matches`** (Stage 5 AI Smart Matching): Redacted potential match pairs (`match_id`, `lost_report_id`, `found_report_id`, `lost_owner_uid`, `found_owner_uid`, `lost_summary`, `found_summary`, `overall_score`, `match_label`, `score_components`, `positive_reasons`, `conflicting_info`, `algorithm_version`, `review_status`, `created_at`, `updated_at`). Private report traits and owner UIDs are never exposed publicly.

> **Privacy Rule:** Public report and search responses strip `owner_uid`, `image_id`, `private_traits`, `private_details`, contact details, and exact room/desk/street-number location qualifiers. Report photographs are served exclusively through short-lived signed URLs (`GET /api/v1/items/{report_type}/{report_id}/image` or `GET /api/v1/uploads/{image_id}`).

### Required Composite Firestore Indexes & Search Limitations

Because Cloud Firestore does not natively support arbitrary full-text substring matching across prose fields, `GET /api/v1/items/search` uses indexed equality/range/token queries (`visibility`, `status`, `category`, `event_date`, and `search_tokens array_contains` on public fields) ordered by `created_at` with cursor pagination (`limit <= 50`).

Create these composite indexes on both `lost_reports` and `found_reports`:
1. `(owner_uid ASC, created_at DESC)` — User report listing (`GET /api/v1/items/mine`)
2. `(owner_uid ASC, visibility ASC, status ASC, created_at DESC)` — Match refresh report lookup (`POST /api/v1/matches/refresh`)
3. `(visibility ASC, status ASC, created_at DESC)` — Default public search & Stage 5 active candidate lookup
4. `(visibility ASC, status ASC, category ASC, created_at DESC)` — Category-filtered public search
5. `(visibility ASC, status ASC, search_tokens ARRAY_CONTAINS, created_at DESC)` — Keyword token public search
6. `(visibility ASC, status ASC, event_date ASC, created_at DESC)` — Date-range public search

Create these composite indexes on `matches` (Stage 5):
1. `(participant_uids ARRAY_CONTAINS, updated_at DESC)` — Authorized paginated matches for lost/found owners (`GET /api/v1/matches`)
2. `(participant_uids ARRAY_CONTAINS, review_status ASC, updated_at DESC)` — Authorized matches filtered by review status
3. `(review_status ASC, updated_at DESC)` — Admin match review queue (`GET /api/v1/matches`)

Create these composite indexes on `claims` (Stage 6):
1. `(claimant_uid ASC, created_at_utc DESC)` — Claimant listing (`GET /api/v1/claims/mine`)
2. `(finder_uid ASC, created_at_utc DESC)` — Found-report reviewer listing (`GET /api/v1/claims/mine`)
3. `(status ASC, created_at_utc DESC)` — Admin claims queue filtered by status (`GET /api/v1/admin/claims`)

7. **`recoveries`** (Stage 7 Recovery Tracking): Post-approval physical handoff records (`recovery_id`, `claim_id`, `found_report_id`, `lost_report_id`, `claimant_uid`, `finder_uid`, `status` in `awaiting_handoff|handoff_scheduled|handoff_in_progress|recovered|handoff_cancelled|disputed`, `handoff_location`, `scheduled_time_utc`, `claimant_confirmed`, `finder_confirmed`, `admin_confirmed`, `timeline`, `created_at_utc`, `updated_at_utc`).

Create these indexes on `recoveries` and `notifications`:
1. `recoveries`: `(claimant_uid ASC)`, `(finder_uid ASC)`
2. `notifications`: `(recipient_uid ASC, created_at_utc DESC)`

---

## Stage 7 External Integrations Setup & Security

### Google Maps Platform
- `GOOGLE_MAPS_API_KEY`: Server-side Places API key used strictly behind `GET /api/v1/items/location-suggestions` (restrict by server IP and enable only **Places API**). Never exposed to frontend JavaScript.
- `GOOGLE_MAPS_BROWSER_KEY` (optional): Browser Maps JavaScript API key restricted strictly by **HTTP Referrer** (e.g., `https://your-domain.example/*`) and API restriction to **Maps JavaScript API**.
- Stored coordinates require explicit `location_consent=true` from the user; public/non-owner detail views return only rounded `approximate_latitude` / `approximate_longitude` (default 2 decimal places).

### Google Gemini AI
- `GEMINI_API_KEY` & `GEMINI_MODEL`: Enables semantic description comparison and `POST /api/v1/items/ai-assist` structured description assistance (`gemini-2.5-flash` default). Never receives `private_traits`, `private_details`, tokens, or PII; falls back to deterministic local matching/structuring when unconfigured.

### n8n Workflow Automation
- `N8N_WEBHOOK_URL` & `N8N_API_KEY`: Dispatches signed (`X-N8N-API-Key` + HMAC-SHA256 `X-FindIt-Signature`), idempotent (`X-Idempotency-Key` / `event_id`), privacy-scrubbed event envelopes for 8 workflow events (`workflows/README.md`, `workflows/findit-notification-router.json`).

4. **Run the FastAPI server**

```powershell
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

5. **Verify the application**

- API Health Check: `http://127.0.0.1:8000/api/v1/health`
- Interactive API Docs (Swagger UI): `http://127.0.0.1:8000/docs`
- Frontend Web App (served by FastAPI): `http://127.0.0.1:8000/`

6. **Run tests**

```powershell
pytest
```
