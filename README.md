# SENTRA

[![Backend tests](https://github.com/kaiser-34-23/SENTRA/actions/workflows/backend-tests.yml/badge.svg)](https://github.com/kaiser-34-23/SENTRA/actions/workflows/backend-tests.yml)

SENTRA is an authorized security assessment workspace built around one question: **show me the attack, not an alert list.** It turns observed HTTP controls into evidence-backed findings, correlates them into attack paths, and shows which fixes break those paths.

Read-only checks are the default. Bounded active canaries are available only for explicitly allowlisted, disposable staging targets.

## Features

- Live URL, hostname, and IP target input with authorization confirmation, URL normalization, and request timeouts
- A bounded read-only scan that inspects response headers and records the HTTP status and final URL
- Checks for HTTPS/HSTS, CSP on HTML responses, MIME sniffing protection, incompatible wildcard CORS settings, technology banners, and `Secure`, `HttpOnly`, and `SameSite` cookie flags
- Deterministic correlation rules, ranked attack paths, a 0–100 security score, severity counts, and category scores
- Interactive attack graph with path filtering and node details for evidence, confidence, attacker role, impact, and recommended action
- MITRE ATT&CK annotations on findings and attack paths
- Prioritized remediation guidance with code snippets where available
- Non-persistent what-if remediation that recalculates the graph and score, identifies removed edges, and shows which paths a fix breaks
- Evidence-constrained AI summaries with a deterministic local fallback; AI explains validated results but cannot create findings or paths
- Server-sent event (SSE) progress updates and MongoDB persistence for scan results
- Opt-in `POST`/`PUT` staging canaries with strict host/path allowlisting, an endpoint handshake, rate limiting, same-origin cleanup, and an eight-request maximum

## How scanning works

For a normal assessment, SENTRA sends a `GET` to the supplied HTTP(S) endpoint and inspects the response headers without reading the body. It preserves the supplied path and query. The scanner follows up to three same-origin redirects and permits an HTTP-to-HTTPS upgrade on the same hostname over standard ports. If a site redirects to a different origin, enter the canonical URL directly once it is in scope.

Bare hostnames use HTTPS by default. For HTTP-only services, enter the full `http://` URL. Read-only assessments require a successful HTTP response to produce a score. Connection failures, blocked redirects, and unsuccessful HTTP responses produce a diagnostic instead. Target type, profile, scope, and analysis goals are stored as assessment metadata for the supplied endpoint.

## Run locally

### Prerequisites

- Python 3.10+
- Node.js 20 or later and npm
- A running MongoDB instance

### Backend

Create a virtual environment, install the dependencies, and start the API:

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m uvicorn server:app --reload --port 8001
```

On Windows PowerShell, run these commands from the repository root.

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn server:app --reload --port 8001
```

The API defaults to `mongodb://127.0.0.1:27017` and the `sentra` database. Set `MONGO_URL` and `DB_NAME` in the API environment or in `backend/.env` to use a different instance. SENTRA uses its deterministic narrator by default. The optional Emergent AI integration requires the separately installed Emergent SDK and `EMERGENT_LLM_KEY`.

### Frontend

In another terminal, install and start the React app:

```bash
cd frontend
npm install --legacy-peer-deps
npm start
```

Open `http://localhost:3000`. The frontend proxies `/api` to the backend. To use a separately hosted API, set `REACT_APP_BACKEND_URL` before starting or building the frontend.

## Active staging checks

Active mode can change data and is intended only for disposable staging systems. Explicitly allow each staging hostname in the API environment:

```bash
SENTRA_ACTIVE_TARGET_ALLOWLIST=staging.example.internal,localhost
```

The selected endpoint must answer `OPTIONS` with `X-SENTRA-Active-Contract: true` and an `X-SENTRA-Cleanup-Path` header. Only then does SENTRA send the approved `POST` and/or `PUT` canary, followed by a same-origin `DELETE` cleanup request. Paths must be explicit and cannot contain wildcards, queries, or `..`. If the contract is absent, no write is attempted.

## Tests

Run the deterministic engine tests from the repository root:

```bash
pytest backend/tests/test_engine.py
```

The API integration suite uses the local API at `http://127.0.0.1:8001` by default. Run it with the API and MongoDB running on the same machine as the tests so the API can reach the test suite's temporary HTTP endpoint.

```bash
pytest backend/tests/test_api.py
```

## Responsible use

Only assess systems you own or have explicit permission to test. Review active-canary audit results and verify cleanup before proceeding with further testing.

## License

SENTRA is available under the [MIT License](LICENSE).
