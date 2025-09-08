# Aviva Viva Backend (MVP)

FastAPI + SQLite backend implementing MVP endpoints and data models:

- /api/assets — register/list assets
- /api/consents — create/list consent records
- /api/simulations/run — start a consent-gated simulation (stubbed pass outcome)
- /api/simulations/{id} — get run status & findings

## Getting Started

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn backend.app.main:app --reload --host 0.0.0.0 --port 8000
```

Open API docs: http://localhost:8000/docs

Vite dev server proxies /api to http://localhost:8000.