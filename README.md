# AI Cyber Kavach // Autonomous CRS

An autonomous Cyber Reasoning System (CRS) that detects, diagnoses, patches, and verifies software vulnerabilities without human intervention — escalating to a human operator only when its own self-healing reflection loop cannot produce a verified fix.

## Architecture

**Frontend** — React 18 + Vite, styled with Tailwind CSS in a dark slate/cyan/emerald HUD aesthetic. Composed of a `FileUpload` ingestion panel, a `PipelineTracker` stepper HUD, `FindingCard` vulnerability summaries, and a `DiffViewer` for candidate patches, all orchestrated from `App.jsx` and talking to the backend through `services/api.js`.

**Backend** — Python + FastAPI, implementing the full Raven CRS loop:
- `scanner.py` — deterministic detection via a pure-AST taint scanner (primary, guaranteed-runnable) plus an optional Semgrep pass.
- `reasoning_engine.py` — structured LLM reasoning against a local Ollama model, including a self-healing reflection turn when a patch fails verification.
- `sandbox.py` — process-isolated patch application (`git apply` → `patch` CLI → manual diff fallback) and Pytest-based verification, with zero containerization.
- `main.py` — the FastAPI app wiring Detect → Reason → Patch → Verify → Self-Heal into `/api/scan` and `/api/pipeline`.

**AI Engine** — [Ollama](https://ollama.com), running a local code-reasoning model (default: `deepseek-coder:1.3b`), with all connectivity and retry behavior configured via `backend/.env`.

## Quick Start

### Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Ensure Ollama is running and the configured model is pulled
ollama pull deepseek-coder:1.3b

uvicorn app.main:app --reload --host 0.0.0.0 --port 2714
```

The API is now live at `http://127.0.0.1:2714`. Check `GET /health` to confirm backend and Ollama connectivity.

### Frontend

```bash
cd frontend
npm install
npm run dev
```

The dashboard is now live at `http://127.0.0.1:5173`.

## Security Note

`.kavach_work/` is an ephemeral, process-isolated sandbox directory used exclusively for dynamic verification of AI-generated patches — it is where candidate diffs are applied and their generated Pytest suites are executed, entirely separate from the actual source tree and from any production environment. It is git-ignored and safe to delete at any time; it is recreated fresh on each verification run. No sandboxed code is ever executed outside this directory, and no network access is granted to code running within it.