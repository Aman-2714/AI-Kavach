# AI Cyber Kavach // Autonomous Cyber Reasoning System (CRS)

AI Cyber Kavach is an autonomous vulnerability detection, patch synthesis, and sandboxed verification pipeline. Given Python source code, it runs multi-engine static analysis, reasons over each unique vulnerability with an LLM, compiles deterministic unified diffs, verifies every candidate fix with generated `pytest` suites, and triggers an automated self-healing reflection loop if verification fails—escalating to a human operator only when retries are exhausted.

## Pipeline Architecture

1. **Detection (`backend/app/scanner.py`)** 
   - Runs three complementary static analyzers: a pure-stdlib Python AST taint tracker (fast pass), **Semgrep**, and **Bandit**.
   - Merges overlapping line ranges across engines by severity and source priority (`Semgrep > Bandit > AST`) while folding distinct CWE metadata into the surviving finding.
2. **Reasoning & Patch Synthesis (`backend/app/reasoning_engine.py`)**
   - Routes structured JSON reasoning through **LiteLLM** with **Groq** (`openai/gpt-oss-120b`) as the primary model and instant failover (`RateLimitErrorRetries=0`) to optional **Gemini**, **Cerebras**, or **DeepSeek** fallbacks.
   - Generates the complete fixed source file (`patched_code`) and compiles `patch_diff` deterministically with Python's `difflib.unified_diff()`—eliminating malformed hunks and indentation drift.
3. **Sandboxed Verification & Self-Healing (`backend/app/sandbox.py`, `backend/app/main.py`)**
   - Executes LLM-generated security verification and regression tests via `pytest` inside an isolated ephemeral `tempfile.TemporaryDirectory` with a 30-second timeout.
   - On failure, feeds the captured `pytest` traceback back into a self-healing reflection turn (up to `MAX_RETRIES = 2`).
4. **Live HUD (`frontend/`)**
   - React 18 + Vite + Tailwind CSS dashboard receiving real-time Server-Sent Events (SSE) from `POST /api/pipeline`, displaying stage timings, root-cause diagnostics, sandbox test logs, and color-coded unified diffs.

## Tech Stack

| Layer | Stack |
| :--- | :--- |
| **Backend** | Python 3.11, FastAPI, Pydantic v2, SSE Streaming |
| **Scanners** | Python `ast` Taint Visitor, Semgrep, Bandit |
| **AI Routing** | LiteLLM Router, Groq (`openai/gpt-oss-120b`), optional Gemini / Cerebras / DeepSeek fallbacks |
| **Verification** | Ephemeral temp-directory sandbox, `pytest`, deterministic `difflib` |
| **Frontend** | React 18, Vite, Tailwind CSS, Axios |
| **Packaging** | Docker, Docker Compose |

## Quick Start (Docker — Recommended)

### 1. Configure environment variables
Copy the template and add your Groq API key (plus any optional fallback keys):

```bash
cp backend/.env.example backend/.env
