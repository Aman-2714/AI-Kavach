from __future__ import annotations

import asyncio
import logging
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from groq import AsyncGroq

from app.reasoning_engine import (
    GROQ_API_KEY,
    GROQ_MODEL,
    OllamaResponseError,
    OllamaUnavailableError,
    ReasoningEngineError,
    RemediationValidationError,
    aclose_client,
    generate_remediation,
    heal_remediation,
)
from app.sandbox import SandboxVerifier
from app.scanner import (
    BanditScanner,
    PythonASTScanner,
    SemgrepScanner,
    _deduplicate,
    scan_target,
)
from app.schemas import (
    AnalyzeResponse,
    EvidenceBundle,
    RemediationOutput,
    RemediationRecord,
    RemediationStatus,
    VerificationResult,
    VerificationVerdict,
)

logger = logging.getLogger("ai_cyber_kavach.main")
logging.basicConfig(level=logging.INFO)

MAX_RETRIES = 2
SANDBOX_TIMEOUT_S = 30
OLLAMA_HEALTHCHECK_TIMEOUT_S = 5.0


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    await aclose_client()


app = FastAPI(
    title="AI Cyber Kavach",
    description="Autonomous Cyber Reasoning System with SSE Streaming & Timings.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


async def _read_uploaded_content(file: Optional[UploadFile], source_code: Optional[str]) -> str:
    if file is not None:
        raw_bytes = await file.read()
        return raw_bytes.decode("utf-8", errors="replace")
    return source_code or ""


def _ensure_py_suffix(filename: str) -> str:
    return filename if filename.endswith(".py") else f"{filename}.py"


@app.get("/health")
async def health() -> dict:
    status = {
        "status": "ok",
        "ollama_host": "https://api.groq.com",
        "ollama_reachable": False,
        "configured_model": GROQ_MODEL,
        "model_available": False,
        "available_models": [],
    }

    if not GROQ_API_KEY:
        status["status"] = "degraded"
        status["groq_error"] = "GROQ_API_KEY is not set in backend/.env"
        return status

    try:
        async with AsyncGroq(api_key=GROQ_API_KEY) as client:
            models_response = await asyncio.wait_for(
                client.models.list(), timeout=OLLAMA_HEALTHCHECK_TIMEOUT_S
            )
        model_ids = [m.id for m in getattr(models_response, "data", [])]
        status["ollama_reachable"] = True
        status["available_models"] = model_ids
        status["model_available"] = GROQ_MODEL in model_ids
    except Exception as exc:
        status["status"] = "degraded"
        status["groq_error"] = str(exc)

    return status


@app.post("/api/scan", response_model=EvidenceBundle)
async def scan(
    file: Optional[UploadFile] = File(None),
    source_code: Optional[str] = Form(None),
    application_name: Optional[str] = Form(None),
    filename: Optional[str] = Form("uploaded.py"),
    use_semgrep: bool = Form(True),
) -> EvidenceBundle:
    if file is None and (source_code is None or not source_code.strip()):
        raise HTTPException(status_code=400, detail="Provide source code.")

    content = await _read_uploaded_content(file, source_code)
    resolved_name = _ensure_py_suffix((file.filename if file else None) or filename or "uploaded.py")

    with tempfile.TemporaryDirectory(prefix="ai_cyber_kavach_scan_") as tmpdir:
        target_dir = Path(tmpdir)
        (target_dir / resolved_name).write_text(content, encoding="utf-8")
        bundle = scan_target(str(target_dir), application_name=application_name or resolved_name, use_semgrep=use_semgrep)

    return bundle


@app.post("/api/pipeline")
async def pipeline(
    file: Optional[UploadFile] = File(None),
    source_code: Optional[str] = Form(None),
    application_name: Optional[str] = Form(None),
    filename: Optional[str] = Form("uploaded.py"),
    use_semgrep: bool = Form(True),
) -> StreamingResponse:
    if file is None and (source_code is None or not source_code.strip()):
        raise HTTPException(status_code=400, detail="Provide source code.")

    content = await _read_uploaded_content(file, source_code)
    resolved_name = _ensure_py_suffix((file.filename if file else None) or filename or "uploaded.py")
    app_name = application_name or resolved_name

    async def event_generator():
        records: list[RemediationRecord] = []

        def _dump_state(action: str):
            verified = sum(1 for r in records if r.status == RemediationStatus.VERIFIED)
            resp = AnalyzeResponse(
                target_application=app_name,
                total_findings=len(records),
                verified_count=verified,
                failed_count=(len(records) - verified),
                current_action=action,
                records=records,
            )
            return resp.model_dump_json()

        yield f"data: {_dump_state('Initializing AST and vulnerability scanners...')}\n\n"

        with tempfile.TemporaryDirectory(prefix="ai_cyber_kavach_pipeline_") as tmpdir:
            target_dir = Path(tmpdir)
            target_file = target_dir / resolved_name
            target_file.write_text(content, encoding="utf-8")
            python_files = [target_file]

            t0 = time.time()

            # Pass 1: Python AST taint scan
            ast_scanner = PythonASTScanner()
            ast_findings = _deduplicate(ast_scanner.scan_paths(python_files))
            detect_time_ast = time.time() - t0

            records = [
                RemediationRecord(finding=f, status=RemediationStatus.PENDING, timings={"DETECT": detect_time_ast})
                for f in ast_findings
            ]
            yield f"data: {_dump_state(f'AST pass complete: {len(ast_findings)} finding(s) detected. Running Semgrep...')}\n\n"

            # Pass 2: Semgrep scan
            semgrep_findings = []
            if use_semgrep:
                semgrep_scanner = SemgrepScanner()
                if await asyncio.to_thread(semgrep_scanner.is_available):
                    semgrep_findings = await asyncio.to_thread(semgrep_scanner.scan_paths, python_files)

            intermediate_findings = _deduplicate(ast_findings + semgrep_findings)
            detect_time_semgrep = time.time() - t0
            records = [
                RemediationRecord(finding=f, status=RemediationStatus.PENDING, timings={"DETECT": detect_time_semgrep})
                for f in intermediate_findings
            ]
            yield f"data: {_dump_state(f'Semgrep correlated {len(intermediate_findings)} unique finding(s). Running Bandit...')}\n\n"

            # Pass 3: Bandit scan
            bandit_scanner = BanditScanner()
            bandit_findings = []
            if await asyncio.to_thread(bandit_scanner.is_available):
                bandit_findings = await asyncio.to_thread(bandit_scanner.scan_paths, python_files)

            final_findings = _deduplicate(ast_findings + semgrep_findings + bandit_findings)
            total_detect_time = time.time() - t0
            records = [
                RemediationRecord(finding=f, status=RemediationStatus.PENDING, timings={"DETECT": total_detect_time})
                for f in final_findings
            ]

        if not records:
            empty_resp = AnalyzeResponse(
                target_application=app_name,
                total_findings=0,
                verified_count=0,
                failed_count=0,
                current_action="Scan complete: No vulnerabilities found.",
                records=[],
            )
            yield f"data: {empty_resp.model_dump_json()}\n\n"
            return

        yield f"data: {_dump_state(f'Detection complete: {len(records)} findings confirmed. Initializing reasoning engine...')}\n\n"

        # Remediation and verification loop
        verifier = SandboxVerifier(timeout_seconds=SANDBOX_TIMEOUT_S)

        for i, record in enumerate(records):
            finding = record.finding
            short_title = finding.title.split(".")[-1] if "." in finding.title else finding.title

            try:
                record.status = RemediationStatus.REASONING_IN_PROGRESS
                yield f"data: {_dump_state(f'Analyzing root cause for finding {i+1}: {short_title}')}\n\n"

                t_reason = time.time()
                reasoning: RemediationOutput = await generate_remediation(finding, content)
                record.timings["REASON"] = time.time() - t_reason

                record.reasoning = reasoning
                record.status = RemediationStatus.PATCH_GENERATED
                yield f"data: {_dump_state(f'Synthesizing secure patch diff for finding {i+1}')}\n\n"

                t_verify = time.time()
                yield f"data: {_dump_state(f'Running secure sandbox verification for finding {i+1}')}\n\n"

                verification = await asyncio.to_thread(
                    verifier.verify,
                    finding_id=finding.finding_id,
                    source_code=content,
                    remediation=reasoning,
                    original_file_path=finding.file_path,
                )
                record.timings["VERIFY"] = time.time() - t_verify

                retry_count = 0
                while verification.verdict != VerificationVerdict.PASS and retry_count < MAX_RETRIES:
                    retry_count += 1
                    record.status = RemediationStatus.VERIFYING
                    yield f"data: {_dump_state(f'Verification failed. Triggering self-healing reflection ({retry_count}/{MAX_RETRIES})')}\n\n"

                    error_trace = verification.log_excerpt or "No diagnostic output captured."
                    try:
                        t_heal = time.time()
                        reasoning = await heal_remediation(finding, content, reasoning, error_trace)
                        record.timings["REASON"] += (time.time() - t_heal)
                    except ReasoningEngineError as heal_exc:
                        verification = VerificationResult(verdict=VerificationVerdict.ERROR, log_excerpt=str(heal_exc))
                        break

                    record.reasoning = reasoning
                    t_verify_retry = time.time()
                    verification = await asyncio.to_thread(
                        verifier.verify,
                        finding_id=finding.finding_id,
                        source_code=content,
                        remediation=reasoning,
                        original_file_path=finding.file_path,
                    )
                    record.timings["VERIFY"] += (time.time() - t_verify_retry)

                record.verification = verification
                record.retry_count = retry_count

                if verification.verdict == VerificationVerdict.PASS:
                    record.status = RemediationStatus.VERIFIED
                elif retry_count >= MAX_RETRIES:
                    record.status = RemediationStatus.ESCALATED
                else:
                    record.status = RemediationStatus.VERIFICATION_FAILED

                yield f"data: {_dump_state(f'Completed processing finding {i+1} of {len(records)}')}\n\n"

            except Exception as exc:
                record.status = RemediationStatus.ESCALATED
                record.verification = VerificationResult(verdict=VerificationVerdict.ERROR, log_excerpt=str(exc))
                yield f"data: {_dump_state(f'Pipeline error: {exc}')}\n\n"

        verified = sum(1 for r in records if r.status == RemediationStatus.VERIFIED)
        if verified == len(records):
            final_action = "All autonomous remediation workflows verified successfully."
        else:
            final_action = f"Workflow finished: {verified}/{len(records)} verified, {len(records) - verified} escalated for human review."
        yield f"data: {_dump_state(final_action)}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream")