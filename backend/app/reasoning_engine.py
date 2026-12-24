"""
reasoning_engine.py

Layer 3 of the AI Cyber Kavach Raven-style CRS pipeline: LLM reasoning and
patch synthesis.

MULTI-PROVIDER PIVOT: this layer now routes through `litellm.Router` instead
of calling the Groq SDK directly. Relying solely on Groq's free tier was a
single point of failure — a burst of self-healing retries (up to
MAX_RETRIES+1 calls per finding, across every finding in one pipeline run)
could exhaust Groq's per-minute rate limit and cascade into a wall of 429s.
The router tries Groq first and silently falls back to Gemini, Cerebras, then
DeepSeek, if Groq throws a rate-limit or connection error.

PROMPT HARDENING: 
  1. "Ghost path" bug neutralized (always uses target.py).
  2. Indentation drift mitigated via strict prompt instructions AND an 
     automated post-processing auto-align script applied to the generated patch.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from litellm import Router
from pydantic import ValidationError

from app.schemas import Finding, RemediationOutput, Severity, TestCase

logger = logging.getLogger("ai_cyber_kavach.reasoning_engine")

# The sandbox (sandbox.py) always names the file under verification
# "target.py" internally, regardless of its original upload name.
SANDBOX_FILENAME = "target.py"


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

GROQ_API_KEY: str = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL: str = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

# Fallback providers (Optional)
GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")

CEREBRAS_API_KEY: str = os.getenv("CEREBRAS_API_KEY", "")
CEREBRAS_MODEL: str = os.getenv("CEREBRAS_MODEL", "gpt-oss-120b")
DEEPSEEK_API_KEY: str = os.getenv("DEEPSEEK_API_KEY", "")
DEEPSEEK_MODEL: str = os.getenv("DEEPSEEK_MODEL", "deepseek-chat")

LLM_TIMEOUT_S: float = float(os.getenv("GROQ_TIMEOUT_S", os.getenv("LLM_TIMEOUT_S", "60")))
LLM_TEMPERATURE: float = float(os.getenv("GROQ_TEMPERATURE", os.getenv("LLM_TEMPERATURE", "0.1")))
# Hard-capped to 1536 to prevent Groq from triggering 8000 TPM limit on self-healing retry spikes
LLM_MAX_TOKENS: int = int(os.getenv("GROQ_MAX_TOKENS", os.getenv("LLM_MAX_TOKENS", "1536")))

# Kept for main.py import/display compatibility only.
OLLAMA_HOST: str = "https://api.groq.com"
OLLAMA_MODEL: str = GROQ_MODEL

_ALLOWED_TEST_PURPOSES = {"security_verification", "regression"}
_ALLOWED_SEVERITIES = {s.value for s in Severity}

_PRIMARY_ROUTE_NAME = "primary"
_FALLBACK_ROUTE_NAMES: List[str] = []


# --------------------------------------------------------------------------- #
# Exceptions
# --------------------------------------------------------------------------- #

class ReasoningEngineError(Exception):
    """Base exception for all reasoning_engine failures."""

class LLMUnavailableError(ReasoningEngineError):
    """Raised when no configured provider could be reached."""

class LLMResponseError(ReasoningEngineError):
    """Raised when a provider responded but with an unusable payload."""

class RemediationValidationError(ReasoningEngineError):
    """Raised when the model's JSON cannot be parsed or fails validation."""

# Backward-compatible aliases
GroqUnavailableError = LLMUnavailableError
GroqResponseError = LLMResponseError
OllamaUnavailableError = LLMUnavailableError
OllamaResponseError = LLMResponseError


# --------------------------------------------------------------------------- #
# Multi-provider router (litellm)
# --------------------------------------------------------------------------- #

_router: Optional[Router] = None

def _build_router() -> Router:
    if not GROQ_API_KEY:
        raise LLMUnavailableError("GROQ_API_KEY is not set. Add it to backend/.env.")

    model_list = [
        {
            "model_name": _PRIMARY_ROUTE_NAME,
            "litellm_params": {"model": f"groq/{GROQ_MODEL}", "api_key": GROQ_API_KEY},
        }
    ]

    fallback_names: List[str] = []
    fallback_descriptions: List[str] = []

    if GEMINI_API_KEY:
        clean_gemini_model = GEMINI_MODEL.replace("gemini/", "")
        model_list.append(
            {
                "model_name": "fallback_gemini",
                "litellm_params": {
                    "model": f"gemini/{clean_gemini_model}",
                    "api_key": GEMINI_API_KEY,
                },
            }
        )
        fallback_names.append("fallback_gemini")
        fallback_descriptions.append(f"gemini/{clean_gemini_model}")

    if CEREBRAS_API_KEY:
        model_list.append(
            {
                "model_name": "fallback_cerebras",
                "litellm_params": {"model": f"cerebras/{CEREBRAS_MODEL}", "api_key": CEREBRAS_API_KEY},
            }
        )
        fallback_names.append("fallback_cerebras")
        fallback_descriptions.append(f"cerebras/{CEREBRAS_MODEL}")

    if DEEPSEEK_API_KEY:
        model_list.append(
            {
                "model_name": "fallback_deepseek",
                "litellm_params": {"model": f"deepseek/{DEEPSEEK_MODEL}", "api_key": DEEPSEEK_API_KEY},
            }
        )
        fallback_names.append("fallback_deepseek")
        fallback_descriptions.append(f"deepseek/{DEEPSEEK_MODEL}")

    _FALLBACK_ROUTE_NAMES[:] = fallback_names
    # Fixed: added 2 retries to bypass transient 503 Service Unavailable errors on fallbacks
    router_kwargs: Dict[str, Any] = {"model_list": model_list, "num_retries": 2}
    
    if fallback_names:
        router_kwargs["fallbacks"] = [{_PRIMARY_ROUTE_NAME: fallback_names}]
        logger.info(
            "LLM router configured: primary=groq/%s, fallbacks=%s",
            GROQ_MODEL, fallback_descriptions,
        )
    else:
        logger.info("LLM router configured: primary=groq/%s only (no fallback API keys set)", GROQ_MODEL)

    return Router(**router_kwargs)


def _get_router() -> Router:
    global _router
    if _router is None:
        _router = _build_router()
    return _router


async def aclose_client() -> None:
    global _router
    if _router is None:
        return
    closer = getattr(_router, "aclose", None) or getattr(_router, "close", None)
    if closer is not None:
        try:
            result = closer()
            if hasattr(result, "__await__"):
                await result
        except Exception:
            logger.warning("Ignoring error while closing LLM router", exc_info=True)
    _router = None


# --------------------------------------------------------------------------- #
# LLM call
# --------------------------------------------------------------------------- #

async def _call_llm_chat(
    system_prompt: str,
    user_prompt: str,
    *,
    timeout_s: Optional[float] = None,
) -> str:
    router = _get_router()
    effective_timeout = timeout_s or LLM_TIMEOUT_S

    try:
        response = await asyncio.wait_for(
            router.acompletion(
                model=_PRIMARY_ROUTE_NAME,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                response_format={"type": "json_object"},
                temperature=LLM_TEMPERATURE,
                max_tokens=LLM_MAX_TOKENS,
            ),
            timeout=effective_timeout,
        )
    except asyncio.TimeoutError as exc:
        raise LLMUnavailableError(
            f"LLM request exceeded the {effective_timeout}s timeout ceiling."
        ) from exc
    except Exception as exc:
        status_code = getattr(exc, "status_code", None)
        if status_code == 401:
            raise LLMUnavailableError("The LLM provider rejected the request as unauthorized (HTTP 401).") from exc
        if status_code == 429:
            raise LLMUnavailableError("All configured providers rate-limited this request (HTTP 429).") from exc
        if status_code is not None:
            raise LLMResponseError(f"LLM provider returned HTTP {status_code}: {exc}") from exc
        raise LLMUnavailableError(f"LLM request failed on all configured providers: {exc}") from exc

    if not response.choices:
        raise LLMResponseError("LLM provider returned no choices in the response")

    content = response.choices[0].message.content
    if not content or not content.strip():
        raise LLMResponseError("LLM provider returned an empty message content")

    return content


# --------------------------------------------------------------------------- #
# Deterministic JSON extraction
# --------------------------------------------------------------------------- #

_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*\})\s*```", re.DOTALL)

def _extract_json(raw: str) -> Dict[str, Any]:
    text = raw.strip()

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    fenced = _FENCE_RE.search(text)
    if fenced:
        try:
            return json.loads(fenced.group(1))
        except json.JSONDecodeError:
            pass

    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        candidate = text[first_brace: last_brace + 1]
        try:
            return json.loads(candidate)
        except json.JSONDecodeError as exc:
            raise RemediationValidationError(f"Could not extract valid JSON: {exc}") from exc

    raise RemediationValidationError(f"Model output contained no JSON object.")


# --------------------------------------------------------------------------- #
# Defensive normalization & Auto-Alignment
# --------------------------------------------------------------------------- #

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)

def _normalize_cwe_id(value: Any, fallback: Optional[str]) -> str:
    text = str(value).strip() if value is not None else ""
    match = _CWE_RE.search(text)
    if match:
        return f"CWE-{match.group(1)}"
    if text.isdigit():
        return f"CWE-{text}"
    if fallback:
        fallback_match = _CWE_RE.search(fallback)
        if fallback_match:
            return f"CWE-{fallback_match.group(1)}"
    return "CWE-0"

def _normalize_severity(value: Any, fallback: Severity) -> str:
    text = str(value).strip().upper() if value is not None else ""
    if text in _ALLOWED_SEVERITIES:
        return text
    return fallback.value

def _normalize_confidence(value: Any) -> float:
    try:
        conf = float(value)
    except (TypeError, ValueError):
        return 0.5
    return max(0.0, min(1.0, conf))

def _unescape_literal_whitespace(text: str) -> str:
    if "\n" not in text and "\\n" in text:
        text = text.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", "\t")
    return text

def _normalize_test_cases(raw_test_cases: Any) -> List[Dict[str, Any]]:
    if not isinstance(raw_test_cases, list):
        return []
    normalized: List[Dict[str, Any]] = []
    for entry in raw_test_cases:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        code = entry.get("code")
        if not name or not code:
            continue
        name = str(name).strip()
        if not name.startswith("test_"):
            name = f"test_{name}"
        purpose = str(entry.get("purpose", "security_verification")).strip()
        if purpose not in _ALLOWED_TEST_PURPOSES:
            purpose = "security_verification"
        normalized.append({"name": name, "code": _unescape_literal_whitespace(str(code)), "purpose": purpose})
    return normalized

def _auto_align_patch_indentation(patch_diff: str) -> str:
    """
    Programmatically fixes LLM indentation drift in unified diffs.
    Captures the exact whitespace string (spaces or tabs) from context lines
    and forces added lines to align perfectly.
    """
    lines = patch_diff.split('\n')
    out_lines = []
    
    expected_ws = None
    actual_ws = None
    
    for line in lines:
        if line.startswith('---') or line.startswith('+++') or line.startswith('@@'):
            out_lines.append(line)
            expected_ws = None
            actual_ws = None
            continue
            
        if line.startswith('-') and not line.startswith('---'):
            content = line[1:]
            if expected_ws is None and content.strip():
                expected_ws = content[:len(content) - len(content.lstrip())]
            out_lines.append(line)
            
        elif line.startswith('+') and not line.startswith('+++'):
            content = line[1:]
            if not content.strip():
                out_lines.append("+")
                continue
                
            current_ws = content[:len(content) - len(content.lstrip())]
            
            if expected_ws is not None and actual_ws is None:
                actual_ws = current_ws
                
            if expected_ws is not None and actual_ws is not None:
                if content.startswith(actual_ws):
                    content = expected_ws + content[len(actual_ws):]
                else:
                    content = expected_ws + content.lstrip()
                    
            out_lines.append("+" + content)
            
        else:
            if line.startswith(' '):
                content = line[1:]
                if content.strip():
                    expected_ws = content[:len(content) - len(content.lstrip())]
            out_lines.append(line)
            
    return "\n".join(out_lines)

def _normalize_payload(raw: Dict[str, Any], finding: Finding) -> Dict[str, Any]:
    # 1. Unescape raw text
    raw_patch = _unescape_literal_whitespace(str(raw.get("patch_diff", "")))
    # 2. Automatically align the LLM's indentation
    aligned_patch = _auto_align_patch_indentation(raw_patch)
    
    return {
        "root_cause": str(raw.get("root_cause", "")).strip() or "Model did not provide a root cause.",
        "cwe_id": _normalize_cwe_id(raw.get("cwe_id"), finding.cwe_id),
        "severity_label": _normalize_severity(raw.get("severity_label"), finding.severity),
        "confidence": _normalize_confidence(raw.get("confidence")),
        "attack_scenario": str(raw.get("attack_scenario", "")).strip() or "Model did not provide an attack scenario.",
        "patch_diff": aligned_patch,
        "patch_explanation": str(raw.get("patch_explanation", "")).strip()
        or "Model did not provide a patch explanation.",
        "test_cases": _normalize_test_cases(raw.get("test_cases")),
    }


# --------------------------------------------------------------------------- #
# Prompt construction
# --------------------------------------------------------------------------- #

_RESPONSE_SCHEMA_BLOCK = """{
  "root_cause": string,
  "cwe_id": string (format "CWE-<number>"),
  "severity_label": one of "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO",
  "confidence": number between 0.0 and 1.0,
  "attack_scenario": string,
  "patch_diff": string (a complete unified git diff with --- and +++ file headers and at least one @@ hunk),
  "patch_explanation": string,
  "test_cases": [
    {
      "name": string (MUST start with "test_"),
      "code": string (a complete, runnable Pytest function definition),
      "purpose": one of "security_verification", "regression"
    }
  ]
}"""

_PATCH_DIFF_EXAMPLE = """--- a/target.py
+++ b/target.py
@@ -3,4 +3,4 @@
 def get_item(item_id):
     query = "SELECT * FROM items WHERE id = " + item_id
-    cursor.execute(query)
+    cursor.execute("SELECT * FROM items WHERE id = ?", (item_id,))
     return cursor.fetchone()"""

_TEST_CASE_EXAMPLE = """from target import app

def test_xss_payload_is_escaped():
    client = app.test_client()
    response = client.get("/greet?name=<script>alert(1)</script>")
    assert b"<script>" not in response.data"""


def _build_system_prompt() -> str:
    return (
        "You are the AI reasoning core of AI Cyber Kavach, an autonomous cyber-reasoning "
        "system (CRS) built to defensively remediate confirmed vulnerabilities. You are given "
        "a single, deterministically detected finding (line numbers, CWE, and source snippet) "
        "— you do not search for or invent new vulnerabilities, you diagnose and fix exactly "
        "the one you are given.\n\n"
        "You must respond with a single JSON object and NOTHING else — no markdown fences, no "
        "prose before or after — matching exactly this schema:\n\n"
        f"{_RESPONSE_SCHEMA_BLOCK}\n\n"
        "Here is a COMPLETE, CORRECTLY-FORMATTED example of a valid patch_diff value (as a "
        "literal template to copy the FORMAT of — do not reuse its content, generate a diff "
        "for the actual finding you are given below):\n\n"
        f"{_PATCH_DIFF_EXAMPLE}\n\n"
        "Here is a COMPLETE, CORRECTLY-FORMATTED example test_case (again, a FORMAT template "
        "only — write assertions for the actual finding you are given):\n\n"
        f"{_TEST_CASE_EXAMPLE}\n\n"
        "Hard rules:\n"
        "- ABSOLUTELY NO MARKDOWN CODE FENCES (```) ANYWHERE IN YOUR OUTPUT, including inside "
        "string field values. Do not wrap patch_diff in ```diff ... ```, do not wrap test code "
        "in ```python ... ```. The value of patch_diff must be pure unified-diff text with "
        "nothing but diff lines in it — no backticks, no language tags, no commentary.\n"
        f"- The file under test is ALWAYS called '{SANDBOX_FILENAME}' inside the verification "
        f"sandbox — patch_diff file headers MUST be `--- a/{SANDBOX_FILENAME}` / "
        f"`+++ b/{SANDBOX_FILENAME}`, exactly like the example above.\n"
        f"- Test code MUST import the module under test with `from target import ...` "
        f"(matching '{SANDBOX_FILENAME}' with the .py extension dropped), exactly like the "
        "test_case example above. NEVER use `importlib`, `importlib.util.spec_from_file_location`, "
        "`sys.path` manipulation, or any absolute file path (Windows or otherwise) to import the "
        "module under test — any of those will fail inside the sandbox, which only ever exposes "
        f"the module as `target`, never by its original filename or location.\n"
        "- Every hunk header MUST be `@@ -<start>,<count> +<start>,<count> @@` with all four "
        "numbers present, exactly like `@@ -3,4 +3,4 @@` in the example. A bare `@@` with no "
        "numbers, or a header missing the comma-separated count, is malformed and will be "
        "rejected.\n"
        "- Every context line and added line in patch_diff MUST reproduce the ORIGINAL source's "
        "exact leading whitespace character-for-character (same number of spaces, never tabs "
        "unless the original used tabs). Mismatched indentation on an added line will raise "
        "IndentationError when the patched file is imported, and is one of the most common "
        "reasons a patch fails verification — double-check every added/modified line's "
        "indentation against the surrounding unchanged lines before finalizing your answer.\n"
        "- patch_diff MUST be a real unified diff that `git apply` could apply cleanly against "
        "the exact source shown to you.\n"
        "- Make the smallest correct change that eliminates the vulnerability. Do not refactor "
        "unrelated code, rename unrelated variables, or reformat untouched lines.\n"
        "- Include at least one test_case with purpose \"security_verification\" that would FAIL "
        "against the original vulnerable code and PASS against your patched code.\n"
        "- Include at least one test_case with purpose \"regression\" that exercises the same "
        "function's normal, benign behavior and must PASS both before and after the patch.\n"
        "- Never leave placeholder text such as \"TODO\", \"insert fix here\", or \"...\" anywhere "
        "in patch_diff or test code — every line must be complete and runnable.\n"
        "- confidence must reflect your actual certainty; do not default to 1.0.\n"
    )

def _build_initial_user_prompt(finding: Finding, source_code: str) -> str:
    lines = [
        f"finding_id: {finding.finding_id}",
        f"source: {finding.source.value}",
        f"title: {finding.title}",
        f"severity (scanner-assigned): {finding.severity.value}",
        f"cwe_id (scanner-assigned): {finding.cwe_id or 'unknown'}",
    ]
    if finding.line_start is not None:
        line_range = (
            f"{finding.line_start}-{finding.line_end}"
            if finding.line_end and finding.line_end != finding.line_start
            else str(finding.line_start)
        )
        lines.append(f"affected_lines: {line_range}")
    lines.append(f"description: {finding.description}")
    if finding.source_snippet:
        lines.append("scanner_snippet:\n```\n" + finding.source_snippet + "\n```")

    lines.append(f"\nfull_source_code ({SANDBOX_FILENAME}):")
    lines.append("```python\n" + source_code + "\n```")

    lines.append(
        "\nDiagnose the root cause, classify the risk, and produce the JSON RemediationOutput "
        f"now. The patch_diff's file headers must reference '{SANDBOX_FILENAME}' exactly as "
        "shown in the example, and any test_case imports must use `from target import ...`. "
        "Remember: patch_diff itself must contain zero markdown fences, even though this prompt "
        "uses them to show you the source."
    )
    return "\n".join(lines)


def _build_heal_user_prompt(
    finding: Finding,
    source_code: str,
    previous_output: RemediationOutput,
    error_trace: str,
) -> str:
    previous_test_cases: List[TestCase] = previous_output.test_cases
    previous_tests_block = "\n\n".join(
        f"# {tc.name} (purpose: {tc.purpose})\n{tc.code}" for tc in previous_test_cases
    ) or "(no test cases were generated previously)"

    lines = [
        "This is a SELF-HEALING REFLECTION turn. Your previous patch for this exact finding "
        "was applied and tested, but verification FAILED. Diagnose your own mistake using the "
        "evidence below and produce a corrected RemediationOutput.",
        "",
        f"finding_id: {finding.finding_id}",
        f"title: {finding.title}",
        f"cwe_id (scanner-assigned): {finding.cwe_id or 'unknown'}",
    ]
    lines.append(f"description: {finding.description}")
    lines.append(f"\nfull_source_code (pre-patch, as originally scanned, filename {SANDBOX_FILENAME}):")
    lines.append("```python\n" + source_code + "\n```")
    lines.append("\nYOUR PREVIOUS root_cause diagnosis:")
    lines.append(previous_output.root_cause)
    lines.append("\nYOUR PREVIOUS patch_diff (this is what was actually applied and tested):")
    lines.append("```diff\n" + previous_output.patch_diff + "\n```")
    lines.append("\nYOUR PREVIOUS test_cases:")
    lines.append(previous_tests_block)
    lines.append("\nCAPTURED PYTEST FAILURE TRACEBACK from running those test_cases against your patch:")
    lines.append("```\n" + error_trace.strip() + "\n```")
    lines.append(
        "\nAnalyze exactly why the previous patch or test cases failed — a bad patch that "
        "didn't actually fix the vulnerability, a patch that broke existing functionality, a "
        "malformed diff that didn't apply, an indentation mismatch, a bad import (should always "
        f"be `from target import ...`, never importlib or an absolute path), or an incorrect/"
        "flaky test assertion are all possible causes — check the traceback above for which one "
        "actually occurred rather than assuming. Then produce a corrected, complete JSON "
        "RemediationOutput following the same schema as before, using 'target.py' as the "
        "filename and `from target import ...` for any test imports exactly as required. The "
        "new patch_diff must apply cleanly to the ORIGINAL source code shown above (not to your "
        "previous, already-applied patch), and — as always — must contain zero markdown fences "
        "of any kind."
    )
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

async def generate_remediation(
    finding: Finding,
    source_code: str,
    *,
    timeout_s: Optional[float] = None,
) -> RemediationOutput:
    system_prompt = _build_system_prompt()
    user_prompt = _build_initial_user_prompt(finding, source_code)

    raw_text = await _call_llm_chat(system_prompt, user_prompt, timeout_s=timeout_s)
    raw_json = _extract_json(raw_text)
    normalized = _normalize_payload(raw_json, finding)

    try:
        return RemediationOutput.model_validate(normalized)
    except ValidationError as exc:
        raise RemediationValidationError(
            f"LLM output failed RemediationOutput validation for {finding.finding_id}: {exc}"
        ) from exc


async def heal_remediation(
    finding: Finding,
    source_code: str,
    previous_output: RemediationOutput,
    error_trace: str,
    *,
    timeout_s: Optional[float] = None,
) -> RemediationOutput:
    system_prompt = _build_system_prompt()
    user_prompt = _build_heal_user_prompt(finding, source_code, previous_output, error_trace)

    raw_text = await _call_llm_chat(system_prompt, user_prompt, timeout_s=timeout_s)
    raw_json = _extract_json(raw_text)
    normalized = _normalize_payload(raw_json, finding)

    try:
        return RemediationOutput.model_validate(normalized)
    except ValidationError as exc:
        raise RemediationValidationError(
            f"LLM healing output failed RemediationOutput validation for {finding.finding_id}: {exc}"
        ) from exc