from __future__ import annotations

import logging
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

from app.schemas import RemediationOutput, VerificationResult, VerificationVerdict

logger = logging.getLogger("ai_cyber_kavach.sandbox")

TARGET_MODULE_NAME = "target"
TARGET_FILENAME = f"{TARGET_MODULE_NAME}.py"
TEST_FILENAME = "test_target.py"


# Patch path normalization

_DIFF_FILE_HEADER_RE = re.compile(r"^(---|\+\+\+)\s+(?:[ab]/)?(\S+).*$", re.MULTILINE)


def _rewrite_diff_headers_to_target(patch_diff: str) -> str:
    def _replace(match: "re.Match[str]") -> str:
        prefix = match.group(1)
        side = "a" if prefix == "---" else "b"
        return f"{prefix} {side}/{TARGET_FILENAME}"

    def _guarded_replace(match: "re.Match[str]") -> str:
        original_path = match.group(2)
        if original_path == "/dev/null":
            return match.group(0)
        return _replace(match)

    return _DIFF_FILE_HEADER_RE.sub(_guarded_replace, patch_diff)


# Markdown fence sanitization

_FULL_FENCE_BLOCK_RE = re.compile(r"```[a-zA-Z0-9_+-]*\r?\n(.*?)```", re.DOTALL)
_STANDALONE_FENCE_LINE_RE = re.compile(r"^[ \t]*```[a-zA-Z0-9_+-]*[ \t]*$", re.MULTILINE)
_DIFF_START_RE = re.compile(r"^(--- |diff --git |@@ )", re.MULTILINE)


def sanitize_patch_diff(raw_patch_diff: str) -> str:
    if not isinstance(raw_patch_diff, str):
        return raw_patch_diff

    text = raw_patch_diff.strip()

    fenced = _FULL_FENCE_BLOCK_RE.search(text)
    if fenced:
        text = fenced.group(1).strip("\n")
    else:
        text = "\n".join(
            line for line in text.splitlines() if not _STANDALONE_FENCE_LINE_RE.match(line)
        )

    start_match = _DIFF_START_RE.search(text)
    if start_match and start_match.start() > 0:
        text = text[start_match.start():]

    return text.strip("\n") + "\n"


# Manual unified-diff applier (fallback)

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class ManualPatchError(Exception):
    pass


def _manual_apply_unified_diff(original_text: str, patch_diff: str) -> str:
    original_lines = original_text.splitlines(keepends=True)
    hunks = _split_hunks(patch_diff)
    if not hunks:
        raise ManualPatchError("No @@ hunks found in patch_diff")

    output: List[str] = []
    cursor = 0

    for header, body_lines in hunks:
        match = _HUNK_HEADER_RE.match(header)
        if not match:
            raise ManualPatchError(f"Malformed hunk header: {header!r}")
        old_start = max(int(match.group(1)) - 1, 0)

        if old_start > cursor:
            output.extend(original_lines[cursor:old_start])
            cursor = old_start

        for line in body_lines:
            if not line:
                continue
            tag, content = line[0], line[1:] if len(line) > 1 else ""
            if tag == " ":
                if cursor < len(original_lines):
                    output.append(original_lines[cursor])
                else:
                    output.append(content + "\n")
                cursor += 1
            elif tag == "-":
                cursor += 1
            elif tag == "+":
                output.append(content + "\n")
            elif tag == "\\":
                continue
            else:
                raise ManualPatchError(f"Unrecognized diff line prefix: {line[:1]!r}")

    output.extend(original_lines[cursor:])
    return "".join(output)


def _split_hunks(patch_diff: str) -> List[Tuple[str, List[str]]]:
    hunks: List[Tuple[str, List[str]]] = []
    current_header: Optional[str] = None
    current_body: List[str] = []

    for raw_line in patch_diff.splitlines():
        if raw_line.startswith("@@"):
            if current_header is not None:
                hunks.append((current_header, current_body))
            current_header = raw_line
            current_body = []
        elif raw_line.startswith(("---", "+++", "diff ", "index ")):
            continue
        elif current_header is not None:
            current_body.append(raw_line)

    if current_header is not None:
        hunks.append((current_header, current_body))
    return hunks


# Test import normalization

_STDLIB_AND_COMMON_THIRDPARTY = {
    "os", "sys", "re", "json", "pytest", "unittest", "sqlite3", "pathlib",
    "typing", "flask", "django", "requests", "fastapi", "httpx", "datetime",
    "collections", "itertools", "functools", "logging", "subprocess", "io",
}


def _derive_module_candidates(file_path: Optional[str]) -> List[str]:
    if not file_path:
        return []
    stem = Path(file_path).with_suffix("").parts
    candidates = []
    for i in range(len(stem)):
        candidates.append(".".join(stem[i:]))
    return [c for c in candidates if c]


def _normalize_test_imports(test_code: str, original_file_path: Optional[str]) -> str:
    candidates = _derive_module_candidates(original_file_path)
    if not candidates:
        return test_code

    rewritten = test_code
    for candidate in sorted(candidates, key=len, reverse=True):
        if candidate in _STDLIB_AND_COMMON_THIRDPARTY:
            continue
        escaped = re.escape(candidate)

        # from <candidate> import X  ->  from target import X
        rewritten = re.sub(
            rf"\bfrom\s+{escaped}\s+import\b",
            f"from {TARGET_MODULE_NAME} import",
            rewritten,
        )
        # import <candidate>  ->  import target as <last_segment>
        last_segment = candidate.split(".")[-1]
        rewritten = re.sub(
            rf"\bimport\s+{escaped}\b(?!\s+as\b)",
            f"import {TARGET_MODULE_NAME} as {last_segment}",
            rewritten,
        )
        # import <candidate> as alias  ->  import target as alias
        rewritten = re.sub(
            rf"\bimport\s+{escaped}\s+as\s+(\w+)",
            rf"import {TARGET_MODULE_NAME} as \1",
            rewritten,
        )

    return rewritten


# Pytest output parsing

_PASSED_RE = re.compile(r"(\d+) passed")
_FAILED_RE = re.compile(r"(\d+) failed")
_ERROR_RE = re.compile(r"(\d+) error")


def _parse_pytest_summary(stdout: str) -> Tuple[int, int, int]:
    for line in reversed(stdout.splitlines()):
        stripped = line.strip()
        if stripped.startswith("=") and stripped.endswith("=") and " in " in stripped:
            passed_match = _PASSED_RE.search(stripped)
            failed_match = _FAILED_RE.search(stripped)
            error_match = _ERROR_RE.search(stripped)
            passed = int(passed_match.group(1)) if passed_match else 0
            failed = int(failed_match.group(1)) if failed_match else 0
            errors = int(error_match.group(1)) if error_match else 0
            if passed or failed or errors:
                return passed, failed, errors
    return 0, 0, 0


# SandboxVerifier

class SandboxVerifier:
    def __init__(self, timeout_seconds: int = 30):
        self.timeout_seconds = timeout_seconds

    def verify(
        self,
        finding_id: str,
        source_code: str,
        remediation: RemediationOutput,
        original_file_path: Optional[str] = None,
    ) -> VerificationResult:
        with tempfile.TemporaryDirectory(prefix="ai_cyber_kavach_sandbox_") as tmpdir:
            tmp_path = Path(tmpdir)
            target_path = tmp_path / TARGET_FILENAME
            target_path.write_text(source_code, encoding="utf-8")

            if remediation.patched_code and remediation.patched_code.strip():
                target_path.write_text(remediation.patched_code, encoding="utf-8")
            else:
                applied, apply_log = self._apply_patch(tmp_path, remediation.patch_diff)
                if not applied:
                    result = VerificationResult(
                        verdict=VerificationVerdict.ERROR,
                        tests_passed=0,
                        tests_failed=0,
                        log_excerpt=f"Patch could not be applied by any method.\n{apply_log}"[-2000:],
                    )
                    logger.warning("[%s] verification %s:\n%s", finding_id, result.verdict.value, result.log_excerpt)
                    return result

            test_code = self._assemble_test_module(remediation, original_file_path)
            if not test_code.strip():
                logger.warning("[%s] no test_cases provided in RemediationOutput; skipping verification", finding_id)
                return VerificationResult(
                    verdict=VerificationVerdict.NOT_RUN,
                    tests_passed=0,
                    tests_failed=0,
                    log_excerpt="No test_cases were provided in the RemediationOutput.",
                )

            (tmp_path / TEST_FILENAME).write_text(test_code, encoding="utf-8")

            result = self._run_pytest(tmp_path, finding_id)
            logger.info("[%s] verification verdict: %s", finding_id, result.verdict.value)
            if result.verdict in (VerificationVerdict.FAIL, VerificationVerdict.ERROR):
                logger.warning("[%s] verification %s:\n%s", finding_id, result.verdict.value, result.log_excerpt)
            return result

    def _apply_patch(self, tmp_path: Path, raw_patch_diff: str) -> Tuple[bool, str]:
        sanitized_diff = sanitize_patch_diff(raw_patch_diff)
        rewritten_diff = _rewrite_diff_headers_to_target(sanitized_diff)
        patch_file = tmp_path / "change.patch"
        patch_file.write_text(rewritten_diff, encoding="utf-8")

        logs: List[str] = []

        # Attempt 1: git apply
        ok, log = self._try_git_apply(tmp_path, patch_file)
        logs.append(f"[git apply] {log}")
        if ok:
            return True, "\n".join(logs)

        # Attempt 2: patch CLI
        ok, log = self._try_patch_cli(tmp_path, patch_file)
        logs.append(f"[patch CLI] {log}")
        if ok:
            return True, "\n".join(logs)

        # Attempt 3: manual unified-diff applier
        ok, log = self._try_manual_apply(tmp_path, rewritten_diff)
        logs.append(f"[manual applier] {log}")
        if ok:
            return True, "\n".join(logs)

        return False, "\n".join(logs)

    def _try_git_apply(self, tmp_path: Path, patch_file: Path) -> Tuple[bool, str]:
        if shutil.which("git") is None:
            return False, "git binary not found on PATH"

        init = subprocess.run(["git", "init", "-q"], cwd=str(tmp_path), capture_output=True, text=True)
        if init.returncode != 0:
            return False, f"git init failed: {init.stderr.strip()}"

        result = subprocess.run(
            ["git", "apply", "--whitespace=fix", str(patch_file)],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            return True, "applied cleanly"
        return False, (result.stderr or result.stdout).strip()[:1000]

    def _try_patch_cli(self, tmp_path: Path, patch_file: Path) -> Tuple[bool, str]:
        if shutil.which("patch") is None:
            return False, "patch binary not found on PATH"

        result = subprocess.run(
            ["patch", "-p1", "--fuzz=3", "--forward", "-i", str(patch_file)],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            return True, "applied via patch CLI"
        return False, (result.stdout or result.stderr).strip()[:1000]

    def _try_manual_apply(self, tmp_path: Path, rewritten_diff: str) -> Tuple[bool, str]:
        target_path = tmp_path / TARGET_FILENAME
        try:
            original_text = target_path.read_text(encoding="utf-8")
            patched_text = _manual_apply_unified_diff(original_text, rewritten_diff)
        except (ManualPatchError, OSError) as exc:
            return False, f"manual apply failed: {exc}"

        try:
            target_path.write_text(patched_text, encoding="utf-8")
        except OSError as exc:
            return False, f"could not write patched file: {exc}"
        return True, "applied via manual unified-diff parser"

    def _assemble_test_module(self, remediation: RemediationOutput, original_file_path: Optional[str]) -> str:
        if not remediation.test_cases:
            return ""

        header = (
            "# Auto-generated by AI Cyber Kavach SandboxVerifier.\n"
            "# Imports of the original vulnerable module are rewritten to `target`.\n"
            "import sys\n"
            "sys.path.insert(0, '.')\n\n"
        )
        bodies = []
        for tc in remediation.test_cases:
            normalized_code = _normalize_test_imports(tc.code, original_file_path)
            bodies.append(f"# purpose: {tc.purpose}\n{normalized_code}")

        return header + "\n\n".join(bodies) + "\n"

    def _run_pytest(self, tmp_path: Path, finding_id: str) -> VerificationResult:
        try:
            result = subprocess.run(
                ["pytest", TEST_FILENAME, "-v"],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
            )
        except FileNotFoundError:
            return VerificationResult(
                verdict=VerificationVerdict.ERROR,
                log_excerpt="pytest executable not found in the sandbox environment.",
            )
        except subprocess.TimeoutExpired as exc:
            partial_stdout = (exc.stdout or "")
            partial_stdout = partial_stdout.decode() if isinstance(partial_stdout, bytes) else partial_stdout
            return VerificationResult(
                verdict=VerificationVerdict.ERROR,
                log_excerpt=f"pytest execution exceeded {self.timeout_seconds}s timeout.\n{partial_stdout[-1000:]}",
            )

        combined_output = (result.stdout or "") + "\n" + (result.stderr or "")
        passed, failed, errors = _parse_pytest_summary(result.stdout or "")
        total = passed + failed + errors

        if total == 0:
            verdict = VerificationVerdict.ERROR
        elif failed == 0 and errors == 0 and result.returncode == 0:
            verdict = VerificationVerdict.PASS
        else:
            verdict = VerificationVerdict.FAIL

        return VerificationResult(
            verdict=verdict,
            tests_passed=passed,
            tests_failed=failed + errors,
            log_excerpt=combined_output.strip()[-2000:],
        )