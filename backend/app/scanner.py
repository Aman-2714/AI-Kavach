from __future__ import annotations

import ast
import json
import logging
import re
import shutil
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from app.schemas import EvidenceBundle, Finding, FindingSource, Severity

logger = logging.getLogger("ai_cyber_kavach.scanner")


# Vulnerability rule definitions

TAINT_SOURCE_PATTERNS: List[str] = [
    "request.args", "request.form", "request.values", "request.GET",
    "request.POST", "request.data", "request.json", "request.cookies",
    "request.headers", "request.files",
]
TAINT_SOURCE_CALLS: Set[str] = {"input"}

SQL_SINK_NAMES: Set[str] = {"execute", "executemany", "executescript", "raw"}
PATH_SINK_NAMES: Set[str] = {"open", "remove", "unlink", "rmdir", "removedirs", "rename", "send_file", "sendfile"}
PATH_SINK_MODULE_FUNCS: Set[str] = {"os.remove", "os.unlink", "os.rmdir", "os.rename", "shutil.rmtree"}
XSS_SINK_NAMES: Set[str] = {"render_template_string", "Response", "make_response", "HttpResponse"}


@dataclass
class TaintedSymbol:
    name: str
    origin_line: int
    reason: str


# PythonASTScanner

class _FunctionTaintVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, source_lines: List[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.tainted: Dict[str, TaintedSymbol] = {}
        self.findings: List[Finding] = []

    def _snippet(self, lineno: int, context: int = 2) -> str:
        start = max(lineno - 1 - context, 0)
        end = min(lineno - 1 + context + 1, len(self.source_lines))
        return "\n".join(self.source_lines[start:end])

    def _unparse(self, node: ast.AST) -> str:
        try:
            return ast.unparse(node)
        except Exception:  # noqa: BLE001
            return ""

    def _expr_is_tainted(self, node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Name) and node.id in self.tainted:
            return self.tainted[node.id].reason

        src = self._unparse(node)
        for pattern in TAINT_SOURCE_PATTERNS:
            if pattern in src:
                return f"direct access to {pattern}"

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in TAINT_SOURCE_CALLS:
                return "return value of input()"

        if isinstance(node, ast.JoinedStr):  # f-strings
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    reason = self._expr_is_tainted(value.value)
                    if reason:
                        return f"f-string interpolates tainted value ({reason})"

        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            reason = self._expr_is_tainted(node.left) or self._expr_is_tainted(node.right)
            if reason:
                return reason

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            for arg in list(node.args) + [kw.value for kw in node.keywords]:
                reason = self._expr_is_tainted(arg)
                if reason:
                    return reason

        return None

    def _call_name(self, node: ast.Call) -> str:
        if isinstance(node.func, ast.Attribute):
            return node.func.attr
        if isinstance(node.func, ast.Name):
            return node.func.id
        return ""

    def _full_call_path(self, node: ast.Call) -> str:
        return self._unparse(node.func) or self._call_name(node)

    def _record(self, node: ast.AST, cwe_id: str, title: str, severity: Severity, description: str) -> None:
        lineno = getattr(node, "lineno", 0)
        self.findings.append(
            Finding(
                finding_id=f"AST-{uuid.uuid4().hex[:8]}",
                source=FindingSource.MANUAL,
                title=f"[AST] {title}",
                severity=severity,
                file_path=self.file_path,
                line_start=lineno,
                line_end=lineno,
                cwe_id=cwe_id,
                description=description,
                source_snippet=self._snippet(lineno),
            )
        )

    def visit_Assign(self, node: ast.Assign) -> None:
        reason = self._expr_is_tainted(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                if reason:
                    self.tainted[target.id] = TaintedSymbol(target.id, node.lineno, reason)
                else:
                    self.tainted.pop(target.id, None)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._call_name(node)
        full_path = self._full_call_path(node)

        # SQL injection sink
        if call_name in SQL_SINK_NAMES and node.args:
            reason = self._expr_is_tainted(node.args[0])
            if reason:
                self._record(
                    node,
                    cwe_id="CWE-89",
                    title=f"Possible SQL Injection via {full_path}()",
                    severity=Severity.HIGH,
                    description=(
                        f"Argument to {full_path}() is built from tainted input ({reason}) using string "
                        "concatenation/formatting rather than parameterized query binding."
                    ),
                )

        # Path traversal sink
        if (call_name in PATH_SINK_NAMES or full_path in PATH_SINK_MODULE_FUNCS) and node.args:
            reason = self._expr_is_tainted(node.args[0])
            if reason:
                self._record(
                    node,
                    cwe_id="CWE-22",
                    title=f"Possible Path Traversal via {full_path}()",
                    severity=Severity.HIGH,
                    description=(
                        f"Path argument to {full_path}() is derived from tainted input ({reason}) without "
                        "normalization or containment checks, allowing '../' traversal."
                    ),
                )

        # XSS sink
        if call_name in XSS_SINK_NAMES and node.args:
            reason = self._expr_is_tainted(node.args[0])
            if reason:
                self._record(
                    node,
                    cwe_id="CWE-79",
                    title=f"Possible Reflected XSS via {full_path}()",
                    severity=Severity.MEDIUM,
                    description=(
                        f"Tainted input ({reason}) is passed to {full_path}() and rendered as HTML/HTTP "
                        "response content without escaping."
                    ),
                )

        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None:
            reason = self._expr_is_tainted(node.value)
            src = self._unparse(node.value)
            looks_like_html = bool(re.search(r"<\s*[a-zA-Z][^>]*>", src))
            if reason and looks_like_html:
                self._record(
                    node,
                    cwe_id="CWE-79",
                    title="Possible Reflected XSS via unescaped HTML return",
                    severity=Severity.MEDIUM,
                    description=(
                        f"Function returns HTML-like content built from tainted input ({reason}) without "
                        "output encoding."
                    ),
                )
        self.generic_visit(node)


class PythonASTScanner:
    def scan_file(self, file_path: Path) -> List[Finding]:
        try:
            source = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            logger.warning("AST scanner could not read %s: %s", file_path, exc)
            return []

        try:
            tree = ast.parse(source, filename=str(file_path))
        except SyntaxError as exc:
            logger.warning("AST scanner could not parse %s: %s", file_path, exc)
            return []

        source_lines = source.splitlines()
        scopes: List[ast.AST] = [tree]
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scopes.append(node)

        findings: List[Finding] = []
        seen_scope_ids: Set[int] = set()
        for scope in scopes:
            if id(scope) in seen_scope_ids:
                continue
            seen_scope_ids.add(id(scope))
            visitor = _FunctionTaintVisitor(str(file_path), source_lines)
            for child in ast.iter_child_nodes(scope):
                visitor.visit(child)
            findings.extend(visitor.findings)

        return findings

    def scan_paths(self, paths: List[Path]) -> List[Finding]:
        findings: List[Finding] = []
        for path in paths:
            findings.extend(self.scan_file(path))
        return findings


# SemgrepScanner

class SemgrepScanner:
    def __init__(self, config: str = "auto", timeout_seconds: int = 60):
        self.config = config
        self.timeout_seconds = timeout_seconds
        self._resolved_path: Optional[str] = None
        self._resolution_attempted = False

    def _resolve_executable(self) -> Optional[str]:
        if not self._resolution_attempted:
            self._resolution_attempted = True
            self._resolved_path = shutil.which("semgrep")
            if self._resolved_path is None:
                logger.warning("semgrep executable not found via shutil.which('semgrep').")
        return self._resolved_path

    def is_available(self) -> bool:
        exe = self._resolve_executable()
        if exe is None:
            return False
        try:
            result = subprocess.run(
                [exe, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            return False

    def scan_paths(self, paths: List[Path]) -> List[Finding]:
        if not paths:
            return []
        exe = self._resolve_executable()
        if exe is None or not self.is_available():
            logger.warning("semgrep CLI unavailable; skipping Semgrep pass")
            return []

        cmd = [exe, f"--config={self.config}", "--json", "--quiet", *[str(p) for p in paths]]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_seconds)
        except subprocess.TimeoutExpired:
            logger.warning("semgrep scan timed out after %ss; skipping Semgrep pass", self.timeout_seconds)
            return []
        except OSError as exc:
            logger.warning("semgrep invocation failed (%s); skipping Semgrep pass", exc)
            return []

        try:
            payload = json.loads(result.stdout or "{}")
        except json.JSONDecodeError as exc:
            logger.warning("semgrep produced unparseable JSON (%s); skipping Semgrep pass", exc)
            return []

        raw_results = payload.get("results", [])
        if not raw_results and result.returncode not in (0, 1):
            logger.warning(
                "semgrep exited with code %s and no results; skipping Semgrep pass. stderr: %s",
                result.returncode, (result.stderr or "")[:500],
            )
            return []

        findings: List[Finding] = []
        for raw in raw_results:
            try:
                findings.append(self._to_finding(raw))
            except Exception as exc:  # noqa: BLE001
                logger.warning("Skipping malformed semgrep result: %s", exc)
        return findings

    @staticmethod
    def _to_finding(raw: dict) -> Finding:
        extra = raw.get("extra", {})
        metadata = extra.get("metadata", {})
        start = raw.get("start", {})
        end = raw.get("end", {})

        cwe_raw = metadata.get("cwe")
        if isinstance(cwe_raw, list):
            cwe_raw = cwe_raw[0] if cwe_raw else None
        cwe_id = None
        if isinstance(cwe_raw, str):
            match = re.search(r"CWE-(\d+)", cwe_raw, re.IGNORECASE)
            cwe_id = f"CWE-{match.group(1)}" if match else None

        severity_map = {
            "ERROR": Severity.HIGH,
            "WARNING": Severity.MEDIUM,
            "INFO": Severity.LOW,
        }
        severity = severity_map.get(str(extra.get("severity", "WARNING")).upper(), Severity.MEDIUM)

        return Finding(
            finding_id=f"SEMGREP-{uuid.uuid4().hex[:8]}",
            source=FindingSource.SEMGREP,
            title=raw.get("check_id", "semgrep-finding"),
            severity=severity,
            file_path=raw.get("path"),
            line_start=start.get("line"),
            line_end=end.get("line"),
            cwe_id=cwe_id,
            description=extra.get("message", "Semgrep rule matched — see check_id for details."),
            source_snippet=extra.get("lines"),
        )


# BanditScanner

class BanditScanner:
    def __init__(self, timeout_seconds: int = 60):
        self.timeout_seconds = timeout_seconds
        self._resolved_path: Optional[str] = None
        self._resolution_attempted = False

    def _resolve_executable(self) -> Optional[str]:
        if not self._resolution_attempted:
            self._resolution_attempted = True
            self._resolved_path = shutil.which("bandit")
            if self._resolved_path is None:
                logger.warning(
                    "bandit executable not found via shutil.which('bandit'). "
                    "Run `pip install bandit` in the active environment."
                )
        return self._resolved_path

    def is_available(self) -> bool:
        exe = self._resolve_executable()
        if exe is None:
            return False
        try:
            result = subprocess.run(
                [exe, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            return False

    def scan_paths(self, paths: List[Path]) -> List[Finding]:
        if not paths:
            return []
        exe = self._resolve_executable()
        if exe is None or not self.is_available():
            logger.warning("bandit CLI unavailable; skipping Bandit pass")
            return []

        # Exit code 0 = clean, 1 = issues found; both emit valid JSON
        cmd = [exe, "-r", *[str(p) for p in paths], "-f", "json", "-q"]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_seconds)
        except subprocess.TimeoutExpired:
            logger.warning("bandit scan timed out after %ss; skipping Bandit pass", self.timeout_seconds)
            return []
        except OSError as exc:
            logger.warning("bandit invocation failed (%s); skipping Bandit pass", exc)
            return []

        try:
            payload = json.loads(result.stdout or "{}")
        except json.JSONDecodeError as exc:
            logger.warning("bandit produced unparseable JSON (%s); skipping Bandit pass", exc)
            return []

        raw_results = payload.get("results", [])
        findings: List[Finding] = []
        for raw in raw_results:
            try:
                findings.append(self._to_finding(raw))
            except Exception as exc:  # noqa: BLE001
                logger.warning("Skipping malformed bandit result: %s", exc)
        return findings

    @staticmethod
    def _to_finding(raw: dict) -> Finding:
        test_id = raw.get("test_id", "BANDIT")
        issue_text = raw.get("issue_text", "Bandit detected potential security issue.")

        cwe_id = None
        issue_cwe = raw.get("issue_cwe")
        if isinstance(issue_cwe, dict) and issue_cwe.get("id"):
            cwe_id = f"CWE-{issue_cwe['id']}"
        elif isinstance(issue_cwe, int):
            cwe_id = f"CWE-{issue_cwe}"

        severity_map = {
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
        }
        severity = severity_map.get(str(raw.get("issue_severity", "MEDIUM")).upper(), Severity.MEDIUM)

        line_num = raw.get("line_number")
        line_range = raw.get("line_range")
        line_start = line_num or (line_range[0] if line_range else None)
        line_end = (line_range[-1] if line_range else line_num) or line_start

        source = getattr(FindingSource, "BANDIT", FindingSource.MANUAL)

        return Finding(
            finding_id=f"BANDIT-{uuid.uuid4().hex[:8]}",
            source=source,
            title=f"[BANDIT] {test_id}: {issue_text}",
            severity=severity,
            file_path=raw.get("filename"),
            line_start=line_start,
            line_end=line_end,
            cwe_id=cwe_id,
            description=f"{issue_text} (Test ID: {test_id}, Confidence: {raw.get('issue_confidence', 'UNKNOWN')})",
            source_snippet=raw.get("code"),
        )


# Orchestration & deduplication

def _resolve_python_files(target: Path) -> List[Path]:
    if target.is_file():
        return [target] if target.suffix == ".py" else []
    if target.is_dir():
        return sorted(target.rglob("*.py"))
    return []


def _source_priority(finding: Finding) -> int:
    # Semgrep > Bandit > AST
    if finding.source == FindingSource.SEMGREP:
        return 3
    if "[BANDIT]" in finding.title or getattr(finding, "source", None) == getattr(FindingSource, "BANDIT", None):
        return 2
    return 1


_SEVERITY_RANK: Dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def _ranges_overlap(a: Finding, b: Finding) -> bool:
    if (a.file_path and b.file_path and Path(a.file_path).resolve() != Path(b.file_path).resolve()) or (bool(a.file_path) != bool(b.file_path)):
        return False
    if a.line_start is None or b.line_start is None:
        return a.line_start is None and b.line_start is None
    a_end = a.line_end if a.line_end is not None else a.line_start
    b_end = b.line_end if b.line_end is not None else b.line_start
    return a.line_start <= b_end and b.line_start <= a_end


def _deduplicate(findings: List[Finding]) -> List[Finding]:
    # Merge overlapping findings by severity, then source priority
    ranked = sorted(
        enumerate(findings),
        key=lambda item: (-_SEVERITY_RANK.get(item[1].severity, 0), -_source_priority(item[1]), item[0]),
    )
    survivors: List[Tuple[int, Finding]] = []
    folded_cwes: List[Set[str]] = []

    for index, finding in ranked:
        for slot, (kept_index, kept) in enumerate(survivors):
            if not _ranges_overlap(kept, finding):
                continue
            cwe = finding.cwe_id
            if cwe and cwe != kept.cwe_id and cwe not in folded_cwes[slot]:
                folded_cwes[slot].add(cwe)
                note = f"Also flagged as {cwe} by another finding on overlapping lines."
                kept = kept.model_copy(update={"description": f"{kept.description} {note}".strip()})
                survivors[slot] = (kept_index, kept)
            break
        else:
            survivors.append((index, finding))
            folded_cwes.append(set())

    return [finding for _, finding in sorted(survivors, key=lambda item: item[0])]


def scan_target(
    target_path: str,
    application_name: Optional[str] = None,
    use_semgrep: bool = True,
    use_bandit: bool = True,
    semgrep_config: str = "auto",
) -> EvidenceBundle:
    target = Path(target_path)
    python_files = _resolve_python_files(target)
    app_name = application_name or target.name or str(target)

    if not python_files:
        logger.warning("No Python files found under %s", target_path)
        return EvidenceBundle(target_application=app_name, findings=[], correlated=False, notes="No .py files found")

    # Pass 1: AST
    ast_scanner = PythonASTScanner()
    ast_findings = ast_scanner.scan_paths(python_files)
    logger.info("PythonASTScanner found %d finding(s) across %d file(s)", len(ast_findings), len(python_files))

    # Pass 2: Semgrep
    semgrep_findings: List[Finding] = []
    semgrep_ran = False
    if use_semgrep:
        semgrep_scanner = SemgrepScanner(config=semgrep_config)
        semgrep_ran = semgrep_scanner.is_available()
        semgrep_findings = semgrep_scanner.scan_paths(python_files)
        logger.info("SemgrepScanner found %d finding(s)", len(semgrep_findings))

    # Pass 3: Bandit
    bandit_findings: List[Finding] = []
    bandit_ran = False
    if use_bandit:
        bandit_scanner = BanditScanner()
        bandit_ran = bandit_scanner.is_available()
        bandit_findings = bandit_scanner.scan_paths(python_files)
        logger.info("BanditScanner found %d finding(s)", len(bandit_findings))

    combined = _deduplicate(ast_findings + semgrep_findings + bandit_findings)
    engines_active = sum([bool(ast_findings), bool(semgrep_findings), bool(bandit_findings)])
    correlated = engines_active > 1

    notes_parts = []
    if use_semgrep and not semgrep_ran:
        notes_parts.append("Semgrep CLI unavailable.")
    if use_bandit and not bandit_ran:
        notes_parts.append("Bandit CLI unavailable.")
    notes = " ".join(notes_parts) if notes_parts else None

    return EvidenceBundle(
        target_application=app_name,
        findings=combined,
        correlated=correlated,
        notes=notes,
    )