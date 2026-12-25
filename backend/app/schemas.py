from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional, Dict

from pydantic import BaseModel, Field, field_validator


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingSource(str, Enum):
    SEMGREP = "semgrep"
    ZAP = "zap"
    FUZZING = "fuzzing"
    MANUAL = "manual"


class VerificationVerdict(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_RUN = "NOT_RUN"


class RemediationStatus(str, Enum):
    PENDING = "PENDING"
    REASONING_IN_PROGRESS = "REASONING_IN_PROGRESS"
    PATCH_GENERATED = "PATCH_GENERATED"
    PATCH_INVALID = "PATCH_INVALID"
    VERIFYING = "VERIFYING"
    VERIFIED = "VERIFIED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    ESCALATED = "ESCALATED"


class Finding(BaseModel):
    finding_id: str = Field(..., description="Stable unique identifier for this finding")
    source: FindingSource = Field(..., description="Tool that produced this finding")
    title: str = Field(..., description="Short human-readable title")
    severity: Severity = Field(..., description="Normalized severity classification")
    file_path: Optional[str] = Field(None, description="Path to the affected source file")
    line_start: Optional[int] = Field(None, ge=0, description="First affected line number")
    line_end: Optional[int] = Field(None, ge=0, description="Last affected line number")
    cwe_id: Optional[str] = Field(None, description="CWE identifier")
    description: str = Field(..., description="Scanner-provided description")
    source_snippet: Optional[str] = Field(None, description="Surrounding source code context")

    @field_validator("line_end")
    @classmethod
    def end_not_before_start(cls, v: Optional[int], info) -> Optional[int]:
        line_start = info.data.get("line_start")
        if v is not None and line_start is not None and v < line_start:
            raise ValueError("line_end must be greater than or equal to line_start")
        return v

    @field_validator("cwe_id")
    @classmethod
    def cwe_id_format(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        normalized = v.strip().upper()
        if not normalized.startswith("CWE-"):
            normalized = f"CWE-{normalized}"
        return normalized


class EvidenceBundle(BaseModel):
    target_application: str = Field(..., description="Name of the scanned application")
    findings: List[Finding] = Field(default_factory=list)
    correlated: bool = Field(default=False)
    notes: Optional[str] = Field(None)

    @property
    def total_findings(self) -> int:
        return len(self.findings)


class TestCase(BaseModel):
    name: str = Field(..., description="Pytest function name; must start with 'test_'")
    code: str = Field(..., description="Python source for the test function")
    purpose: str = Field(default="security_verification")

    @field_validator("name")
    @classmethod
    def name_must_start_with_test(cls, v: str) -> str:
        if not v.startswith("test_"):
            raise ValueError(f"TestCase.name must start with 'test_', got: {v!r}")
        return v


class RemediationOutput(BaseModel):
    root_cause: str = Field(..., description="Technical explanation of root cause")
    cwe_id: str = Field(..., description="CWE identifier")
    severity_label: Severity = Field(..., description="LLM-assessed severity")
    confidence: float = Field(..., ge=0.0, le=1.0)
    attack_scenario: str = Field(..., description="Exploit narrative")
    patch_diff: str = Field(..., description="Unified git diff")
    patch_explanation: str = Field(..., description="Patch explanation")
    patched_code: Optional[str] = Field(None, description="Complete fixed Python source file")
    test_cases: List[TestCase] = Field(default_factory=list)

    @field_validator("patch_diff")
    @classmethod
    def patch_diff_must_be_unified_format(cls, v: str) -> str:
        if "---" not in v or "+++" not in v or "@@" not in v:
            raise ValueError("patch_diff must be a valid unified diff")
        return v


class VerificationResult(BaseModel):
    verdict: VerificationVerdict = Field(..., description="PASS/FAIL/ERROR/NOT_RUN")
    tests_passed: int = Field(default=0, ge=0)
    tests_failed: int = Field(default=0, ge=0)
    log_excerpt: Optional[str] = Field(None)
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def total_tests(self) -> int:
        return self.tests_passed + self.tests_failed


class RemediationRecord(BaseModel):
    finding: Finding = Field(..., description="Original finding")
    reasoning: Optional[RemediationOutput] = Field(None)
    verification: Optional[VerificationResult] = Field(None)
    status: RemediationStatus = Field(default=RemediationStatus.PENDING)
    retry_count: int = Field(default=0, ge=0)
    timings: Dict[str, float] = Field(default_factory=dict, description="Stage execution times in seconds")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AnalyzeResponse(BaseModel):
    target_application: str = Field(...)
    total_findings: int = Field(..., ge=0)
    verified_count: int = Field(default=0, ge=0)
    failed_count: int = Field(default=0, ge=0)
    current_action: Optional[str] = Field(None, description="Live micro-status of what the pipeline is doing")
    records: List[RemediationRecord] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))