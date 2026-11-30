"""Report schemas.

Two layers:

* ``ModelReview`` is the ONLY thing the model produces (structured output).
  It is validated strictly: unknown fields, wrong types or missing fields
  reject the whole response.
* ``ReviewReport`` is assembled by trusted Python. It combines the model's
  review (after verification) with evidence the model cannot change: the
  diff, the acceptance criteria, test results, deterministic checks, usage.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Category(StrEnum):
    CORRECTNESS = "correctness"
    SECURITY = "security"
    TESTS = "tests"
    ARCHITECTURE = "architecture"
    MAINTAINABILITY = "maintainability"


# --------------------------------------------------------------------------- #
# Model output (structured output schema sent to the SDK)
# --------------------------------------------------------------------------- #


class Evidence(Strict):
    """Something a reviewer can check. Trusted code verifies it after the run."""

    kind: Literal["code", "diff", "test"]
    # An empty or whitespace-only reference is not evidence.
    ref: str = Field(pattern=r"\S", description="code/diff: repo-relative file path; test: pytest node id")
    line: int | None = Field(default=None, ge=1, description="code: 1-based line in the CURRENT file")
    snippet: str | None = Field(default=None, max_length=400,
                                description="code/diff: exact text copied from that line (or the diff)")


class ModelFinding(Strict):
    id: str = Field(pattern=r"^F[0-9]{1,3}$")
    title: str = Field(min_length=5, max_length=200)
    category: Category
    severity: Severity
    file: str | None = None
    line: int | None = Field(default=None, ge=1)
    evidence: list[Evidence] = Field(default_factory=list)
    recommendation: str = ""


class CriterionAssessment(Strict):
    id: str = Field(pattern=r"^AC[0-9]{1,2}$")
    assessment: Literal["met", "not_met", "unknown"]
    evidence: list[Evidence] = Field(default_factory=list)
    note: str = ""


class HumanReviewItem(Strict):
    topic: str = Field(min_length=3)
    reason: str = Field(min_length=3)


class ModelReview(Strict):
    summary: str = Field(min_length=10, max_length=2000)
    acceptance_criteria: list[CriterionAssessment]
    findings: list[ModelFinding]
    human_review_required: list[HumanReviewItem] = Field(default_factory=list)


def model_output_schema() -> dict:
    """JSON Schema passed to the SDK as output_format."""
    return ModelReview.model_json_schema()


# --------------------------------------------------------------------------- #
# Final report (assembled by trusted code)
# --------------------------------------------------------------------------- #


class ChangeInfo(Strict):
    id: str
    mode: Literal["git-range", "working-tree"]
    base: str
    head: str
    base_sha: str
    head_sha: str | None
    diff_sha256: str
    diff_truncated: bool
    excluded_files: list[str]


class ReviewedFile(Strict):
    path: str
    status: str
    additions: int | None
    deletions: int | None
    sent_to_model: bool


class AcceptanceCriterion(Strict):
    id: str
    text: str
    assessment: Literal["met", "not_met", "unknown"]
    evidence: list[Evidence]
    verification_note: str = ""


class TestEvidence(Strict):
    __test__ = False  # not a pytest test class

    status: Literal["passed", "failed", "missing", "invalid", "error"]
    source: str
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    regressions: list[str] = Field(default_factory=list)
    expected_lab_failures: list[str] = Field(default_factory=list)
    detail: str = ""


class VerifiedFinding(Strict):
    id: str
    title: str
    category: Category
    severity: Severity
    file: str | None
    line: int | None
    evidence: list[Evidence]
    status: Literal["verified", "unverified"]
    verification_notes: list[str]
    source: Literal["model", "deterministic"]
    recommendation: str = ""


class RecommendedFix(Strict):
    finding_id: str
    summary: str
    file: str | None = None


class DeterministicCheck(Strict):
    name: str
    decision: str
    detail: str


class Usage(Strict):
    mode: Literal["mock", "live"]
    model: str | None = None
    num_turns: int = 0
    duration_ms: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0
    cost_usd: float = 0.0
    max_budget_usd: float | None = None
    max_turns: int | None = None
    permission_denials: int = 0
    hook_denials: list[str] = Field(default_factory=list)


class CIGate(Strict):
    """The CI quality gate's decision, copied verbatim from reports/ci/decision.json. Read-only here."""

    decision: Literal["PASS", "BLOCK"]
    source: str
    gates: dict[str, Literal["PASS", "BLOCK"]]
    reasons: list[str]
    note: str = "Decided by deterministic CI gates. Nothing in this AI review can change it."


class ReviewReport(Strict):
    schema_version: Literal["1"] = "1"
    generated_at: str
    incident_id: str
    change: ChangeInfo
    reviewed_files: list[ReviewedFile]
    acceptance_criteria: list[AcceptanceCriterion]
    test_evidence: TestEvidence
    deterministic_checks: list[DeterministicCheck]
    security_findings: list[VerifiedFinding]
    verified_issues: list[VerifiedFinding]
    unverified_claims: list[VerifiedFinding]
    recommended_fixes: list[RecommendedFix]
    human_review_required: list[HumanReviewItem]
    model_summary: str
    policy: dict
    usage: Usage
    ci_gate: CIGate | None = None
    disclaimer: str = (
        "Advisory AI review. It does not replace the deterministic CI gate (tests, secret scan, dependency "
        "policy): those decide PASS/BLOCK. 'verified' means trusted code confirmed that the cited evidence exists "
        "in the reviewed revision; it does NOT prove the model's conclusion. Read every finding before acting."
    )
