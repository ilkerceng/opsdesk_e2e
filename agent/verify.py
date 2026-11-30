"""Verify the model's claims against the repository. Runs AFTER the model, in plain Python.

A finding is ``verified`` only if at least one of its evidence items is
confirmed here:

* code: the file exists inside the repository, the line exists, and the
        snippet appears within +/-3 lines of it (whitespace-insensitive,
        secrets redacted on both sides)
* diff: the snippet appears in the (redacted) diff that was sent to the model
* test: the node id appears in the test evidence collected by trusted code

Everything else is ``unverified``, whatever the model says. Acceptance
criteria marked ``met`` without confirmed evidence become ``unknown``.
"""

from __future__ import annotations

import re
from pathlib import Path

from agent.schemas import (
    AcceptanceCriterion,
    Category,
    CriterionAssessment,
    Evidence,
    ModelFinding,
    Severity,
    TestEvidence,
    VerifiedFinding,
)
from security.secrets import SecretFinding, redact

_WINDOW = 3


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


class Verifier:
    def __init__(self, root: Path, diff_text: str, tests: TestEvidence, test_ids: set[str]) -> None:
        self.root = Path(root).resolve()
        self.diff_text = _norm(diff_text)
        self.tests = tests
        self.test_ids = test_ids  # every node id the trusted test run reported

    def _file_lines(self, ref: str) -> list[str] | None:
        from agent.workspace import is_hidden_from_reviewer

        if is_hidden_from_reviewer(ref[2:] if ref.startswith("./") else ref):
            return None  # secret files and blocked directories are never evidence
        path = (self.root / ref).resolve()
        if not path.is_relative_to(self.root) or not path.is_file():
            return None
        return redact(path.read_text(encoding="utf-8", errors="replace"))[0].splitlines()

    def check_code(self, evidence: Evidence) -> str | None:
        """Return None if confirmed, else the reason it is not."""
        lines = self._file_lines(evidence.ref)
        if lines is None:
            return f"file not found in repository: {evidence.ref}"
        # A real file is not enough: an invented line or snippet must not "verify" a finding.
        if evidence.line is None or not 1 <= evidence.line <= len(lines):
            return f"line not found in {evidence.ref}: {evidence.line}"
        snippet = _norm(redact(evidence.snippet or "")[0])  # redacted like the file lines
        if not snippet:
            return f"no snippet given for {evidence.ref}:{evidence.line}"
        window = lines[max(evidence.line - 1 - _WINDOW, 0):evidence.line + _WINDOW]
        if snippet not in _norm("\n".join(window)):
            return f"snippet not found near {evidence.ref}:{evidence.line}"
        return None

    def check(self, evidence: Evidence) -> str | None:
        if evidence.kind == "code":
            return self.check_code(evidence)
        if evidence.kind == "diff":
            if evidence.snippet and _norm(evidence.snippet) and _norm(evidence.snippet) in self.diff_text:
                return None
            return "snippet not found in the reviewed diff"
        if evidence.kind == "test":
            if self.tests.status not in ("passed", "failed"):
                return f"test evidence is {self.tests.status}; test claims cannot be confirmed"
            if evidence.ref in self.test_ids:
                return None
            return f"test {evidence.ref} not found in collected results"
        return "unknown evidence kind"

    def verify_finding(self, finding: ModelFinding) -> VerifiedFinding:
        notes, confirmed = [], 0
        if finding.file and self._file_lines(finding.file) is None:
            notes.append(f"reported file not found: {finding.file}")
        for item in finding.evidence:
            problem = self.check(item)
            if problem is None:
                confirmed += 1
                notes.append(f"confirmed {item.kind} evidence: {item.ref}" + (f":{item.line}" if item.line else ""))
            else:
                notes.append(problem)
        if not finding.evidence:
            notes.append("no evidence given")
        status = "verified" if confirmed and not any(n.startswith("reported file not found") for n in notes) else "unverified"
        return VerifiedFinding(
            id=finding.id, title=finding.title, category=finding.category, severity=finding.severity,
            file=finding.file, line=finding.line, evidence=finding.evidence, status=status,
            verification_notes=notes, source="model", recommendation=finding.recommendation,
        )

    def verify_criterion(self, assessment: CriterionAssessment, text: str) -> AcceptanceCriterion:
        problems = [p for p in (self.check(e) for e in assessment.evidence) if p]
        confirmed = len(assessment.evidence) - len(problems)
        if assessment.assessment == "met" and confirmed == 0:
            return AcceptanceCriterion(id=assessment.id, text=text, assessment="unknown", evidence=assessment.evidence,
                                       verification_note="model said 'met' without confirmed evidence; downgraded")
        note = "; ".join(problems) if problems else ""
        return AcceptanceCriterion(id=assessment.id, text=text, assessment=assessment.assessment,
                                   evidence=assessment.evidence, verification_note=note)


def deterministic_secret_findings(findings: list[SecretFinding]) -> list[VerifiedFinding]:
    """Secret-scan results become verified security findings (evidence: the deterministic rule)."""
    result = []
    for index, f in enumerate(findings, start=1):
        result.append(VerifiedFinding(
            id=f"D{index}", title=f"Secret added to the change ({f.rule_id})", category=Category.SECURITY,
            severity=Severity.HIGH, file=f.path, line=f.line,
            evidence=[Evidence(kind="diff", ref=f.path, line=f.line, snippet=f.excerpt)],
            status="verified", verification_notes=[f"deterministic secret scan, fingerprint {f.fingerprint}"],
            source="deterministic", recommendation=f.remediation,
        ))
    return result
