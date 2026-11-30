"""Deterministic dependency (supply-chain) policy check for requirements files.

Nothing is installed, downloaded or executed: the check only reads the file
and compares every requirement against security/policies.py.

Rules
-----
DEP001 BLOCK  direct URL, VCS or local path instead of an index release
DEP002 BLOCK  package index changed or added (--index-url, --extra-index-url, --find-links, --trusted-host)
DEP003 BLOCK  version not pinned exactly (==)
DEP004 BLOCK  no --hash for a pinned requirement (hash-checking mode)
DEP005 BLOCK  package not on the approved list (needs human review)
DEP006 BLOCK  internal namespace (dependency confusion risk)
DEP007 WARN   name looks like an approved or well-known package (possible typosquat)
DEP008 BLOCK  editable install (-e)

A look-alike name (DEP007) is only a WARNING: similarity alone does not
prove bad intent (``httpx`` and ``httpx2`` are both legitimate). What blocks
an unknown look-alike is that it is not approved (DEP005).
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from security.policies import (
    APPROVED_PACKAGES,
    INTERNAL_NAMESPACES,
    LOOKALIKE_THRESHOLD,
    TRUSTED_INDEX,
    WELL_KNOWN_PACKAGES,
)

BLOCK = "BLOCK"
WARN = "WARN"
PASS = "PASS"

_HASH_OPTION = re.compile(r"\s--hash=(\S+)")
_INDEX_OPTIONS = ("--index-url", "-i", "--extra-index-url", "--find-links", "-f", "--trusted-host")


@dataclass(frozen=True)
class DependencyFinding:
    rule_id: str
    severity: str  # BLOCK | WARN
    line: int
    package: str
    message: str
    explanation: str

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class DependencyCheckResult:
    source: str
    findings: list[DependencyFinding] = field(default_factory=list)
    packages: list[str] = field(default_factory=list)

    @property
    def blocking(self) -> list[DependencyFinding]:
        return [f for f in self.findings if f.severity == BLOCK]

    @property
    def warnings(self) -> list[DependencyFinding]:
        return [f for f in self.findings if f.severity == WARN]

    @property
    def decision(self) -> str:
        return BLOCK if self.blocking else PASS

    def rule_ids(self) -> set[str]:
        return {f.rule_id for f in self.findings}


@dataclass(frozen=True)
class _Line:
    number: int
    text: str  # logical line, continuations joined, comment removed


def _logical_lines(content: str) -> list[_Line]:
    lines: list[_Line] = []
    buffer, start = "", 0
    for number, raw in enumerate(content.splitlines(), start=1):
        stripped = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if not buffer:
            start = number
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        buffer += stripped
        if buffer.strip():
            lines.append(_Line(start, buffer.strip()))
        buffer = ""
    if buffer.strip():
        lines.append(_Line(start, buffer.strip()))
    return lines


def _similar(name: str, candidates: frozenset[str]) -> tuple[str, float] | None:
    best: tuple[str, float] | None = None
    for candidate in sorted(candidates):
        if candidate == name:
            continue
        ratio = difflib.SequenceMatcher(None, name, candidate).ratio()
        if ratio >= LOOKALIKE_THRESHOLD and (best is None or ratio > best[1]):
            best = (candidate, ratio)
    return best


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #


def _check_option_line(line: _Line) -> list[DependencyFinding]:
    findings = []
    option = line.text.split()[0]
    value = line.text.split(None, 1)[1].strip() if " " in line.text else ""
    if option in ("-e", "--editable"):
        findings.append(DependencyFinding(
            "DEP008", BLOCK, line.number, value, "Editable install (-e).",
            "Editable installs point at a local or VCS checkout that is not pinned or verified.",
        ))
    elif option in _INDEX_OPTIONS:
        if option in ("--index-url", "-i") and value.rstrip("/") == TRUSTED_INDEX:
            return findings
        findings.append(DependencyFinding(
            "DEP002", BLOCK, line.number, value, f"Package source changed: {option} {value}".strip(),
            "Only the trusted index may be used. An extra index lets pip pick a package from whichever "
            "index offers the highest version, which is how dependency confusion works.",
        ))
    elif option.startswith("-r") or option.startswith("-c"):
        findings.append(DependencyFinding(
            "DEP001", BLOCK, line.number, value, f"Nested requirements/constraints file: {line.text}",
            "Nested files are not reviewed by this check; inline the requirements instead.",
        ))
    return findings


def _check_internal_namespace(line: _Line, name: str) -> list[DependencyFinding]:
    """DEP006: internal package names must never resolve from a public index.

    ``name`` is expected in canonical form (lower case, ``-`` separators).
    """
    if not name.startswith(INTERNAL_NAMESPACES):
        return []
    return [DependencyFinding(
        "DEP006", BLOCK, line.number, name, f"'{name}' uses a reserved internal namespace.",
        "Dependency confusion risk: anyone can publish a package with an internal name on a public index, "
        "and pip may then install that outsider's code instead of the internal package, especially when "
        "it carries a higher version number.",
    )]


def _check_requirement(line: _Line) -> tuple[str | None, list[DependencyFinding]]:
    findings: list[DependencyFinding] = []
    spec = _HASH_OPTION.sub("", " " + line.text).strip()
    has_hash = bool(_HASH_OPTION.search(" " + line.text))

    if re.match(r"^(?:git\+|hg\+|svn\+|bzr\+|https?://|file:|\.{0,2}/)", spec):
        findings.append(DependencyFinding(
            "DEP001", BLOCK, line.number, spec, "Direct URL / VCS / local path requirement.",
            "The code comes from outside the trusted index and cannot be matched to an approved release.",
        ))
        return None, findings
    try:
        requirement = Requirement(spec)
    except InvalidRequirement as exc:
        findings.append(DependencyFinding(
            "DEP001", BLOCK, line.number, spec, f"Unparseable requirement: {exc}",
            "Anything the checker cannot parse is treated as unsafe.",
        ))
        return None, findings

    name = canonicalize_name(requirement.name)
    if requirement.url:
        findings.append(DependencyFinding(
            "DEP001", BLOCK, line.number, name, f"Direct URL requirement: {requirement.url}",
            "The code comes from outside the trusted index and cannot be matched to an approved release.",
        ))

    specifiers = list(requirement.specifier)
    if not requirement.url and not (len(specifiers) == 1 and specifiers[0].operator == "=="
                                    and "*" not in specifiers[0].version):
        findings.append(DependencyFinding(
            "DEP003", BLOCK, line.number, name, f"Version not pinned exactly: '{requirement.specifier or 'any'}'.",
            "Unpinned versions let a new (possibly compromised) release be installed without review.",
        ))
    elif not requirement.url and not has_hash:
        findings.append(DependencyFinding(
            "DEP004", BLOCK, line.number, name, "Pinned without --hash.",
            "Without hashes pip accepts any file published under that version number; hashes make pip "
            "reject a file that differs from the reviewed one.",
        ))

    findings.extend(_check_internal_namespace(line, name))

    if name not in APPROVED_PACKAGES:
        findings.append(DependencyFinding(
            "DEP005", BLOCK, line.number, name, f"'{name}' is not on the approved package list.",
            "New dependencies need a human review (maintainer, popularity, source, licence) before they "
            "are added to security/policies.py:APPROVED_PACKAGES.",
        ))

    # Approved names were already reviewed by a human; only unknown names are compared.
    lookalike = None if name in APPROVED_PACKAGES else _similar(name, APPROVED_PACKAGES | WELL_KNOWN_PACKAGES)
    if lookalike is not None:
        target, ratio = lookalike
        findings.append(DependencyFinding(
            "DEP007", WARN, line.number, name,
            f"'{name}' looks like '{target}' (similarity {ratio:.2f}).",
            "Possible typosquat. Similarity alone is NOT proof of bad intent: many legitimate packages have "
            "similar names. Verify the publisher, project page and release history.",
        ))
    return name, findings


def check_requirements_text(content: str, source: str = "<text>") -> DependencyCheckResult:
    result = DependencyCheckResult(source=source)
    for line in _logical_lines(content):
        if line.text.startswith("-"):
            result.findings.extend(_check_option_line(line))
            continue
        name, findings = _check_requirement(line)
        if name:
            result.packages.append(name)
        result.findings.extend(findings)
    return result


def check_requirements_file(path: str | Path) -> DependencyCheckResult:
    path = Path(path)
    return check_requirements_text(path.read_text(encoding="utf-8"), source=path.as_posix())
