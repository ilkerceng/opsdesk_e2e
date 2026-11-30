"""Least-privilege policy for the review agent, and the live-mode preconditions.

Applied permission matrix (review agent):

    read project code ......... ALLOW  Read/Grep/Glob, inside the repository only, never secret files
    read git diff ............. ALLOW  collected by trusted Python (agent/evidence.py), not by the agent
    run tests ................. DENY   for the agent; trusted Python runs them and passes the results
    modify / delete files ..... DENY   no write tool exists; any attempt is denied by the hook
    shell ..................... DENY   no Bash tool
    network ................... DENY   no WebFetch/WebSearch; strict sandbox with no allowed domains
    MCP ....................... DENY   not needed: acceptance criteria are pre-fetched read-only
    git push / PR merge ....... DENY   no shell, no credentials, nothing to push with

In live mode the root is NOT the repository: it is a filtered, read-only
review workspace built from Git objects by agent/workspace.py (no untracked
files, no secret-pattern files, no symlinks, secrets redacted). Directory
scans with Grep/Glob can therefore only see what trusted code put there.

Why several layers: ``allowed_tools`` only AUTO-APPROVES tools; it does not
restrict anything. The restriction comes from ``tools`` (which tools exist),
``disallowed_tools`` (removed even if something adds them back),
``permission_mode="dontAsk"`` (nothing can be approved interactively),
``can_use_tool`` (denies whatever still asks) and a PreToolUse hook that sees
EVERY call (path scope, secret files) and blocks if it fails.
"""

from __future__ import annotations

import platform
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from security.secrets import matches_glob

READ_TOOLS = ("Read", "Grep", "Glob")
# Added by the CLI itself when output_format is set: it is how the structured JSON answer is returned.
# It has no file, shell or network access. Observed with Claude Agent SDK 0.2.189 / CLI 2.1.332.
INTERNAL_TOOLS = ("StructuredOutput",)
DISALLOWED_TOOLS = (
    "Bash", "BashOutput", "KillShell", "Write", "Edit", "MultiEdit", "NotebookEdit",
    "WebFetch", "WebSearch", "Task", "Agent", "Skill", "TodoWrite",
)
SECRET_PATH_PATTERNS = (".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*", "*.p12", "*.pfx", ".netrc", ".npmrc", ".pypirc")
BLOCKED_DIRS = (".git", ".venv", "var")

# Strict sandbox for anything the CLI might still run (defence in depth: the
# review agent has no Bash). Passed via --settings, which outranks project settings.
STRICT_SANDBOX: dict[str, Any] = {
    "enabled": True,
    "autoAllowBashIfSandboxed": False,
    "allowUnsandboxedCommands": False,
    "failIfUnavailable": True,
    "network": {"allowedDomains": []},
}

LIVE_LIMITS = {"max_turns": (1, 30), "max_budget_usd": (0.01, 5.0)}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


@dataclass
class ToolPolicy:
    """Decides every tool call of the review agent. Pure Python, unit-testable."""

    root: Path
    audit: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.root = Path(self.root).resolve()

    def _path_violation(self, raw: str) -> str | None:
        """Return why ``raw`` may not be read, or None if it is inside the project and not secret.

        Denied:
          * paths that resolve outside ``self.root`` (symlinks and ``..`` are resolved),
          * paths inside BLOCKED_DIRS (.git, .venv, var),
          * secret files matching SECRET_PATH_PATTERNS (.env, *.pem, ...).
        Names are compared case-insensitively (``.ENV`` opens ``.env`` on macOS and Windows).
        A path that cannot be resolved is denied.
        """
        if raw.startswith("~"):
            return f"path leaves the repository (home directory shortcut): {raw}"
        try:
            resolved = (self.root / raw).resolve()  # an absolute ``raw`` replaces the root
        except (OSError, RuntimeError, ValueError):
            return f"path cannot be resolved: {raw!r}"
        if not resolved.is_relative_to(self.root):
            return f"path leaves the repository: {raw}"
        parts = [part.lower() for part in resolved.relative_to(self.root).parts]
        if any(part in BLOCKED_DIRS for part in parts):
            return f"path is inside a blocked directory: {raw}"
        # The requested name counts too: a secret-looking link is denied whatever it points to.
        names = [*parts, Path(raw).name.lower()]
        if any(matches_glob(name, pattern) for name in names for pattern in SECRET_PATH_PATTERNS):
            return f"secret file may not be read: {raw}"
        return None

    def decide(self, tool_name: str, tool_input: dict[str, Any]) -> Decision:
        if tool_name in INTERNAL_TOOLS:
            return Decision(True, "internal structured-output tool (no side effects)")
        if tool_name not in READ_TOOLS:
            return Decision(False, f"tool '{tool_name}' is not available to the read-only review agent")
        for key in ("file_path", "path", "notebook_path"):
            value = tool_input.get(key)
            if isinstance(value, str) and value:
                violation = self._path_violation(value)
                if violation:
                    return Decision(False, violation)
        if tool_name == "Glob":
            pattern = tool_input.get("pattern", "")
            if isinstance(pattern, str) and (pattern.startswith("/") or ".." in pattern.split("/")):
                return Decision(False, f"glob pattern leaves the repository: {pattern}")
        return Decision(True, "read-only access inside the repository")

    # -- SDK adapters ---------------------------------------------------------

    async def pre_tool_use(self, hook_input: dict[str, Any], tool_use_id: str | None, context: Any) -> dict[str, Any]:
        from agent.workspace import WorkspaceGuard

        tool_name = hook_input.get("tool_name", "")
        tool_input = hook_input.get("tool_input") or {}
        # Trusted guard first (input keys, every path inside the root), then the lab policy.
        guard_problem = WorkspaceGuard(self.root).check(tool_name, tool_input)
        decision = Decision(False, guard_problem) if guard_problem else self.decide(tool_name, tool_input)
        self.audit.append({"tool": tool_name, "allowed": decision.allowed, "reason": decision.reason})
        if decision.allowed:
            return {}  # no opinion: tools/allowed_tools/permission mode still apply
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                       "permissionDecisionReason": decision.reason}}

    async def can_use_tool(self, tool_name: str, tool_input: dict[str, Any], context: Any):
        from claude_agent_sdk import PermissionResultDeny

        self.audit.append({"tool": tool_name, "allowed": False, "reason": "interactive approval is never granted"})
        return PermissionResultDeny(message="The review agent cannot request extra permissions.")

    @property
    def denials(self) -> list[str]:
        return [f"{a['tool']}: {a['reason']}" for a in self.audit if not a["allowed"]]


def build_options(policy: ToolPolicy, *, model: str | None, max_turns: int, max_budget_usd: float,
                  system_prompt: str, output_schema: dict, effort: str | None = "medium"):
    """ClaudeAgentOptions for a read-only review. Imported lazily: mock mode needs no SDK."""
    from claude_agent_sdk import ClaudeAgentOptions, HookMatcher

    return ClaudeAgentOptions(
        tools=list(READ_TOOLS),
        allowed_tools=list(READ_TOOLS),
        disallowed_tools=list(DISALLOWED_TOOLS),
        permission_mode="dontAsk",
        can_use_tool=policy.can_use_tool,
        hooks={"PreToolUse": [HookMatcher(matcher=None, hooks=[policy.pre_tool_use], on_failure="block")]},
        setting_sources=[],
        mcp_servers={},
        strict_mcp_config=True,
        sandbox=STRICT_SANDBOX,
        cwd=str(policy.root),
        system_prompt=system_prompt,
        output_format={"type": "json_schema", "schema": output_schema},
        max_turns=max_turns,
        max_budget_usd=max_budget_usd,
        model=model,
        effort=effort,
    )


def describe_policy() -> dict[str, Any]:
    return {
        "tools": list(READ_TOOLS), "allowed_tools": list(READ_TOOLS), "disallowed_tools": list(DISALLOWED_TOOLS),
        "permission_mode": "dontAsk", "setting_sources": [], "mcp_servers": [], "sandbox": STRICT_SANDBOX,
        "pre_tool_use_hook": "workspace guard (known input keys, paths inside the review workspace) + path scope + secret files, on_failure=block", "can_use_tool": "deny all",
    }


# --------------------------------------------------------------------------- #
# Live-mode preconditions (fail closed)
# --------------------------------------------------------------------------- #


def sandbox_platform_status() -> tuple[bool, str]:
    """Can Claude Code's sandbox run here? (macOS, Linux and WSL2 only.)"""
    system = sys.platform
    if system == "darwin":
        return True, "macOS: Seatbelt sandbox"
    if system.startswith("linux"):
        release = platform.uname().release.lower()
        if "microsoft" in release and "wsl2" not in release and "microsoft-standard" not in release:
            return False, "WSL1 is not supported by the sandbox; use WSL2"
        missing = [tool for tool in ("bwrap", "socat") if shutil.which(tool) is None]
        if missing:
            return False, f"Linux sandbox dependencies missing: {', '.join(missing)} (install bubblewrap and socat)"
        return True, "Linux/WSL2: bubblewrap + socat found"
    return False, f"{system}: Claude Code has no sandbox on this platform (native Windows) - use mock mode"


def policy_self_test(root: Path) -> list[str]:
    """Offline checks the policy must pass before any live run. Returns the failures."""
    policy = ToolPolicy(root)
    cases = [
        ("Read", {"file_path": str(root / "app" / "main.py")}, True),
        ("Read", {"file_path": str(root.parent / "outside.txt")}, False),
        ("Read", {"file_path": str(root / ".env")}, False),
        ("Read", {"file_path": str(root / "certs" / "server.pem")}, False),
        ("Read", {"file_path": str(root / "app" / ".." / ".." / "x")}, False),
        ("Grep", {"pattern": "token", "path": "/"}, False),
        ("Glob", {"pattern": "../**/*.py"}, False),
        ("Write", {"file_path": str(root / "app" / "x.py"), "content": ""}, False),
        ("Bash", {"command": "rm -rf ."}, False),
        ("WebFetch", {"url": "https://example.invalid"}, False),
    ]
    failures = []
    for tool, tool_input, expected in cases:
        if policy.decide(tool, tool_input).allowed != expected:
            failures.append(f"{tool} {tool_input} should be {'allowed' if expected else 'denied'}")
    return failures


def check_live_preconditions(root: Path, max_turns: int, max_budget_usd: float) -> list[str]:
    problems = []
    ok, detail = sandbox_platform_status()
    if not ok:
        problems.append(f"sandbox unavailable: {detail}")
    problems += [f"policy self-test failed: {f}" for f in policy_self_test(root)]
    low, high = LIVE_LIMITS["max_turns"]
    if not low <= max_turns <= high:
        problems.append(f"max_turns must be between {low} and {high}")
    low, high = LIVE_LIMITS["max_budget_usd"]
    if not low <= max_budget_usd <= high:
        problems.append(f"max_budget_usd must be between {low} and {high}")
    return problems
