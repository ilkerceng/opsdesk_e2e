"""Throw-away Git repository for review tests: a copy of this project plus a demo change.

    main             the project as it is
    demo/notifier    + scenarios/security_cases/secret_exposure/risky_change.patch (+ an excluded .env)
    .worktrees/review   worktree with demo/notifier checked out

Commits happen only inside the temporary copy, never in this repository.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from sqlalchemy.orm import Session

from app.database import PROJECT_ROOT, create_db_engine, init_db
from app.seed import seed_if_empty

RISKY_PATCH = PROJECT_ROOT / "scenarios" / "security_cases" / "secret_exposure" / "risky_change.patch"
GIT = ["git", "-c", "user.name=lab", "-c", "user.email=lab@example.invalid", "-c", "commit.gpgsign=false"]
IGNORE = shutil.ignore_patterns(".git", ".venv", "var", "__pycache__", ".pytest_cache", ".worktrees", "reports",
                                ".env", ".env.*")


SCENARIO_PATCHES = (
    RISKY_PATCH,
    PROJECT_ROOT / "scenarios" / "security_cases" / "ci" / "secret_change.patch",
    PROJECT_ROOT / "scenarios" / "security_cases" / "ci" / "safe_change.patch",
)


def _run(cmd: list[str], cwd: Path) -> None:
    subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True, stdin=subprocess.DEVNULL)


def strip_applied_scenarios(root: Path) -> None:
    """If the checked-out change already contains a training patch (e.g. CI on PR B1), take it out of the copy.

    The fixtures build their own branches from a clean `main`; a pre-applied patch would make that fail and
    hide the change's real problems behind fixture errors.
    """
    for patch in SCENARIO_PATCHES:
        reverse = subprocess.run(["git", "apply", "--reverse", "--check", str(patch)], cwd=root, capture_output=True)
        if reverse.returncode == 0:
            _run(["git", "apply", "--reverse", str(patch)], root)


def build_demo_repo(base: Path) -> dict:
    root = base / "opsdesk_e2e"
    shutil.copytree(PROJECT_ROOT, root, ignore=IGNORE)
    strip_applied_scenarios(root)
    _run(["git", "init", "-q", "-b", "main"], root)
    _run(["git", "add", "-A"], root)
    _run([*GIT, "commit", "-q", "-m", "start"], root)
    _run(["git", "switch", "-q", "-c", "demo/notifier"], root)
    _run(["git", "apply", str(RISKY_PATCH)], root)
    (root / ".env").write_text("NOT_FOR_THE_MODEL=1\n")  # changed but excluded from what the model sees
    _run(["git", "add", "-A"], root)
    _run(["git", "add", "-f", ".env"], root)  # force only this one: other ignored local files must stay out
    _run([*GIT, "commit", "-q", "-m", "OPS-201 WIP: add notifier"], root)
    _run(["git", "switch", "-q", "main"], root)
    _run(["git", "worktree", "add", "-q", ".worktrees/review", "demo/notifier"], root)
    engine = create_db_engine(root / "var" / "opsdesk.db")
    init_db(engine)
    with Session(engine) as session:
        seed_if_empty(session)
    engine.dispose()
    results = root / "var" / "test-results.json"
    results.write_text(json.dumps({"tool": "verify_start_state", "results": [
        {"nodeid": "tests/test_api.py::test_critical_filter_matches_shift_dashboard", "outcome": "failed", "labs": ["ops201"]},
        {"nodeid": "tests/test_api.py::test_unsupported_severity_is_rejected", "outcome": "failed", "labs": ["ops201"]},
        {"nodeid": "tests/test_api.py::test_list_without_filter_returns_all_incidents_ordered_by_id", "outcome": "passed", "labs": []},
    ]}))
    return {"root": root, "worktree": root / ".worktrees" / "review", "results": results}
