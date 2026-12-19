"""Every third-party action in .github/workflows must be pinned to a commit SHA.

A mutable tag (``@v4``) or branch (``@main``) lets whoever controls the upstream
repository change the code that runs in our jobs -- including jobs that hold
``contents: write`` on the feed Sentinel trusts. A 40-character commit SHA is
immutable. The trailing ``# vX.Y.Z`` comment records which release the SHA is,
so humans and update tooling can tell what is pinned.

Local actions (``./path``) live in this repository and are exempt.
"""

import re
from collections import Counter
from pathlib import Path

import pytest
import yaml

WORKFLOW_DIR = Path(__file__).resolve().parent.parent / ".github" / "workflows"

SHA_PIN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[^@\s]+)?@[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"^#\s*v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?(?:\s|$)")
USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<value>[\"']?[^\s\"'#]+[\"']?)\s*(?P<comment>#.*)?$")


def check_uses(value, comment):
    """Return a list of problems with one ``uses:`` reference (empty if OK)."""
    if value.startswith("./"):
        return []
    problems = []
    if not SHA_PIN.match(value):
        problems.append(f"{value!r} is not pinned to a 40-character commit SHA")
    if not comment or not VERSION_COMMENT.match(comment.strip()):
        problems.append(f"{value!r} has no '# vX.Y.Z' version comment")
    return problems


def parsed_uses(doc):
    """All ``uses`` values a workflow actually declares, from the parsed YAML."""
    found = []
    for job in ((doc or {}).get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        if "uses" in job:  # reusable workflow call
            found.append(str(job["uses"]))
        for step in job.get("steps") or []:
            if isinstance(step, dict) and "uses" in step:
                found.append(str(step["uses"]))
    return found


def line_uses(text):
    """(value, comment, line number) for every ``uses:`` line in the raw text."""
    found = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = USES_LINE.match(line)
        if m:
            found.append((m.group("value").strip("\"'"), m.group("comment"), lineno))
    return found


def workflow_problems(text):
    """Problems for a whole workflow file's text."""
    declared = Counter(parsed_uses(yaml.safe_load(text)))
    lines = [u for u in line_uses(text) if u[0] in declared]
    problems = []
    # Comments are invisible to the YAML parser, so the check reads raw lines.
    # Cross-check against the parsed document so a `uses:` written in a form the
    # line scan cannot see (flow mapping, multi-line scalar) fails instead of
    # silently escaping the check.
    if Counter(v for v, _, _ in lines) != declared:
        problems.append(
            f"could not match every declared uses: to a single 'uses: <ref> # vX.Y.Z' line; "
            f"declared={sorted(declared.elements())} seen={sorted(v for v, _, _ in lines)}"
        )
    for value, comment, lineno in lines:
        problems.extend(f"line {lineno}: {p}" for p in check_uses(value, comment))
    return problems


# --- unit cases -------------------------------------------------------------

GOOD_SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"


@pytest.mark.parametrize(
    "value, comment, ok",
    [
        pytest.param(f"actions/checkout@{GOOD_SHA}", "# v7.0.1", True, id="valid-pin"),
        pytest.param("actions/checkout@v4", "# v4.2.2", False, id="tag-pin"),
        pytest.param("actions/checkout@main", "# v7.0.1", False, id="branch-pin"),
        pytest.param("actions/checkout@3d3c42e", "# v7.0.1", False, id="short-sha"),
        pytest.param(f"actions/checkout@{GOOD_SHA}", None, False, id="missing-comment"),
        pytest.param(f"actions/checkout@{GOOD_SHA}", "# v7", False, id="major-only-comment"),
        pytest.param(f"actions/checkout@{GOOD_SHA}", "# pinned", False, id="non-version-comment"),
        pytest.param(f"actions/checkout@{GOOD_SHA.upper()}", "# v7.0.1", False, id="uppercase-sha"),
        pytest.param(f"owner/repo/.github/workflows/x.yml@{GOOD_SHA}", "# v1.2.3", True, id="reusable-workflow"),
        pytest.param("./.github/actions/local", None, True, id="local-action-exempt"),
    ],
)
def test_check_uses(value, comment, ok):
    assert (check_uses(value, comment) == []) is ok


def _wf(uses_line):
    return f"on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - {uses_line}\n"


def test_workflow_valid_pin_passes():
    assert workflow_problems(_wf(f"uses: actions/checkout@{GOOD_SHA} # v7.0.1")) == []


def test_workflow_quoted_pin_passes():
    assert workflow_problems(_wf(f"uses: 'actions/checkout@{GOOD_SHA}' # v7.0.1")) == []


def test_workflow_tag_pin_fails():
    assert workflow_problems(_wf("uses: actions/checkout@v4"))


def test_workflow_missing_comment_fails():
    assert workflow_problems(_wf(f"uses: actions/checkout@{GOOD_SHA}"))


def test_workflow_flow_style_cannot_escape():
    text = _wf("{name: x, uses: actions/checkout@v4}")
    assert any("could not match" in p for p in workflow_problems(text))


def test_workflow_reusable_job_is_checked():
    text = "on: push\njobs:\n  call:\n    uses: owner/repo/.github/workflows/x.yml@main\n"
    assert workflow_problems(text)


# --- the real workflows -----------------------------------------------------

WORKFLOWS = sorted(WORKFLOW_DIR.glob("*.yml")) + sorted(WORKFLOW_DIR.glob("*.yaml"))


def test_workflows_exist():
    assert WORKFLOWS, f"no workflow files found under {WORKFLOW_DIR}"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_actions_are_sha_pinned(path):
    problems = workflow_problems(path.read_text())
    assert not problems, f"{path.name}:\n  " + "\n  ".join(problems)
