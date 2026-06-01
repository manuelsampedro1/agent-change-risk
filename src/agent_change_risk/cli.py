from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class ChangedFile:
    path: str
    status: str
    additions: int
    deletions: int


@dataclass(frozen=True)
class RiskPacket:
    schema_version: str
    title: str
    risk_level: str
    risk_score: int
    changed_files: list[ChangedFile]
    risk_tags: list[str]
    required_gates: list[str]
    reviewer_questions: list[str]


def read_diff(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8")


def clean_path(path: str) -> str:
    path = path.strip()
    if path.startswith("a/") or path.startswith("b/"):
        return path[2:]
    return path


def status_from_paths(old_path: str, new_path: str) -> tuple[str, str]:
    if old_path == "/dev/null":
        return "added", clean_path(new_path)
    if new_path == "/dev/null":
        return "deleted", clean_path(old_path)
    return "modified", clean_path(new_path)


def parse_changed_files(diff_text: str) -> list[ChangedFile]:
    files: list[ChangedFile] = []
    current_path: str | None = None
    current_status = "modified"
    old_path = ""
    additions = 0
    deletions = 0

    def flush() -> None:
        nonlocal current_path, current_status, additions, deletions
        if current_path:
            files.append(ChangedFile(current_path, current_status, additions, deletions))
        current_path = None
        current_status = "modified"
        additions = 0
        deletions = 0

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            flush()
            match = re.match(r"diff --git\s+(.+?)\s+(.+)$", line)
            if match:
                old_path = match.group(1)
                current_path = clean_path(match.group(2))
            continue
        if line.startswith("--- "):
            old_path = line[4:].strip()
            continue
        if line.startswith("+++ "):
            current_status, current_path = status_from_paths(old_path, line[4:].strip())
            continue
        if line.startswith("+") and not line.startswith("+++"):
            additions += 1
            continue
        if line.startswith("-") and not line.startswith("---"):
            deletions += 1
    flush()
    return files


def infer_tags(files: list[ChangedFile]) -> list[str]:
    tags: set[str] = set()
    for changed in files:
        path = changed.path.lower()
        suffix = Path(path).suffix
        parts = set(Path(path).parts)
        if suffix in {".py"}:
            tags.add("python")
        if suffix in {".js", ".jsx", ".ts", ".tsx"}:
            tags.add("javascript")
        if suffix in {".sh", ".bash", ".zsh"}:
            tags.add("shell")
        if suffix in {".yml", ".yaml"} or ".github" in parts or "workflows" in parts:
            tags.add("ci")
        if suffix == ".sql" or "migration" in path or "migrations" in parts:
            tags.add("database")
        if suffix in {".md", ".mdx", ".rst"}:
            tags.add("documentation")
        if "test" in path or "tests" in parts:
            tags.add("tests")
        if any(word in path for word in ["auth", "secret", "token", "permission", "security"]):
            tags.add("security")
        if any(word in path for word in ["deploy", "release", "prod", "production"]):
            tags.add("release")
        if suffix in {".json", ".toml", ".ini", ".cfg", ".env"} or "config" in path:
            tags.add("configuration")
    return sorted(tags)


def score(tags: list[str], files: list[ChangedFile]) -> int:
    value = min(len(files) * 5, 25)
    weights = {
        "security": 25,
        "database": 22,
        "release": 20,
        "ci": 16,
        "configuration": 12,
        "shell": 10,
        "javascript": 8,
        "python": 8,
        "documentation": 4,
        "tests": 2,
    }
    for tag in tags:
        value += weights.get(tag, 5)
    return min(value, 100)


def risk_level(risk_score: int) -> str:
    if risk_score >= 70:
        return "high"
    if risk_score >= 35:
        return "medium"
    return "low"


def gates(tags: list[str], level: str) -> list[str]:
    required = ["Run `agent-scope-guard` against the declared task scope."]
    if "security" in tags or "configuration" in tags:
        required.append("Run `agent-secret-sentinel` before commit or publication.")
    if "ci" in tags or "documentation" in tags:
        required.append("Run `runbook-drift-check` on operational docs and workflow references.")
    if "ci" in tags:
        required.append("Prepare an `agent-ci-failure-packet` if workflow verification fails.")
    if "database" in tags or "release" in tags or level == "high":
        required.append("Create an `agent-rollback-plan` before merge.")
    if level in {"medium", "high"}:
        required.append("Generate a `diff-to-eval` case so the failure mode becomes reusable.")
    required.append("Run `agent-closeout-check` before accepting the final answer.")
    required.append("Choose verification with `verify-by-change` or an equivalent change-aware checklist.")
    return required


def questions(tags: list[str], level: str) -> list[str]:
    result = ["What exact evidence proves this change stayed inside the requested scope?"]
    if "security" in tags:
        result.append("Could any added value, config, or permission expose credentials or unsafe access?")
    if "database" in tags:
        result.append("What is the tested rollback path for schema and data?")
    if "ci" in tags:
        result.append("Could workflow trigger or permission changes alter required checks?")
    if "release" in tags:
        result.append("Who approves rollback if this reaches production?")
    if level == "high":
        result.append("Should this be split into smaller changes before agent-assisted review?")
    return result


def build_packet(diff_text: str, title: str) -> RiskPacket:
    files = parse_changed_files(diff_text)
    tags = infer_tags(files)
    risk_score = score(tags, files)
    level = risk_level(risk_score)
    return RiskPacket(
        schema_version="agent-change-risk.v1",
        title=title,
        risk_level=level,
        risk_score=risk_score,
        changed_files=files,
        risk_tags=tags,
        required_gates=gates(tags, level),
        reviewer_questions=questions(tags, level),
    )


def render_markdown(packet: RiskPacket) -> str:
    lines = [
        f"# Change Risk: {packet.title}",
        "",
        f"Risk level: {packet.risk_level}",
        f"Risk score: {packet.risk_score}/100",
        "",
        "## Risk Tags",
        "",
    ]
    lines.extend(f"- {tag}" for tag in packet.risk_tags or ["none"])
    lines.extend(["", "## Changed Files", ""])
    lines.extend(f"- `{file.path}` ({file.status}, +{file.additions}/-{file.deletions})" for file in packet.changed_files)
    lines.extend(["", "## Required Gates", ""])
    lines.extend(f"- {gate}" for gate in packet.required_gates)
    lines.extend(["", "## Reviewer Questions", ""])
    lines.extend(f"- {question}" for question in packet.reviewer_questions)
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-change-risk")
    parser.add_argument("diff", help="Path to unified diff, or '-' to read from stdin.")
    parser.add_argument("--title", required=True, help="Human-readable change title.")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    diff_text = read_diff(args.diff)
    if not diff_text.strip():
        print("No diff content provided.", file=sys.stderr)
        return 2
    packet = build_packet(diff_text, args.title)
    if args.format == "json":
        print(json.dumps(asdict(packet), indent=2))
    else:
        print(render_markdown(packet), end="")
    return 0
