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
class ProofPacketAudit:
    path: str
    status: str
    verdict: str
    changed_files: list[str]
    checks: list[str]
    issues: list[dict[str, str]]


@dataclass(frozen=True)
class GateEvidence:
    gate: str
    status: str
    packet_checks: list[str]


@dataclass(frozen=True)
class RiskPacket:
    schema_version: str
    title: str
    risk_level: str
    risk_score: int
    changed_files: list[ChangedFile]
    risk_tags: list[str]
    required_gates: list[str]
    gate_evidence: list[GateEvidence]
    proof_packets: list[ProofPacketAudit]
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


def normalize_proof_path(path: str) -> str:
    path = clean_path(path).replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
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


def proof_issue(severity: str, code: str, message: str, evidence: str, recommendation: str) -> dict[str, str]:
    return {
        "severity": severity,
        "code": code,
        "message": message,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def audit_proof_packet(path: Path, diff_files: list[ChangedFile]) -> ProofPacketAudit:
    issues: list[dict[str, str]] = []
    verdict = ""
    changed_files: list[str] = []
    checks: list[str] = []

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        return ProofPacketAudit(
            str(path),
            "fail",
            "",
            [],
            [],
            [
                proof_issue(
                    "high",
                    "proof_packet_unreadable",
                    f"Proof packet could not be read: {error}",
                    str(path),
                    "Pass a readable agent-proof-packet.v1 JSON file.",
                )
            ],
        )
    except json.JSONDecodeError as error:
        return ProofPacketAudit(
            str(path),
            "fail",
            "",
            [],
            [],
            [
                proof_issue(
                    "high",
                    "proof_packet_invalid_json",
                    f"Proof packet is not valid JSON: {error}",
                    str(path),
                    "Regenerate the proof packet as valid JSON.",
                )
            ],
        )

    if payload.get("schema_version") != "agent-proof-packet.v1":
        issues.append(
            proof_issue(
                "high",
                "proof_packet_wrong_schema",
                "Proof packet schema_version is not agent-proof-packet.v1.",
                str(path),
                "Use an agent-proof-packet.v1 JSON proof packet.",
            )
        )

    verdict = str(payload.get("verdict", "")).strip()
    if verdict != "complete":
        issues.append(
            proof_issue(
                "high",
                "proof_packet_incomplete",
                f"Proof packet verdict is {verdict or 'missing'}, not complete.",
                str(path),
                "Resolve missing evidence before using the packet as gate evidence.",
            )
        )

    raw_changed_files = payload.get("changed_files")
    if not isinstance(raw_changed_files, list) or not raw_changed_files:
        issues.append(
            proof_issue(
                "high",
                "proof_packet_missing_changed_files",
                "Proof packet has no changed-file evidence.",
                str(path),
                "Regenerate the packet from the actual diff.",
            )
        )
    else:
        for item in raw_changed_files:
            if isinstance(item, dict) and isinstance(item.get("path"), str) and item["path"].strip():
                changed_files.append(normalize_proof_path(item["path"]))
            else:
                issues.append(
                    proof_issue(
                        "high",
                        "proof_packet_invalid_changed_file",
                        "Proof packet contains an invalid changed_files entry.",
                        str(path),
                        "Keep changed_files entries shaped as objects with a path.",
                    )
                )

    raw_checks = payload.get("checks")
    check_statuses: list[str] = []
    if not isinstance(raw_checks, list) or not raw_checks:
        issues.append(
            proof_issue(
                "high",
                "proof_packet_missing_checks",
                "Proof packet has no checks.",
                str(path),
                "Include at least one passing check before using packet evidence.",
            )
        )
    else:
        for item in raw_checks:
            if not isinstance(item, dict):
                issues.append(
                    proof_issue(
                        "high",
                        "proof_packet_invalid_check",
                        "Proof packet contains an invalid check entry.",
                        str(path),
                        "Keep checks shaped as JSON objects.",
                    )
                )
                continue
            name = str(item.get("name", "")).strip()
            status = str(item.get("status", "")).strip()
            detail = str(item.get("detail", "")).strip()
            if not name or not status:
                issues.append(
                    proof_issue(
                        "high",
                        "proof_packet_invalid_check",
                        "Proof packet contains a nameless or statusless check.",
                        str(path),
                        "Keep checks shaped as objects with name and status.",
                    )
                )
                continue
            checks.append(f"{status}: {name}" + (f" - {detail}" if detail else ""))
            check_statuses.append(status)

    if check_statuses and any(status == "fail" for status in check_statuses):
        issues.append(
            proof_issue(
                "high",
                "proof_packet_failing_checks",
                "Proof packet includes failing checks.",
                str(path),
                "Do not use failing packet checks as gate evidence.",
            )
        )
    if not any(status == "pass" for status in check_statuses):
        issues.append(
            proof_issue(
                "high",
                "proof_packet_no_passing_checks",
                "Proof packet has no passing checks.",
                str(path),
                "Add passing verification evidence before using the packet.",
            )
        )

    missing_evidence = payload.get("missing_evidence")
    if isinstance(missing_evidence, list) and missing_evidence:
        issues.append(
            proof_issue(
                "high",
                "proof_packet_missing_evidence",
                "Proof packet still has missing evidence.",
                ", ".join(str(item) for item in missing_evidence[:5]),
                "Resolve missing evidence before using packet checks.",
            )
        )

    open_questions = payload.get("open_questions")
    if isinstance(open_questions, list) and open_questions:
        issues.append(
            proof_issue(
                "medium",
                "proof_packet_open_questions",
                "Proof packet still has open questions.",
                ", ".join(str(item) for item in open_questions[:5]),
                "Carry open questions into review instead of treating the packet as complete proof.",
            )
        )

    diff_file_set = {file.path for file in diff_files}
    packet_file_set = set(changed_files)
    if diff_file_set and packet_file_set and diff_file_set != packet_file_set:
        issues.append(
            proof_issue(
                "high",
                "proof_packet_diff_mismatch",
                "Proof packet changed files do not match the provided diff.",
                f"diff={sorted(diff_file_set)} packet={sorted(packet_file_set)}",
                "Regenerate the packet from the exact diff before using it as gate evidence.",
            )
        )

    status = "fail" if any(issue["severity"] == "high" for issue in issues) else "pass"
    return ProofPacketAudit(str(path), status, verdict, changed_files, checks, issues)


def gate_keywords(gate: str) -> tuple[str, ...]:
    normalized = gate.lower()
    if "agent-scope-guard" in normalized:
        return ("agent-scope-guard",)
    if "agent-secret-sentinel" in normalized:
        return ("agent-secret-sentinel",)
    if "runbook-drift-check" in normalized:
        return ("runbook-drift-check", "runbook")
    if "agent-ci-failure-packet" in normalized:
        return ("agent-ci-failure-packet", "ci-failure-packet")
    if "agent-rollback-plan" in normalized:
        return ("agent-rollback-plan", "rollback")
    if "diff-to-eval" in normalized:
        return ("diff-to-eval", "eval")
    if "agent-closeout-check" in normalized:
        return ("agent-closeout-check", "closeout")
    if "verify-by-change" in normalized:
        return ("verify-by-change", "verification", "test", "ci")
    return tuple(word for word in re.findall(r"[a-z0-9-]{4,}", normalized) if word)


def packet_gate_evidence(gate: str, packets: list[ProofPacketAudit]) -> GateEvidence:
    keywords = gate_keywords(gate)
    matches: list[str] = []
    for packet in packets:
        if packet.status != "pass" or packet.verdict != "complete":
            continue
        for check in packet.checks:
            normalized = check.lower()
            check_name = normalized.split(" - ", 1)[0]
            if "pass:" in check_name and any(keyword in check_name for keyword in keywords):
                matches.append(f"{packet.path}: {check}")
    seen: set[str] = set()
    unique_matches = [match for match in matches if not (match in seen or seen.add(match))]
    return GateEvidence(gate, "evidence-found" if unique_matches else "evidence-missing", unique_matches)


def build_packet(
    diff_text: str,
    title: str,
    proof_packet_paths: list[str] | None = None,
) -> RiskPacket:
    files = parse_changed_files(diff_text)
    tags = infer_tags(files)
    risk_score = score(tags, files)
    level = risk_level(risk_score)
    required_gates = gates(tags, level)
    proof_packets = [audit_proof_packet(Path(path), files) for path in proof_packet_paths or []]
    return RiskPacket(
        schema_version="agent-change-risk.v1",
        title=title,
        risk_level=level,
        risk_score=risk_score,
        changed_files=files,
        risk_tags=tags,
        required_gates=required_gates,
        gate_evidence=[packet_gate_evidence(gate, proof_packets) for gate in required_gates] if proof_packets else [],
        proof_packets=proof_packets,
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
    if packet.proof_packets:
        lines.extend(["", "## Proof Packets", ""])
        for proof_packet in packet.proof_packets:
            lines.append(f"- `{proof_packet.path}`: {proof_packet.status} (verdict: {proof_packet.verdict or 'missing'})")
            for issue in proof_packet.issues:
                lines.append(f"  - {issue['severity']}: {issue['message']}")
        lines.extend(["", "## Gate Evidence", ""])
        for evidence in packet.gate_evidence:
            lines.append(f"- {evidence.status}: {evidence.gate}")
            for check in evidence.packet_checks:
                lines.append(f"  - {check}")
    lines.extend(["", "## Reviewer Questions", ""])
    lines.extend(f"- {question}" for question in packet.reviewer_questions)
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-change-risk")
    parser.add_argument("diff", help="Path to unified diff, or '-' to read from stdin.")
    parser.add_argument("--title", required=True, help="Human-readable change title.")
    parser.add_argument(
        "--proof-packet",
        action="append",
        default=[],
        help="Optional agent-proof-packet.v1 JSON file to audit against this diff.",
    )
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    diff_text = read_diff(args.diff)
    if not diff_text.strip():
        print("No diff content provided.", file=sys.stderr)
        return 2
    packet = build_packet(diff_text, args.title, args.proof_packet)
    if args.format == "json":
        print(json.dumps(asdict(packet), indent=2))
    else:
        print(render_markdown(packet), end="")
    if any(issue["severity"] == "high" for proof_packet in packet.proof_packets for issue in proof_packet.issues):
        return 1
    return 0
