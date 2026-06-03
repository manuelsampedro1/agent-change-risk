# Agent Change Risk

Classify a coding-agent diff and recommend the review gates it should pass before merge.

One agent change might need only tests. Another needs scope checking, secret scanning, rollback planning, runbook drift checks, and a stricter closeout. `agent-change-risk` reads a unified diff and turns changed paths into a small risk packet.

## What It Produces

- Changed files with additions and deletions.
- Risk tags such as `security`, `ci`, `database`, `release`, `documentation`, and `tests`.
- Risk level: `low`, `medium`, or `high`.
- Required gates for the change type.
- Optional proof-packet audit and gate-evidence mapping.
- Reviewer questions.

The tool is dependency-free and local-first. It does not replace code review; it decides which review gates are worth running.

## Install

```sh
python3 -m pip install --upgrade pip
python3 -m pip install -e .
```

Or run without installing:

```sh
PYTHONPATH=src python3 -m agent_change_risk examples/sample.diff --title "Deploy workflow change"
```

## Usage

```sh
agent-change-risk examples/sample.diff --title "Deploy workflow change"
git diff -- . | agent-change-risk - --title "Current diff"
agent-change-risk examples/sample.diff --title "Deploy workflow change" --format json
agent-change-risk examples/sample.diff --title "Deploy workflow change" --proof-packet examples/proof-packet.json
```

Use `--proof-packet` when a run already produced an `agent-proof-packet.v1` JSON artifact. The packet must be complete, include passing checks, have no missing evidence, and match the exact changed files in the diff. Packet checks can show which required gates already have evidence, but they do not lower the risk level or remove the need for review.

## Example Output

```md
# Change Risk: Deploy workflow change

Risk level: high
Risk score: 100/100

## Required Gates

- Run `agent-scope-guard` against the declared task scope.
- Run `agent-secret-sentinel` before commit or publication.
- Run `runbook-drift-check` on operational docs and workflow references.
- Prepare an `agent-ci-failure-packet` if workflow verification fails.
- Create an `agent-rollback-plan` before merge.
- Generate a `diff-to-eval` case so the failure mode becomes reusable.
- Run `agent-closeout-check` before accepting the final answer.
- Choose verification with `verify-by-change` or an equivalent change-aware checklist.
```

## Development

```sh
make test
make lint
make build
make smoke
```

## Fit With The Agent Workflow Stack

- `agent-change-risk`: decide which gates apply.
- `agent-scope-guard`: enforce expected paths.
- `agent-secret-sentinel`: catch likely secrets.
- `agent-ci-failure-packet`: package CI failures.
- `agent-rollback-plan`: define undo path.
- `runbook-drift-check`: keep docs executable.
- `agent-closeout-check`: require evidence before handoff.
