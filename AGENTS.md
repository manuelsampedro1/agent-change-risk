# AGENTS.md

## Goal

Keep `agent-change-risk` a small, dependency-free CLI that classifies coding-agent diffs and recommends the review gates they should pass before merge.

## Constraints

- Prefer Python standard library only.
- Keep risk tags, scoring, text output, and JSON schema stable unless tests and README examples are updated together.
- Treat changed paths as signals for review routing, not as a substitute for code review.
- Do not add real private repo paths, customer data, credentials, or production secrets to fixtures.
- Keep generated build metadata out of the repository.

## Verification

Run before closing changes:

```sh
make test
make lint
make build
make smoke
git diff --check
```

## Commit Expectations

- Commit parser, scoring, or gate changes with tests.
- Keep fixtures small, fake, and reviewable.
- Do not publish dirty trees, generated output, or local cache files.
