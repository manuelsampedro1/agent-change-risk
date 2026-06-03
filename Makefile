PYTHON ?= python3

.PHONY: test lint build smoke

test:
	PYTHONPATH=src $(PYTHON) -m unittest discover -s tests

lint:
	$(PYTHON) -m py_compile src/agent_change_risk/*.py tests/test_cli.py

build: lint

smoke:
	PYTHONPATH=src $(PYTHON) -m agent_change_risk examples/sample.diff --title "Sample"
	PYTHONPATH=src $(PYTHON) -m agent_change_risk examples/sample.diff --title "Sample" --format json > /tmp/agent-change-risk.json
	PYTHONPATH=src $(PYTHON) -m agent_change_risk examples/sample.diff --title "Sample" --proof-packet examples/proof-packet.json > /tmp/agent-change-risk-proof.md
