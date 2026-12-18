.PHONY: install lint validate telemetry-check metrics-report metrics-check docs-check campaign-check campaign-execute correlation-check counterfactual-run authority-check authority-evaluate health-check shadow-check activation-show workload-run stream-run correlation-conformance economics-run oauth-authority hunt-check translation-check drift-check quality-check release-check status-check backend-check backtest-report quality-evidence release-gates release-candidate test test-lab test-detections test-opensearch coverage check lab-up lab-down lab-status lab-wait lab-bootstrap ingest-identity ingest-endpoint ingest-cloud ingest-saas ingest-network ingest-kubernetes ingest-agent lab-reset lab-logs

install:
	uv sync --all-extras

lint:
	PYTHONPATH= uv run ruff check .
	PYTHONPATH= uv run ruff format --check .
	PYTHONPATH= uv run mypy src

validate:
	PYTHONPATH= uv run edl validate

telemetry-check:
	PYTHONPATH= uv run edl telemetry matrix --check

metrics-report:
	PYTHONPATH= uv run edl detection report

metrics-check:
	PYTHONPATH= uv run edl detection report --check

docs-check:
	PYTHONPATH= uv run edl docs check

campaign-check:
	PYTHONPATH= uv run edl campaign validate
	PYTHONPATH= uv run edl campaign report --check

campaign-execute:
	PYTHONPATH= uv run edl campaign execute

correlation-check:
	PYTHONPATH= uv run edl correlation report --check

correlation-conformance economics-run oauth-authority:
	PYTHONPATH= uv run edl backend correlation

counterfactual-run:
	PYTHONPATH= uv run edl counterfactual run

authority-check:
	PYTHONPATH= uv run edl authority report --check
	PYTHONPATH= uv run edl authority findings --check
	PYTHONPATH= uv run edl authority evaluate --check

authority-evaluate:
	PYTHONPATH= uv run edl authority findings
	PYTHONPATH= uv run edl authority evaluate

health-check:
	PYTHONPATH= uv run edl health report --check

shadow-check:
	PYTHONPATH= uv run edl shadow compare --check

activation-show:
	PYTHONPATH= uv run edl activation show

workload-run:
	PYTHONPATH= uv run edl workload run --profile smoke

stream-run:
	PYTHONPATH= uv run edl stream run --profile smoke

hunt-check:
	PYTHONPATH= uv run edl hunt validate
	PYTHONPATH= uv run edl hunt report --check

translation-check:
	PYTHONPATH= uv run edl translation check
	PYTHONPATH= uv run edl translation report --check

drift-check:
	PYTHONPATH= uv run edl drift run --check
	PYTHONPATH= uv run edl drift health --check

quality-check:
	PYTHONPATH= uv run edl quality scorecards --check
	PYTHONPATH= uv run edl quality debt --check

release-check:
	PYTHONPATH= uv run edl release verify

status-check:
	PYTHONPATH= uv run edl status report --check

backend-check:
	uv run edl backend conformance

backtest-report:
	uv run edl backtest run

quality-evidence:
	PYTHONPATH= uv run edl quality evidence

release-gates:
	PYTHONPATH= uv run edl release gate --name make-check --command "make check"
	PYTHONPATH= uv run edl release gate --name test-opensearch --command "make test-opensearch"
	PYTHONPATH= uv run edl release gate --name validate-strict --command "PYTHONPATH= uv run edl validate --strict"
	PYTHONPATH= uv run edl release gate --name docs-check --command "PYTHONPATH= uv run edl docs check"

release-candidate: release-gates
	PYTHONPATH= uv run edl release evidence
	PYTHONPATH= uv run edl release build
	PYTHONPATH= uv run edl release verify

test:
	PYTHONPATH= uv run pytest -m "not lab" --cov=edl --cov-report=term-missing --cov-fail-under=90

test-lab:
	PYTHONPATH= uv run pytest -m lab

test-detections:
	PYTHONPATH= uv run edl detection test --include-templates

test-backends:
	PYTHONPATH= uv run pytest -m lab tests/lab/test_backends.py

test-opensearch:
	PYTHONPATH= uv run pytest -m lab \
		tests/lab/test_ingest_integration.py \
		tests/lab/test_detection_runner.py \
		tests/lab/test_investigations.py \
		tests/lab/test_benign_baseline.py \
		tests/lab/test_benign_baselines.py \
		tests/lab/test_campaigns.py \
		tests/lab/test_campaign_instances.py \
		tests/lab/test_counterfactuals.py \
		tests/lab/test_authority_lab.py \
		tests/lab/test_correlation_conformance.py \
		tests/lab/test_quality_v1.py
	PYTHONPATH= uv run edl correlation report --check
	PYTHONPATH= uv run edl campaign execute --check
	PYTHONPATH= uv run edl counterfactual run --check

coverage: test

check: lint validate telemetry-check metrics-check docs-check campaign-check correlation-check authority-check health-check shadow-check hunt-check translation-check drift-check quality-check status-check test

lab-up:
	uv run edl lab up

lab-down:
	uv run edl lab down

lab-status:
	uv run edl lab status

lab-wait:
	uv run edl lab wait

lab-bootstrap:
	uv run edl lab bootstrap

ingest-identity:
	PYTHONPATH= uv run edl ingest identity

ingest-endpoint:
	PYTHONPATH= uv run edl ingest endpoint

ingest-cloud:
	PYTHONPATH= uv run edl ingest cloud

ingest-saas:
	PYTHONPATH= uv run edl ingest saas

ingest-network:
	PYTHONPATH= uv run edl ingest network

ingest-kubernetes:
	PYTHONPATH= uv run edl ingest kubernetes

ingest-agent:
	PYTHONPATH= uv run edl ingest agent

lab-reset:
	uv run edl lab reset --yes

lab-logs:
	uv run edl lab logs
