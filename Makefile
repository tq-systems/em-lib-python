# Developer interface of the library, runs without further environment variables

venv: .venv/installed

.venv/installed: pyproject.toml
	python3 -m venv .venv
	.venv/bin/pip install --quiet --editable '.[test]'
	touch $@

lint: venv
	.venv/bin/pylint tqem tests

test: venv
	.venv/bin/pytest -q tests

# Measures an example bundle SBOM against BSI TR-03183-2, a report only, it fails on nothing
tr-report: venv
	.venv/bin/python tests/write_example_sbom.py example-sbom.json
	.venv/bin/ts-sbom-checker --details --fail-on never example-sbom.json
	.venv/bin/ts-sbom-checker --format json --fail-on never -o tr-report.json example-sbom.json

.PHONY: venv lint test tr-report
