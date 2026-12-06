# Developer guardrails for the recon kit. See tools/check.sh for the logic.
# Usage: make check | make lint | make unit | make python | make smoke | make syntax | make data
.PHONY: check lint unit python smoke syntax data help

help:
	@echo "make check   - syntax + shellcheck + unit + python + smoke (everything)"
	@echo "make syntax  - bash -n on every script"
	@echo "make lint    - shellcheck every script"
	@echo "make unit    - unit-test shared helpers (scope_kind/cidr_hosts)"
	@echo "make python  - byte-compile reporters + findings.py smoke"
	@echo "make smoke   - list every phase's sub-tasks in both modes"
	@echo "make data    - refresh CISA KEV + EPSS datasets (network) for CVE enrichment"

# Refresh the local risk datasets used by phase-08 CVE enrichment. Run out of
# band (they change daily). Data lives in data/ and is gitignored.
data:
	@mkdir -p data
	@echo "Fetching CISA KEV catalogue ..."
	@curl -sSL -o data/cisa_kev.json \
	  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
	  && echo "  KEV  -> data/cisa_kev.json" || echo "  KEV fetch failed (offline?)"
	@echo "Fetching FIRST EPSS scores ..."
	@curl -sSL https://epss.cyentia.com/epss_scores-current.csv.gz \
	  | gzip -dc > data/epss.csv \
	  && echo "  EPSS -> data/epss.csv ($$(wc -l < data/epss.csv) rows)" || echo "  EPSS fetch failed (offline?)"

check:
	@bash tools/check.sh all

syntax:
	@bash tools/check.sh syntax

lint:
	@bash tools/check.sh lint

unit:
	@bash tools/check.sh unit

python:
	@bash tools/check.sh python

smoke:
	@bash tools/check.sh smoke
