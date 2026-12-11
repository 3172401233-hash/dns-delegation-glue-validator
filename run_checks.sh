#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "== compile =="
python3 -m compileall -q dns_delegation_glue_validator tests run_validator.py

echo "== unit tests =="
python3 -m unittest discover -s tests -p 'test_*.py' -v

echo "== acceptance =="
python3 run_validator.py acceptance --workload-queries "${WORKLOAD_QUERIES:-100000}"

echo "== memory pressure =="
python3 run_validator.py pressure --output artifacts/memory-pressure-report.json

echo "All checks passed."
