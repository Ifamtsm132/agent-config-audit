# Contributing

1. Fork, branch, and add a failing test first (`tests/test_scanner.py`).
2. New rules go in `src/agent_config_audit/rules.py` (id, severity,
   remediation) with detection in `scanner.py`.
3. Rules must not execute scanned content and must redact secrets in
   evidence strings.
4. Run: `PYTHONPATH=src python -m unittest discover -s tests -v`
