# cx-dropscore - Copilot instructions

- Python >= 3.10, stdlib only at runtime. Tests with pytest.
- Parsers live in `src/cx_dropscore/parsers.py` and take raw CLI text; checks in `checks.py` return `Finding` objects; rendering in `report.py`.
- Every new parser or check needs a test and, if needed, a synthetic block in `tests/fixtures/showtech_sample.txt` copied from real AOS-CX output format.
- Never put real customer data (hostnames, serials, IPs, MACs, contacts) in fixtures, tests or commits.
- Thresholds are module-level constants in `checks.py`; do not hard-code numbers inside checks.
