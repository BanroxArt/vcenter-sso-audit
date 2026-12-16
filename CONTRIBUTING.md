# Contributing

Useful contributions:

- A vmdird log line shape the parser misreads (another vCenter build, a SIEM export that rewrites the prefix), with a synthetic line that reproduces it. Do not attach real logs or exports; they name accounts and addresses.
- A published post-exploitation step for the vmdir bypasses that the rules miss, with the link and the exact sentence. Add a test that uses it.
- False positives from ordinary estates (backup products, monitoring accounts, linked mode replication), with an anonymised sample.

Code changes:

- `ruff check .`, `ruff format --check .`, `python scripts/check.py`, `mypy` and `pytest -q` must pass.
- New rules cite one sentence from a source in `src/vcenterssoaudit/sources.py`, word for word, and get a row in the README tables.
- Runtime code stays standard library only.
