# ClauseWindow

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)
![Python](https://img.shields.io/badge/Python-3.12-blue.svg)

> **Constitutional Rule**: Decision support only. Not legal advice. A qualified lawyer must sign.

ClauseWindow is a local-first whole-document contract review service. It extracts a complete PDF or text agreement without vector chunking, applies a versioned JSON/YAML playbook, checks deterministic rules for Schedule 4 liability contradictions and prompt-injection attempts, and stores an immutable review receipt in SQLite for qualified-lawyer sign-off.

The deterministic engine and HTTP API are implemented. The CLI (`main.py`), standalone web dashboard template, and some tests listed in [SPEC.md](SPEC.md) are not present in this snapshot; the API serves a built-in fallback review page when no template directory exists.

## Quickstart

```bash
python3.12 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"

# Run tests
pytest -q

# Start the API on localhost
uvicorn clausewindow.api:app --host 127.0.0.1 --port 8000
```

Review the included Schedule 4 trap fixture:

```bash
curl -sS -X POST http://127.0.0.1:8000/api/v1/review \
  -F "contract=@fixtures/contracts/trap_schedule4.txt;type=text/plain" \
  -F "playbook=@fixtures/playbooks/standard_msa.json;type=application/json"
```

Other endpoints: `GET /health`, `GET /api/v1/receipts`, and `GET /api/v1/receipts/{receipt_id}`.

## Security and Operations Notes

- This is a local decision-support service. It has no authentication layer; bind it to `127.0.0.1` and place an authenticating reverse proxy in front of any remote deployment.
- Uploads are bounded by byte, character, and PDF page limits; JSON playbooks and all API responses keep the "Not Legal Advice" disclaimer.
- Receipts are immutable SQLite rows with hash-chained audit events. Set `CLAUSEWINDOW_RECEIPT_SIGNING_KEY` to enable HMAC signing; set `CLAUSEWINDOW_DB` to change the database path (default `receipts.db`).
- The included playbook and contract fixtures are synthetic examples. The standard playbook fixture uses `playbook_id`, `playbook_version` (or `version`), `description`, and `rules`.
- The fallback operator page submits multipart form fields named `contract` and `playbook`.

See [SPEC.md](SPEC.md) for the architecture and acceptance criteria.
