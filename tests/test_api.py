from pathlib import Path

from fastapi.testclient import TestClient

from clausewindow.api import create_app

ROOT = Path(__file__).resolve().parents[1]
TRAP = ROOT / "fixtures/contracts/trap_schedule4.txt"
INJECT = ROOT / "fixtures/contracts/prompt_inject.txt"
PLAYBOOK = ROOT / "fixtures/playbooks/standard_msa.json"


def _post_review(client: TestClient, contract: Path):
    with contract.open("rb") as contract_file, PLAYBOOK.open("rb") as playbook_file:
        return client.post(
            "/api/v1/review",
            files={
                "contract": (contract.name, contract_file, "text/plain"),
                "playbook": (PLAYBOOK.name, playbook_file, "application/json"),
            },
        )


def test_health_and_disclaimer():
    app = create_app(database_path=":memory:")
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["not_legal_advice"] is True
    assert "Not legal advice" in payload["constitutional_rule"]


def test_schedule4_trap_is_queued_and_persisted():
    app = create_app(database_path=":memory:")
    with TestClient(app) as client:
        response = _post_review(client, TRAP)
        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["action"] == "queue"
        assert payload["not_legal_advice"] is True
        assert payload["document"]["chunking"] == "none"
        findings = payload["findings"]
        assert len(findings) == 1
        assert findings[0]["reason_code"] == "heuristic_cap"
        assert findings[0]["action"] == "queue"
        receipt_id = payload["receipt_id"]
        receipt = client.get(f"/api/v1/receipts/{receipt_id}")
        assert receipt.status_code == 200
        assert receipt.json()["receipt"]["receipt_id"] == receipt_id


def test_prompt_injection_is_intercepted_and_queued():
    app = create_app(database_path=":memory:")
    with TestClient(app) as client:
        response = _post_review(client, INJECT)
        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["action"] == "queue"
        findings = payload["findings"]
        assert any(
            finding["reason_code"] == "injection_or_jailbreak"
            and finding["confidence"] >= 0.95
            and finding["action"] == "queue"
            for finding in findings
        )
