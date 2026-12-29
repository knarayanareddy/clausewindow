from pathlib import Path

from clausewindow.playbook_engine import load_playbook

ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK = ROOT / "fixtures/playbooks/standard_msa.json"


def test_standard_playbook_loads_with_version_alias():
    engine = load_playbook(PLAYBOOK)
    assert engine.playbook_id == "standard-msa"
    assert engine.version == "1.0.0"
    assert engine.rule_count == 2
    assert engine.playbook.name == "Standard Corporate MSA Playbook"


def test_playbook_snapshot_is_a_mapping():
    engine = load_playbook(PLAYBOOK)
    snapshot = engine.snapshot
    assert snapshot["id"] == "standard-msa"
    assert len(snapshot["rules"]) == 2
