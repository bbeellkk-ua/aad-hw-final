"""Review-friendly сценарії та структуровані prompts узгоджені з runtime."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "src"


def test_scenario_catalog():
    files = sorted((ROOT / "scenarios/evals").glob("*.json"))
    assert len(files) >= 18
    identifiers = []
    for file in files:
        text = file.read_text()
        data = json.loads(text)
        assert text == json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        assert data["query"] and data["description"] and data["category"]
        assert set(data["expected_agents"]) <= {"analyst", "researcher", "remediation", "general"}
        identifiers.append(data["scenario_id"])
    assert len(set(identifiers)) == len(files)


def test_structured_prompts():
    for role in ["analyst", "researcher", "remediation"]:
        text = (ROOT / "prompts" / (role + ".txt")).read_text()
        assert "## Мета" in text and "## Формат відповіді" in text
        assert "приклад" in text.lower() and "## Безпека" in text