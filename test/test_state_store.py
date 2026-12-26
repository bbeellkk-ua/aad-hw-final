"""Team state переживає restart, параметри SQL не інтерполюються."""

from state_store import TeamStore


def test_team_restart(tmp_path):
    path = tmp_path / "teams.db"
    thread = "'; DROP TABLE teams;--"
    TeamStore(path).save(thread, {"pending": True, "team": {"messages": []}})
    assert TeamStore(path).load(thread)["pending"]
    assert TeamStore(path).load("missing") == {}