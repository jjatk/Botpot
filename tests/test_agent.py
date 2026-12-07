"""Tests for the sensor agent's log tailing (partial lines, rotation) and batch format."""

import gzip
import importlib
import json
import os

import pytest


@pytest.fixture
def agent(tmp_path, monkeypatch):
    monkeypatch.setenv("BOTPOT_COWRIE_VAR", str(tmp_path / "var"))
    monkeypatch.setenv("BOTPOT_STATE", str(tmp_path / "state" / "state.json"))
    monkeypatch.setenv("BOTPOT_DRY_RUN_DIR", str(tmp_path / "out"))
    monkeypatch.setenv("BOTPOT_REGION", "eu-central-1")
    import agent as module
    module = importlib.reload(module)
    os.makedirs(os.path.dirname(module.LOG_FILE))
    monkeypatch.setattr(module, "cowrie_running", lambda: True)
    return module


def write(path, text):
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def test_reads_only_complete_lines(agent):
    write(agent.LOG_FILE, '{"a":1}\n{"b":2}\n{"c":')
    lines, state = agent.collect({"inode": None, "offset": 0})
    assert lines == ['{"a":1}', '{"b":2}']
    write(agent.LOG_FILE, '3}\n')
    lines, state = agent.collect(state)
    assert lines == ['{"c":3}']
    assert agent.collect(state)[0] == []


def test_follows_daily_rotation(agent):
    write(agent.LOG_FILE, '{"n":1}\n')
    _, state = agent.collect({"inode": None, "offset": 0})
    write(agent.LOG_FILE, '{"n":2}\n')  # written just before midnight, not shipped yet
    os.rename(agent.LOG_FILE, agent.LOG_FILE + ".2026-12-06")
    write(agent.LOG_FILE, '{"n":3}\n')
    lines, _ = agent.collect(state)
    assert lines == ['{"n":2}', '{"n":3}']


def test_batch_has_heartbeat_header(agent, tmp_path):
    key = agent.ship(['{"eventid":"cowrie.session.connect"}'], "i-123", "198.51.100.7")
    assert key.startswith("raw/eu-central-1/i-123/") and key.endswith(".jsonl.gz")
    (batch,) = (tmp_path / "out").iterdir()
    rows = [json.loads(x) for x in gzip.decompress(batch.read_bytes()).decode().splitlines()]
    assert rows[0]["eventid"] == "botpot.batch" and rows[0]["events"] == 1 and rows[0]["cowrie_running"] is True
    assert rows[1]["eventid"] == "cowrie.session.connect"
