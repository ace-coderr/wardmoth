"""What the MCP tools hand back, with the API replaced by a fixed reply."""
import pytest

server = pytest.importorskip("mcp_server.server")

ANSWERED = {"known": True, "key": "npm:x@1.0.0", "source": "real", "label": None, "label_stage": None,
            "verdict": {"probability_malicious": 0.9, "answers": 6, "method": "weighted"}}


def test_a_check_says_how_likely_and_how_many_answered(monkeypatch):
    monkeypatch.setattr(server, "_get", lambda path, **kw: ANSWERED)
    got = server.check_package("npm", "x", "1.0.0", wait_seconds=0)
    assert got["assessment"] == "likely malicious" and got["miners_answered"] == 6 and got["status"] == "answered"


def test_an_empty_release_is_explained_as_not_scored(monkeypatch):
    reply = {"known": False, "excluded": "nothing to run", "message": "not scored: nothing to run"}
    monkeypatch.setattr(server, "_get", lambda path, **kw: reply)
    assert server.explain_risk("npm", "x", "1.0.0") == {"status": "not_scored", "message": reply["message"]}
