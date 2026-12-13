"""The judge's one-command check: it passes on an honest window and fails on an edited one."""
import copy

from bittensor.keyfiles import Keypair

from scripts import verify_ledger
from subnet.protocol.ledger import Ledger, head_message


def published(tmp_path):
    ledger = Ledger(tmp_path / "ledger.sqlite")
    for i in range(30):
        ledger.append("void", {"challenge_id": str(i), "reason": "test"})
    entries = [e.as_dict() for e in ledger.entries()]
    key = Keypair.create_from_uri("//Alice")
    seq, h = ledger.head()
    head = {"seq": seq, "hash": h, "validator": key.ss58_address,
            "signature": "0x" + bytes(key.sign(head_message(seq, h))).hex()}
    return {"entries": entries[20:], "signed_head": head}, {"entries": entries[5:11]}, entries


def test_an_honest_window_verifies_and_ties_to_the_chain(tmp_path):
    ledger, anchor, entries = published(tmp_path)
    lines = []
    assert verify_ledger.check(ledger, anchor, committed=lambda hk: f"wardmoth/1 10 {entries[10]['hash']}",
                               say=lines.append) == []
    assert "matches the published entry" in lines[-1]


def test_edits_and_a_different_history_fail(tmp_path):
    ledger, anchor, entries = published(tmp_path)
    quiet = lambda *_: None
    edited = copy.deepcopy(ledger)
    edited["entries"][3]["body"]["reason"] = "rewritten"
    assert "altered" in verify_ledger.check(edited, anchor, say=quiet)[0]
    assert "different entry #10" in verify_ledger.check(ledger, anchor, committed=lambda hk: "wardmoth/1 10 " + "0" * 64,
                                                        say=quiet)[0]
    forged = copy.deepcopy(ledger)
    forged["signed_head"]["hash"] = "1" * 64
    assert any("signature" in p for p in verify_ledger.check(forged, anchor, say=quiet))
