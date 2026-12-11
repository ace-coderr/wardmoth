import hashlib
import time

import bittensor as bt
import pytest
from bittensor.keyfiles import Keypair

from subnet.protocol.canonical import canonical_json
from subnet.protocol.ledger import GENESIS, Ledger, prediction_body, verify_chain
from subnet.protocol.models import Challenge, Evidence, Release
from subnet.protocol.signing import SignatureError, sign_prediction, verify_prediction

ALICE = Keypair.create_from_uri("//Alice")
BOB = Keypair.create_from_uri("//Bob")
EVE = Keypair.create_from_uri("//Eve")


def release():
    return Release(ecosystem="npm", name="left-pad", version="1.3.0",
                   published_at="2026-12-11T12:00:00Z",
                   tarball_url="https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz")


def test_btauth_golden_vector():
    # From the v11 signed-requests guide (normative test vector).
    body = b'{"prompt": "hello"}'
    assert hashlib.sha256(body).hexdigest() == "341c57448e531310fbbe83f44cea2a5e838bd9e8a6b82b269f01d0dbbc23c3cc"
    payload = bt.http_auth.build_payload(
        scheme="sr25519", method="POST", path="/generate?stream=false", body=body,
        nonce_ns=1752076800000000000, sender_ss58=ALICE.ss58_address,
        receiver_ss58="5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty")
    assert payload == (
        "btauth/1\nsr25519\nPOST\n/generate?stream=false\n"
        "341c57448e531310fbbe83f44cea2a5e838bd9e8a6b82b269f01d0dbbc23c3cc\n1752076800000000000\n"
        "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY\n5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
    ).encode()


def test_btauth_round_trip_and_replay():
    body = b'{"x":1}'
    headers = bt.http_auth.sign(ALICE, method="POST", path="/v1/challenge", body=body, receiver_ss58=BOB.ss58_address)
    store = bt.http_auth.InMemoryNonceStore()
    caller = bt.http_auth.verify(headers, body, method="POST", path="/v1/challenge",
                                 self_hotkey_ss58=BOB.ss58_address, expected_crypto_type=bt.CRYPTO_SR25519,
                                 nonce_store=store)
    assert caller.hotkey_ss58 == ALICE.ss58_address
    with pytest.raises(bt.http_auth.ReplayedRequest):
        bt.http_auth.verify(headers, body, method="POST", path="/v1/challenge",
                            self_hotkey_ss58=BOB.ss58_address, expected_crypto_type=bt.CRYPTO_SR25519,
                            nonce_store=store)
    with pytest.raises(bt.http_auth.WrongReceiver):
        bt.http_auth.verify(headers, body, method="POST", path="/v1/challenge",
                            self_hotkey_ss58=EVE.ss58_address, expected_crypto_type=bt.CRYPTO_SR25519)
    with pytest.raises(bt.http_auth.BadSignature):
        bt.http_auth.verify(headers, b'{"x":2}', method="POST", path="/v1/challenge",
                            self_hotkey_ss58=BOB.ss58_address, expected_crypto_type=bt.CRYPTO_SR25519)


def test_challenge_id_binds_fields():
    c = Challenge.make(netuid=2, validator_hotkey=ALICE.ss58_address, release=release(), stage=0, window_s=60)
    assert c.expected_id() == c.challenge_id
    forged = c.model_copy(update={"stage": 1})
    assert forged.expected_id() != c.challenge_id


def test_prediction_signature_binds_everything():
    cid = "ab" * 32
    p = sign_prediction(BOB, challenge_id=cid, validator_hotkey=ALICE.ss58_address, abstain=False,
                        probability=0.8734567891, evidence=[Evidence(signal="install_script", detail="postinstall curl", weight=2.5)],
                        model="test")
    verify_prediction(p, validator_hotkey=ALICE.ss58_address)
    for change in [{"probability_malicious": 0.1}, {"abstain": True}, {"model": "other"},
                   {"evidence": []}, {"challenge_id": "cd" * 32}]:
        with pytest.raises(SignatureError):
            verify_prediction(p.model_copy(update=change), validator_hotkey=ALICE.ss58_address)
    with pytest.raises(SignatureError):  # bound to the validator it was sent to
        verify_prediction(p, validator_hotkey=EVE.ss58_address)
    with pytest.raises(SignatureError):  # a different miner cannot claim it
        verify_prediction(p.model_copy(update={"miner_hotkey": EVE.ss58_address}), validator_hotkey=ALICE.ss58_address)


def test_canonical_json_rejects_floats():
    with pytest.raises(TypeError):
        canonical_json({"p": 0.5})
    assert canonical_json({"b": 1, "a": [2, "x"]}) == b'{"a":[2,"x"],"b":1}'


def test_ledger_chain_detects_tampering(tmp_path):
    led = Ledger(tmp_path / "l.sqlite")
    cid = "ef" * 32
    led.append("challenge", {"challenge_id": cid, "release": "npm:x@1"})
    p = sign_prediction(BOB, challenge_id=cid, validator_hotkey=ALICE.ss58_address, abstain=False,
                        probability=0.25, evidence=[], model="m")
    led.append("prediction", prediction_body(pred=p, validator_hotkey=ALICE.ss58_address,
                                             received_ns=time.time_ns(), latency_ms=12))
    led.append("label", {"release": "npm:x@1", "label": 1})
    entries = [e.as_dict() for e in led.entries()]
    rep = verify_chain(entries)
    assert rep.ok and rep.checked == 3 and rep.predictions_verified == 1
    assert entries[0]["prev"] == GENESIS

    altered = [dict(e) for e in entries]
    altered[1] = {**altered[1], "body": {**altered[1]["body"], "p_ppm": 990000}}
    assert not verify_chain(altered).ok
    dropped = [entries[0], entries[2]]
    assert not verify_chain(dropped).ok
    # storage refuses edits
    import sqlite3
    with pytest.raises(sqlite3.DatabaseError):
        led._db.execute("UPDATE ledger SET body='{}' WHERE seq=1")
