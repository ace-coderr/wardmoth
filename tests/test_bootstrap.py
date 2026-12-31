"""The local chain setup retries patiently: longer waits each time, only once the node makes blocks, never twice."""
from types import SimpleNamespace

import pytest

from scripts import bootstrap_localnet as boot

OK = SimpleNamespace(success=True, error=None, message="")
EXPIRED = SimpleNamespace(success=False, error=SimpleNamespace(code="EXPIRED", name="ShieldKeyExpired", remediation=""), message="")


class Chain:
    def __init__(self, results):
        self.results, self.sent, self.n = list(results), 0, 0

    @property
    def block(self):
        self.n += 1
        return self.n

    def execute(self, intent, signer, shielded):
        self.sent += 1
        r = self.results.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def test_an_expired_or_unanswered_call_is_retried_with_longer_waits():
    waits, chain = [], Chain([EXPIRED, ConnectionError("gone"), EXPIRED, OK])
    assert boot.run(chain, "intent", "signer", "register", sleep=waits.append) is OK
    long = [w for w in waits if w >= 1]
    assert chain.sent == 4 and long == sorted(long) and len(long) == 3


def test_a_step_that_went_through_is_not_submitted_again():
    chain = Chain([EXPIRED, OK])
    boot.run(chain, "intent", "signer", "register", done=lambda: True, sleep=lambda s: None)
    assert chain.sent == 1


def test_a_node_that_makes_no_block_ends_the_wait():
    with pytest.raises(SystemExit):
        boot.wait_for_node(SimpleNamespace(block=5), limit=10, sleep=lambda s: None)
