"""A slow chain endpoint or a hostile miner must not stall anyone else."""
import asyncio
import threading
import time

import httpx
import pytest
from bittensor.keyfiles import Keypair

from subnet.miner.server import AllowList
from subnet.validator.main import MAX_ANSWER_BYTES, Validator

ALICE = Keypair.create_from_uri("//Alice")
BOB = Keypair.create_from_uri("//Bob")


def test_allow_list_never_waits_for_the_chain():
    hung = threading.Event()

    class HungChain:
        class subnets:
            @staticmethod
            def metagraph(netuid):
                hung.wait(30)          # an RPC that does not come back
                raise TimeoutError

    allowed = AllowList(HungChain(), 1, 10.0, ["validator-hotkey"])
    started = time.monotonic()
    for _ in range(100):
        assert allowed() == {"validator-hotkey"}
    assert time.monotonic() - started < 0.5
    hung.set()


def post(handler) -> httpx.Response:
    validator = Validator.__new__(Validator)          # only the transport, no chain
    validator.wallet = ALICE

    async def go():
        validator.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        return await validator.post_capped("http://miner/v1/challenge", b"{}", BOB.ss58_address)

    return asyncio.run(go())


class Chunks(httpx.AsyncByteStream):
    def __init__(self, total: int):
        self.total = total

    async def __aiter__(self):
        for _ in range(self.total // 1024):
            yield b"x" * 1024


def test_an_oversized_answer_is_refused_without_reading_it_all():
    assert post(lambda request: httpx.Response(200, stream=Chunks(8 * 1024))).status_code == 200
    with pytest.raises(ValueError, match="larger than"):
        post(lambda request: httpx.Response(200, stream=Chunks(MAX_ANSWER_BYTES * 50)))
