"""Tests for Client.set_control_values with a fake aiocoap context."""

import asyncio
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from aioairctrl.coap.client import Client
from aioairctrl.coap.encryption import EncryptionContext

SYNC_KEY = "0000A000"

# A device that never answers: the response awaitable never completes.
DROP = object()


@dataclass
class FakeResponse:
    """Stand-in for an aiocoap response message."""

    payload: bytes


@dataclass
class FakeRequester:
    """Stand-in for the object returned by aiocoap's Context.request."""

    response: Any


@dataclass
class FakeContext:
    """Records the requests a Client sends and answers them after a short delay.

    Attributes:
        control_reply: Called with the index of each control request (0-based) and
            returns the reply status string, or DROP to never answer it.
        sync_reply: Called with the index of each sync request (0-based) and returns
            the client key to answer with, or DROP to never answer it.
        delay: Seconds before each answered request gets its response.
        events: Log of ("send"|"recv", path, client key or None) in order.
        in_flight: Number of requests currently awaiting a response.
        max_in_flight: Highest value in_flight reached.
    """

    control_reply: Callable[[int], object] = lambda _: "success"
    sync_reply: Callable[[int], object] = lambda _: SYNC_KEY
    delay: float = 0.01
    events: list[tuple[str, str, str | None]] = field(default_factory=list)
    in_flight: int = 0
    max_in_flight: int = 0
    _control_count: int = 0
    _sync_count: int = 0

    def request(self, message: Any) -> FakeRequester:
        path = "/" + "/".join(message.opt.uri_path)
        if path == Client.CONTROL_PATH:
            key = message.payload.decode()[:8]
            reply = self.control_reply(self._control_count)
            self._control_count += 1
            body = DROP if reply is DROP else json.dumps({"status": reply}).encode()
        elif path == Client.SYNC_PATH:
            key = None
            reply = self.sync_reply(self._sync_count)
            self._sync_count += 1
            body = DROP if reply is DROP else str(reply).encode()
        else:
            raise AssertionError(f"unexpected request to {path}")
        self.events.append(("send", path, key))
        return FakeRequester(response=self._respond(path, key, body))

    async def _respond(self, path: str, key: str | None, body: object) -> FakeResponse:
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if body is DROP:
                await asyncio.Event().wait()
            await asyncio.sleep(self.delay)
            self.events.append(("recv", path, key))
            assert isinstance(body, bytes)
            return FakeResponse(payload=body)
        finally:
            self.in_flight -= 1

    def sends(self, path: str) -> list[str | None]:
        """Return the client keys of all sent requests to path, in send order."""
        return [key for kind, p, key in self.events if kind == "send" and p == path]


def _client(ctx: FakeContext) -> Client:
    client = Client("192.0.2.1")
    client._client_context = ctx  # type: ignore[assignment]
    client._encryption_context = EncryptionContext()
    client._encryption_context.set_client_key("00000000")
    return client


class TestConcurrentControl:
    def test_concurrent_calls_are_sent_one_at_a_time(self):
        ctx = FakeContext()
        client = _client(ctx)

        async def run() -> list[bool]:
            return await asyncio.gather(*(client.set_control_value(f"k{i}", i) for i in range(5)))

        assert asyncio.run(run()) == [True] * 5
        assert ctx.max_in_flight == 1
        keys = ctx.sends(Client.CONTROL_PATH)
        assert keys == ["00000001", "00000002", "00000003", "00000004", "00000005"]
        # Each request is answered before the next one goes out.
        assert [kind for kind, _, _ in ctx.events] == ["send", "recv"] * 5

    def test_resync_does_not_interleave_with_other_calls(self):
        # The second control request on the wire fails, so the call that sent it
        # resyncs while three other calls are waiting.
        ctx = FakeContext(control_reply=lambda i: "failed" if i == 1 else "success")
        client = _client(ctx)

        async def run() -> list[bool]:
            return await asyncio.gather(*(client.set_control_value(f"k{i}", i) for i in range(4)))

        assert asyncio.run(run()) == [True] * 4
        assert ctx.max_in_flight == 1
        sends = [(path, key) for kind, path, key in ctx.events if kind == "send"]
        assert sends == [
            (Client.CONTROL_PATH, "00000001"),
            (Client.CONTROL_PATH, "00000002"),  # fails
            (Client.SYNC_PATH, None),
            # The failed call retries first, with the counter from the new key.
            (Client.CONTROL_PATH, "0000A001"),
            (Client.CONTROL_PATH, "0000A002"),
            (Client.CONTROL_PATH, "0000A003"),
        ]
        assert [kind for kind, _, _ in ctx.events] == ["send", "recv"] * 6

    def test_set_control_value_still_returns_false_after_retries(self):
        ctx = FakeContext(control_reply=lambda _: "failed")
        client = _client(ctx)

        assert asyncio.run(client.set_control_value("k", 1, retry_count=2)) is False
        assert len(ctx.sends(Client.CONTROL_PATH)) == 3
        assert len(ctx.sends(Client.SYNC_PATH)) == 1


class TestControlTimeout:
    def test_timeout_counts_as_failed_attempt(self):
        # The first request is lost; the call resyncs and the retry succeeds.
        ctx = FakeContext(control_reply=lambda i: DROP if i == 0 else "success")
        client = _client(ctx)

        result = asyncio.run(client.set_control_value("k", 1, timeout=0.05))

        assert result is True
        sends = [(path, key) for kind, path, key in ctx.events if kind == "send"]
        assert sends == [
            (Client.CONTROL_PATH, "00000001"),
            (Client.SYNC_PATH, None),
            (Client.CONTROL_PATH, "0000A001"),
        ]

    def test_timeouts_exhaust_retries_and_return_false(self):
        ctx = FakeContext(control_reply=lambda _: DROP)
        client = _client(ctx)

        result = asyncio.run(
            client.set_control_values({"k": 1}, retry_count=2, resync=False, timeout=0.02)
        )

        assert result is False
        assert len(ctx.sends(Client.CONTROL_PATH)) == 3
        assert ctx.sends(Client.SYNC_PATH) == []
        assert ctx.in_flight == 0

    def test_lost_resync_times_out_and_retries_continue(self):
        ctx = FakeContext(
            control_reply=lambda i: "failed" if i == 0 else "success",
            sync_reply=lambda _: DROP,
        )
        client = _client(ctx)

        result = asyncio.run(client.set_control_value("k", 1, timeout=0.05))

        assert result is True
        # The lost sync left the key alone, so the counter just carries on.
        assert ctx.sends(Client.CONTROL_PATH) == ["00000001", "00000002"]

    def test_timed_out_call_releases_the_lock_for_the_next_call(self):
        ctx = FakeContext(control_reply=lambda i: DROP if i == 0 else "success")
        client = _client(ctx)

        async def run() -> tuple[bool, bool]:
            return await asyncio.gather(
                client.set_control_values({"a": 1}, retry_count=0, resync=False, timeout=0.05),
                client.set_control_values({"b": 2}, timeout=0.05),
            )

        assert list(asyncio.run(run())) == [False, True]
        assert ctx.max_in_flight == 1
        assert ctx.sends(Client.CONTROL_PATH) == ["00000001", "00000002"]
