"""A simulated purifier, which answers over the real network protocol on this computer."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from aiocoap import Message

from aioairctrl.coap.encryption import EncryptionContext

HOST = "127.0.0.1"

# Message types of CoAP (RFC 7252, section 3)
CONFIRMABLE = 0
NON_CONFIRMABLE = 1
ACKNOWLEDGEMENT = 2
RESET = 3

# Option numbers of CoAP
OBSERVE = 6
MAX_AGE = 14


@dataclass
class Request:
    """A request as it arrived at the device."""

    method: str
    path: str
    type: int
    observe: int | None
    payload: str


class SimulatedDevice(asyncio.DatagramProtocol):
    """Reports a status and records the requests and commands it gets."""

    def __init__(self) -> None:
        self.status: dict[str, Any] = {"name": "Büro", "pwr": "1", "pm25": 7}
        self.max_age: int | None = None
        # Whether it goes on reporting after an answer
        self.observable = True
        self.requests: list[Request] = []
        # The content of each command, refused ones included, and the key it was encrypted with
        self.commands: list[dict[str, Any]] = []
        self.keys: list[str] = []
        # What it sends instead of the next client keys
        self.invalid_keys: list[str] = []
        # How many messages the client has confirmed or rejected
        self.confirmations = 0
        self.resets = 0
        # Whether it asks for a confirmation of its reports
        self.confirmable = False
        # What can go wrong
        self.silent = False
        self.refuse_all = False
        # Changes the encrypted content of the next report
        self.damage: Callable[[str], str] | None = None

        self._syncs = 0
        self._last_key = 0
        self._message_id = 0
        self._reports = 0
        # Like a real device, it only reports to whoever asked last.
        self._observer: tuple[bytes, Any] | None = None

    @property
    def port(self) -> int:
        return self._transport.get_extra_info("sockname")[1]

    @property
    def paths(self) -> list[str]:
        """Return the last part of each requested path, in order."""
        return [request.path.rsplit("/", 1)[-1] for request in self.requests]

    def change(self, **values: Any) -> None:
        """Change the status and report it."""
        assert self._observer is not None, "nobody observes the device"
        self.status.update(values)
        self._report()

    def outdate_key(self) -> None:
        """Expect a higher key than the client has, until it asks for a new one."""
        self._last_key = 0xF0000000

    def disappear(self) -> None:
        """Close the port, so that the network reports an error to the client."""
        self._transport.close()

    def connection_made(self, transport: Any) -> None:
        self._transport = transport

    def datagram_received(self, data: bytes, addr: Any) -> None:
        message_type = (data[0] >> 4) & 0b11
        if message_type == ACKNOWLEDGEMENT:
            self.confirmations += 1
            return
        if message_type == RESET:
            self.resets += 1
            return

        message = Message.decode(data)
        request = Request(
            method=str(message.code),
            path="/" + "/".join(message.opt.uri_path),
            type=message_type,
            observe=message.opt.observe,
            payload=message.payload.decode(),
        )
        self.requests.append(request)
        if self.silent:
            return

        match request.path:
            case "/sys/dev/sync":
                self._syncs += 1
                self._last_key = self._syncs * 0x0A000000
                key = self.invalid_keys.pop(0) if self.invalid_keys else f"{self._last_key:08X}"
                self._send(message.token, addr, key)
            case "/sys/dev/status":
                self._observer = (message.token, addr)
                self._report()
            case "/sys/dev/control":
                accepted = self._receive_command(request.payload)
                answer = {"status": "success" if accepted else "failed"}
                self._send(message.token, addr, json.dumps(answer))
            case _:
                raise AssertionError(f"unexpected request to {request.path}")

    def _receive_command(self, payload: str) -> bool:
        """Record a command and return True if the device accepts it."""
        key = payload[:8]
        self.keys.append(key)
        self.commands.append(json.loads(EncryptionContext().decrypt(payload)))
        if self.refuse_all or int(key, 16) <= self._last_key:
            return False
        self._last_key = int(key, 16)
        return True

    def _report(self) -> None:
        assert self._observer is not None
        token, addr = self._observer
        self._reports += 1
        options = [(OBSERVE, self._reports)] if self.observable else []
        if self.max_age is not None:
            options.append((MAX_AGE, self.max_age))
        encryption = EncryptionContext()
        encryption.set_client_key(f"{self._reports:08X}")
        payload = encryption.encrypt(json.dumps({"state": {"reported": self.status}}))
        if self.damage is not None:
            payload, self.damage = self.damage(payload), None
        message_type = CONFIRMABLE if self.confirmable else NON_CONFIRMABLE
        self._send(token, addr, payload, options, message_type)

    def _send(
        self,
        token: bytes,
        addr: Any,
        payload: str,
        options: list[tuple[int, int]] | None = None,
        message_type: int = NON_CONFIRMABLE,
    ) -> None:
        """Send a "2.05 Content" message, put together by hand to not depend on aiocoap."""
        self._message_id += 1
        header = bytes([0x40 | message_type << 4 | len(token), 0x45])
        message = header + self._message_id.to_bytes(2, "big") + token
        previous = 0
        for number, value in options or []:
            content = value.to_bytes((value.bit_length() + 7) // 8, "big")
            message += bytes([(number - previous) << 4 | len(content)]) + content
            previous = number
        self._transport.sendto(message + b"\xff" + payload.encode(), addr)


async def wait_until(condition: Callable[[], bool]) -> None:
    """Wait until something has happened. The timeout of `run` ends it if it never does."""
    while not condition():
        await asyncio.sleep(0.001)


def run(scenario: Callable[[SimulatedDevice], Awaitable[None]]) -> None:
    """Run a scenario with a simulated device."""

    async def main() -> None:
        loop = asyncio.get_running_loop()
        transport, device = await loop.create_datagram_endpoint(
            SimulatedDevice, local_addr=(HOST, 0)
        )
        try:
            async with asyncio.timeout(10):
                await scenario(device)
        finally:
            transport.close()

    asyncio.run(main())
