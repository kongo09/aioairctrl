"""Tests for the CoAP messages the client puts on the wire."""

import asyncio
import json
import warnings

from aioairctrl.coap.client import Client
from aioairctrl.coap.encryption import EncryptionContext

NON = 1
STATUS = {"state": {"reported": {"pwr": "1"}}}


class FakeDevice(asyncio.DatagramProtocol):
    """Minimal CoAP device which records the message type of each request."""

    def __init__(self):
        self.types = []
        self._enc = EncryptionContext()
        self._enc.set_client_key("AABBCCDD")

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if data[1] == 0:  # empty message, e.g. a reset
            return
        self.types.append((data[0] >> 4) & 0b11)
        if b"sync" in data:
            payload = b"AABBCCDD"
        elif b"control" in data:
            payload = b'{"status":"success"}'
        else:
            payload = self._enc.encrypt(json.dumps(STATUS)).encode()
        token = data[4 : 4 + (data[0] & 0x0F)]
        header = bytes([0x50 | len(token), 0x45]) + data[2:4]
        self.transport.sendto(header + token + b"\xff" + payload, addr)


async def _exercise_client():
    loop = asyncio.get_running_loop()
    transport, device = await loop.create_datagram_endpoint(FakeDevice, local_addr=("127.0.0.1", 0))
    client = await Client.create("127.0.0.1", transport.get_extra_info("sockname")[1])
    try:
        status, _ = await client.get_status()
        observed = await anext(client.observe_status())
        success = await client.set_control_values({"pwr": "1"})
    finally:
        await client.shutdown()
        transport.close()
    return device.types, status, observed, success


def test_requests_are_non_confirmable_without_deprecation_warning():
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        types, status, observed, success = asyncio.run(
            asyncio.wait_for(_exercise_client(), timeout=10)
        )

    assert types == [NON] * 4
    assert status == observed == STATUS["state"]["reported"]
    assert success is True
    assert not [w for w in caught if "mtype" in str(w.message)]
