"""Tests for the client with a simulated device: what goes over the network, and what comes back."""

import asyncio
import hashlib
import re
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

import pytest
from aiocoap import Context
from aiocoap.error import LibraryShutdown, NetworkError

from aioairctrl import CoAPClient
from aioairctrl.coap.encryption import EncryptionContext
from tests.simulated_device import HOST, NON_CONFIRMABLE, SimulatedDevice, run, wait_until


@asynccontextmanager
async def connect(device: SimulatedDevice) -> AsyncIterator[CoAPClient]:
    client = await CoAPClient.create(host=HOST, port=device.port)
    try:
        yield client
    finally:
        await client.shutdown()


# The first two were recorded from real devices.
INVALID_KEYS = ["27AA\0\0\0\0", "31\0\0\0\0\0\0", "", "0A00000", "0A0000000", "0A00000G"]


class TestConnect:
    def test_asks_for_the_key(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device):
                [request] = device.requests
                assert (request.method, request.path) == ("POST", "/sys/dev/sync")
                assert re.fullmatch("[0-9A-F]{8}", request.payload)

        run(scenario)

    @pytest.mark.parametrize("key", INVALID_KEYS)
    def test_asks_again_if_the_key_is_invalid(self, key: str):
        async def scenario(device: SimulatedDevice) -> None:
            device.invalid_keys = [key]
            async with connect(device) as client:
                assert device.paths == ["sync", "sync"]
                assert await client.set_control_value("pwr", "1") is True
                assert device.keys == ["14000001"]

        run(scenario)

    def test_no_valid_key(self, caplog):
        async def scenario(device: SimulatedDevice) -> None:
            device.invalid_keys = INVALID_KEYS[:3]
            async with connect(device) as client:
                assert device.paths == ["sync"] * 3
                # The status has its own key, so it can still be read.
                status, _ = await client.get_status()
                assert status == device.status
                with pytest.raises(ValueError):
                    await client.set_control_value("pwr", "1")
                assert not device.commands

        run(scenario)
        assert caplog.text.count("invalid key") == 3

    def test_cleans_up_if_the_device_does_not_answer(self, monkeypatch):
        closed = []
        shutdown = Context.shutdown

        async def record_shutdown(context: Context) -> None:
            closed.append(context)
            await shutdown(context)

        monkeypatch.setattr(Context, "shutdown", record_shutdown)

        async def scenario(device: SimulatedDevice) -> None:
            device.silent = True
            connecting = asyncio.create_task(CoAPClient.create(host=HOST, port=device.port))
            await wait_until(lambda: bool(device.requests))
            assert not closed

            connecting.cancel()
            with pytest.raises(asyncio.CancelledError):
                await connecting
            assert len(closed) == 1

        run(scenario)

    def test_shut_down_twice(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                await client.shutdown()
                await client.shutdown()
                with pytest.raises(RuntimeError, match="shut down"):
                    await client.get_status()

        run(scenario)

    def test_a_client_that_never_connected(self):
        async def scenario(device: SimulatedDevice) -> None:
            client = CoAPClient(HOST, device.port)
            with pytest.raises(RuntimeError):
                await client.get_status()
            await client.shutdown()
            assert not device.requests

        run(scenario)


class TestStatus:
    @pytest.mark.parametrize(("sent", "expected"), [(None, 60), (180, 180)])
    def test_get_status(self, sent: int | None, expected: int):
        async def scenario(device: SimulatedDevice) -> None:
            device.max_age = sent
            async with connect(device) as client:
                assert await client.get_status() == (device.status, expected)

                request = device.requests[-1]
                assert (request.method, request.path) == ("GET", "/sys/dev/status")
                # The device only answers a request to observe it.
                assert request.observe == 0

        run(scenario)

    def test_observe_status(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                updates = client.observe_status()
                assert await anext(updates) == {"name": "Büro", "pwr": "1", "pm25": 7}
                for value in (8, 9, 10):
                    device.change(pm25=value)
                    assert await anext(updates) == {"name": "Büro", "pwr": "1", "pm25": value}

                # One request is enough for all updates.
                assert device.paths == ["sync", "status"]
                assert device.requests[-1].observe == 0
                assert device.resets == 0
                await updates.aclose()

        run(scenario)

    def test_stop_observing(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                updates = client.observe_status()
                await anext(updates)
                # aiocoap only confirms or rejects an update if the device asks for it.
                device.confirmable = True
                device.change(pm25=8)
                await wait_until(lambda: device.confirmations == 1)
                await updates.aclose()

                # It notices that with the next update, and rejects the ones after it.
                while not device.resets:
                    device.change(pm25=9)
                    await asyncio.sleep(0.01)

                # The connection still works.
                assert await client.set_control_value("pwr", "0") is True

        run(scenario)

    def test_device_ends_the_observation(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                updates = client.observe_status()
                await anext(updates)
                device.observable = False
                device.change(pm25=8)
                # The last status still arrives, and then it ends without an error.
                assert [status["pm25"] async for status in updates] == [8]

        run(scenario)

    def test_network_error_while_observing(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                device.disappear()
                with pytest.raises(NetworkError):
                    await anext(client.observe_status())

        run(scenario)

    def test_shut_down_while_observing(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                updates = client.observe_status()
                await anext(updates)
                update = asyncio.ensure_future(anext(updates))
                await asyncio.sleep(0)
                await client.shutdown()
                with pytest.raises(LibraryShutdown):
                    await update

        run(scenario)

    def test_send_a_command_while_observing(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                updates = client.observe_status()
                await anext(updates)
                assert await client.set_control_value("pwr", "0") is True
                device.change(pwr="0")
                assert (await anext(updates))["pwr"] == "0"
                await updates.aclose()

        run(scenario)


def _zero_bytes(payload: str) -> str:
    """Put two zero bytes into the content, with a matching checksum, as real devices did (#14)."""
    content = payload[:-64]
    middle = len(content) // 2
    content = content[:middle] + "\0\0" + content[middle + 2 :]
    return content + hashlib.sha256(content.encode()).hexdigest().upper()


def _wrong_checksum(payload: str) -> str:
    return payload[:-64] + "0" * 64


def _garbled(old: str, new: str) -> Callable[[str], str]:
    """Change the text before it is encrypted, so that the checksum is right."""

    def damage(payload: str) -> str:
        encryption = EncryptionContext()
        encryption.set_client_key(payload[:8])
        content = encryption.decrypt(payload)
        assert old in content
        return encryption.encrypt(content.replace(old, new, 1))

    return damage


@pytest.mark.parametrize(
    "damage",
    [
        _zero_bytes,
        _wrong_checksum,
        # Recorded from a real device (#14)
        pytest.param(
            _garbled('"state": {"reported"', '"st`\x00\x12-H\x01%rnsjzted"'), id="garbled_text"
        ),
        pytest.param(_garbled('"state"', '"st#te"'), id="garbled_name"),
        pytest.param(_garbled('"state": ', '"state": 1, "": '), id="garbled_structure"),
    ],
)
class TestUnreadableStatus:
    def test_first_status(self, damage, caplog):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                device.damage = damage
                updates = client.observe_status()
                update = asyncio.ensure_future(anext(updates))
                await wait_until(lambda: "unreadable status" in caplog.text or update.done())
                assert not update.done()

                device.change(pm25=8)
                assert (await update)["pm25"] == 8
                # It goes on without asking the device again.
                assert device.paths == ["sync", "status"]
                await updates.aclose()

        run(scenario)
        assert caplog.text.count("unreadable status") == 1

    def test_later_status(self, damage, caplog):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                updates = client.observe_status()
                assert (await anext(updates))["pm25"] == 7

                update = asyncio.ensure_future(anext(updates))
                device.damage = damage
                device.change(pm25=8)
                await wait_until(lambda: "unreadable status" in caplog.text or update.done())
                assert not update.done()

                device.change(pm25=9)
                assert (await update)["pm25"] == 9
                assert device.paths == ["sync", "status"]
                await updates.aclose()

        run(scenario)
        assert caplog.text.count("unreadable status") == 1


class TestCommands:
    def test_content(self):
        values: dict[str, Any] = {"pwr": "1", "D03102": 1, "uil": True, "D01S03": "Büro"}

        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                assert await client.set_control_values(values) is True

            assert (device.requests[-1].method, device.paths) == ("POST", ["sync", "control"])
            [command] = device.commands
            app = {"CommandType": "app", "DeviceId": "", "EnduserId": ""}
            assert command == {"state": {"desired": app | values}}
            # 1 == True in Python, but not for a device
            assert command["state"]["desired"]["D03102"] is not True
            assert command["state"]["desired"]["uil"] is True

        run(scenario)

    def test_each_command_has_the_next_key(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                for value in range(3):
                    assert await client.set_control_value("om", value) is True

            assert device.keys == ["0A000001", "0A000002", "0A000003"]
            assert [command["state"]["desired"]["om"] for command in device.commands] == [0, 1, 2]

        run(scenario)

    def test_outdated_key(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                device.outdate_key()
                assert await client.set_control_value("pwr", "1") is True

            assert device.paths == ["sync", "control", "sync", "control"]
            assert device.keys == ["0A000001", "14000001"]
            assert device.commands[0] == device.commands[1]

        run(scenario)

    def test_outdated_key_and_the_new_one_is_invalid(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                device.outdate_key()
                device.invalid_keys = INVALID_KEYS[:1]
                assert await client.set_control_value("pwr", "1") is True

            assert device.paths == ["sync", "control", "sync", "sync", "control"]
            assert device.keys == ["0A000001", "1E000001"]

        run(scenario)

    @pytest.mark.parametrize(
        ("options", "expected"),
        [
            ({}, ["control", "sync"] + ["control"] * 5),
            ({"retry_count": 2}, ["control", "sync", "control", "control"]),
            ({"retry_count": 2, "resync": False}, ["control"] * 3),
        ],
    )
    def test_refused_to_the_end(self, options: dict[str, Any], expected: list[str]):
        async def scenario(device: SimulatedDevice) -> None:
            device.refuse_all = True
            async with connect(device) as client:
                assert await client.set_control_value("pwr", "1", **options) is False
                assert await client.set_control_values({"pwr": "1"}, **options) is False

            assert device.paths == ["sync"] + expected * 2

        run(scenario)


def test_all_requests_are_non_confirmable():
    async def scenario(device: SimulatedDevice) -> None:
        async with connect(device) as client:
            await client.get_status()
            updates = client.observe_status()
            await anext(updates)
            await updates.aclose()
            device.outdate_key()
            await client.set_control_value("pwr", "1")

        assert device.paths == ["sync", "status", "status", "control", "sync", "control"]
        assert {request.type for request in device.requests} == {NON_CONFIRMABLE}

    run(scenario)
