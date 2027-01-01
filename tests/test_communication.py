"""Tests for the client with a simulated device: what goes over the network, and what comes back."""

import asyncio
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import pytest
from aiocoap import Context

from aioairctrl import CoAPClient
from tests.simulated_device import HOST, NON_CONFIRMABLE, SimulatedDevice, run, wait_until


@asynccontextmanager
async def connect(device: SimulatedDevice) -> AsyncIterator[CoAPClient]:
    client = await CoAPClient.create(host=HOST, port=device.port)
    try:
        yield client
    finally:
        await client.shutdown()


class TestConnect:
    def test_asks_for_the_key(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device):
                [request] = device.requests
                assert (request.method, request.path) == ("POST", "/sys/dev/sync")
                assert re.fullmatch("[0-9A-F]{8}", request.payload)

        run(scenario)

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


class TestLostAnswers:
    def test_command_is_sent_again(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                device.lose_answers = 1
                assert await client.set_control_value("pwr", "1", timeout=0.1) is True

            assert device.paths == ["sync", "control", "sync", "control"]
            assert device.commands[0] == device.commands[1]

        run(scenario)

    def test_sync_gets_lost_too(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                device.lose_answers = 2
                # The device has a new key that the client doesn't know, so it refuses this command.
                assert (
                    await client.set_control_value("pwr", "1", retry_count=1, timeout=0.1) is False
                )
                # The next command gets the new key.
                assert await client.set_control_value("pwr", "1", timeout=0.1) is True

        run(scenario)

    def test_gives_up(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                device.silent = True
                assert await client.set_control_value("pwr", "1", timeout=0.02) is False
                assert device.paths == ["sync", "control", "sync"] + ["control"] * 5

        run(scenario)


class TestSimultaneousCommands:
    def test_one_at_a_time(self):
        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                device.outdate_key()
                results = await asyncio.gather(
                    *(client.set_control_value("om", value) for value in range(4))
                )
                assert results == [True] * 4

            # Only the first one is refused, and it finishes before the others start.
            assert device.paths == ["sync", "control", "sync"] + ["control"] * 4
            sent = [command["state"]["desired"]["om"] for command in device.commands]
            assert sent == [0, 0, 1, 2, 3]

        run(scenario)

    def test_caller_gives_up(self):
        """Home Assistant doesn't wait for all attempts, so it ends them in the middle."""

        async def scenario(device: SimulatedDevice) -> None:
            async with connect(device) as client:
                device.silent = True
                results = await asyncio.gather(
                    *(
                        asyncio.wait_for(client.set_control_value("om", value), 0.1)
                        for value in range(3)
                    ),
                    return_exceptions=True,
                )
                assert [type(result) for result in results] == [TimeoutError] * 3
                # The others were still waiting for the first one and are never sent.
                assert device.paths == ["sync", "control"]

                device.silent = False
                assert await client.set_control_value("om", 3) is True
                assert [command["state"]["desired"]["om"] for command in device.commands] == [3]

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
