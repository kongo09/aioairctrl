# parse_args calls parser.parse_args() which reads sys.argv, so we patch it
import asyncio
import json
from unittest.mock import patch

import pytest

from aioairctrl.cli import async_main
from tests.simulated_device import HOST, SimulatedDevice, run, wait_until


def _parse(argv):
    from aioairctrl.cli import parse_args

    with patch("sys.argv", ["aioairctrl"] + argv):
        return parse_args()


class TestParseArgs:
    def test_status_command(self):
        args = _parse(["-H", "192.168.1.1", "status"])
        assert args.host == "192.168.1.1"
        assert args.port == 5683
        assert args.command == "status"
        assert args.json is False

    def test_status_json_flag(self):
        args = _parse(["-H", "192.168.1.1", "status", "-J"])
        assert args.json is True

    def test_custom_port(self):
        args = _parse(["-H", "192.168.1.1", "-P", "1234", "status"])
        assert args.port == 1234

    def test_debug_flag(self):
        args = _parse(["-H", "192.168.1.1", "-D", "status"])
        assert args.debug is True

    def test_status_observe_command(self):
        args = _parse(["-H", "192.168.1.1", "status-observe"])
        assert args.command == "status-observe"

    def test_set_command_single_value(self):
        args = _parse(["-H", "192.168.1.1", "set", "pwr=1"])
        assert args.values == ["pwr=1"]

    def test_set_command_multiple_values(self):
        args = _parse(["-H", "192.168.1.1", "set", "pwr=1", "mode=2"])
        assert args.values == ["pwr=1", "mode=2"]

    def test_set_command_value_as_int_flag(self):
        args = _parse(["-H", "192.168.1.1", "set", "-I", "pwr=1"])
        assert args.value_as_int is True

    def test_missing_host_exits(self):
        with pytest.raises(SystemExit):
            _parse(["status"])

    def test_missing_command_exits(self):
        with pytest.raises(SystemExit):
            _parse(["-H", "192.168.1.1"])


async def _main(device: SimulatedDevice, *argv: str) -> None:
    """Run the command line tool with a simulated device."""
    with patch("sys.argv", ["aioairctrl", "-H", HOST, "-P", str(device.port), *argv]):
        await async_main()


class TestStatus:
    def test_text(self, capsys):
        async def scenario(device: SimulatedDevice) -> None:
            device.max_age = 180
            await _main(device, "status")
            assert capsys.readouterr().out == f"{device.status}\nmax_age = 180\n"

        run(scenario)

    def test_json(self, capsys):
        async def scenario(device: SimulatedDevice) -> None:
            await _main(device, "status", "--json")
            assert json.loads(capsys.readouterr().out) == device.status

        run(scenario)

    def test_observe(self, capsys):
        lines = []

        def printed(count: int) -> bool:
            lines.extend(capsys.readouterr().out.splitlines())
            return len(lines) >= count

        async def scenario(device: SimulatedDevice) -> None:
            task = asyncio.create_task(_main(device, "status-observe", "--json"))
            await wait_until(lambda: printed(1))
            device.change(pm25=8)
            await wait_until(lambda: printed(2))
            task.cancel()
            await task
            assert [json.loads(line)["pm25"] for line in lines] == [7, 8]

        run(scenario)


class TestSet:
    @pytest.mark.parametrize(
        ("argv", "expected"),
        [
            (["pwr=1"], {"pwr": "1"}),
            (["pwr=1", "mode=2"], {"pwr": "1", "mode": "2"}),
            (["filter=A=B"], {"filter": "A=B"}),
            (["active=true"], {"active": True}),
            (["active=false"], {"active": False}),
            (["-I", "speed=3"], {"speed": 3}),
            (["-I", "active=true", "speed=3"], {"active": True, "speed": 3}),
        ],
    )
    def test_values(self, argv, expected):
        async def scenario(device: SimulatedDevice) -> None:
            await _main(device, "set", *argv)
            [command] = device.commands
            app = {"CommandType": "app", "DeviceId": "", "EnduserId": ""}
            # Compare the text, because 1 == True in Python.
            assert json.dumps(command["state"]["desired"]) == json.dumps(app | expected)

        run(scenario)

    def test_invalid_int_sends_nothing(self, capsys):
        async def scenario(device: SimulatedDevice) -> None:
            await _main(device, "set", "-I", "speed=3", "pwr=on")
            assert device.commands == []
            assert "Cannot encode value 'on' as int" in capsys.readouterr().out

        run(scenario)
