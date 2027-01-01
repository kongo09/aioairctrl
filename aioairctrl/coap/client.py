"""CoAP client for Philips air purifiers."""

import asyncio
import json
import logging
import os
from typing import Any

from aiocoap import (
    Context,
    Message,
    Unreliable,
)
from aiocoap.numbers.codes import (
    GET,
    POST,
)

from aioairctrl.coap.encryption import EncryptionContext

logger = logging.getLogger(__name__)

# Seconds for each attempt. Devices answer within a second, but finding one in the network can
# take up to 3 seconds. Only an attempt after that looks for it again.
DEFAULT_CONTROL_TIMEOUT = 3.0


class Client:
    STATUS_PATH = "/sys/dev/status"
    CONTROL_PATH = "/sys/dev/control"
    SYNC_PATH = "/sys/dev/sync"

    def __init__(self, host: str, port: int = 5683) -> None:
        """Create an uninitialized client; use Client.create() instead.

        Args:
            host: Hostname or IP address of the device.
            port: CoAP port of the device.
        """
        self.host = host
        self.port = port
        # Both are set together in _init; kept as None so shutdown() is safe to
        # call even if _init never completed.
        self._client_context: Context | None = None
        self._encryption_context: EncryptionContext | None = None
        # Held for a whole set_control_values call, retries and resync included.
        # All control requests draw from one encryption counter, and a resync
        # resets it, so the device must see them one at a time.
        self._control_lock = asyncio.Lock()

    @property
    def _ctx(self) -> Context:
        if self._client_context is None:
            raise RuntimeError("Client not initialized; use Client.create()")
        return self._client_context

    @property
    def _enc(self) -> EncryptionContext:
        if self._encryption_context is None:
            raise RuntimeError("Client not initialized; use Client.create()")
        return self._encryption_context

    async def _init(self):
        self._client_context = await Context.create_client_context(transports=["simple6"])
        self._encryption_context = EncryptionContext()
        try:
            await self._sync()
        except BaseException:
            # Ensure the aiocoap context is always cleaned up, even on
            # cancellation (asyncio.CancelledError is a BaseException).
            await self._client_context.shutdown()
            raise

    @classmethod
    async def create(cls, *args, **kwargs):
        """Async factory — use instead of the constructor."""
        obj = cls(*args, **kwargs)
        await obj._init()
        return obj

    async def shutdown(self) -> None:
        if self._client_context:
            await self._client_context.shutdown()

    async def _sync(self):
        """Exchange a nonce with the device to obtain the initial client key.

        The client sends a random 4-byte hex string; the device responds with
        the client key that must be used for all subsequent encrypted messages.
        """
        logger.debug("syncing")
        sync_request = os.urandom(4).hex().upper()
        request = Message(
            code=POST,
            transport_tuning=Unreliable,
            uri=f"coap://{self.host}:{self.port}{self.SYNC_PATH}",
            payload=sync_request.encode(),
        )
        response = await self._ctx.request(request).response
        client_key = response.payload.decode()
        logger.debug("synced: %s", client_key)
        self._enc.set_client_key(client_key)

    async def get_status(self):
        """Return (state_reported, max_age) for the current device status."""
        logger.debug("retrieving status")
        request = Message(
            code=GET,
            transport_tuning=Unreliable,
            uri=f"coap://{self.host}:{self.port}{self.STATUS_PATH}",
        )
        # observe=0 registers a CoAP observation; the first response carries
        # the current state, which is all we consume here.
        request.opt.observe = 0
        response = await self._ctx.request(request).response
        payload_encrypted = response.payload.decode()
        payload = self._enc.decrypt(payload_encrypted)
        logger.debug("status: %s", payload)
        state_reported = json.loads(payload)
        max_age = 60
        if response.opt.max_age is not None:
            max_age = response.opt.max_age
            logger.debug("max age = %s", max_age)
        return state_reported["state"]["reported"], max_age

    async def observe_status(self):
        """Async generator that yields state_reported dicts as the device pushes updates."""

        def decrypt_status(response):
            payload_encrypted = response.payload.decode()
            payload = self._enc.decrypt(payload_encrypted)
            logger.debug("observation status: %s", payload)
            status = json.loads(payload)
            return status["state"]["reported"]

        logger.debug("observing status")
        request = Message(
            code=GET,
            transport_tuning=Unreliable,
            uri=f"coap://{self.host}:{self.port}{self.STATUS_PATH}",
        )
        request.opt.observe = 0
        requester = self._ctx.request(request)
        observation = requester.observation
        try:
            response = await requester.response
            yield decrypt_status(response)
            if observation is not None:
                async for response in observation:
                    yield decrypt_status(response)
        finally:
            # Cancel the observation when the caller stops iterating, so the
            # device stops sending notifications and aiocoap frees its resources.
            if observation is not None:
                observation.cancel()

    async def set_control_value(
        self,
        key: str,
        value: Any,
        retry_count: int = 5,
        resync: bool = True,
        *,
        timeout: float = DEFAULT_CONTROL_TIMEOUT,
    ) -> bool:
        """Set a single control value on the device.

        Args:
            key: Name of the control value.
            value: Value to set.
            retry_count: Number of retries after the first attempt.
            resync: Whether to resync the client key after the first failed attempt.
            timeout: Seconds to wait for each response before counting the attempt
                as failed.

        Returns:
            True if the device accepted the command, False if every attempt failed.
        """
        return await self.set_control_values(
            data={key: value}, retry_count=retry_count, resync=resync, timeout=timeout
        )

    async def set_control_values(
        self,
        data: dict[str, Any],
        retry_count: int = 5,
        resync: bool = True,
        *,
        timeout: float = DEFAULT_CONTROL_TIMEOUT,
    ) -> bool:
        """Send a control command to the device, retrying on failure.

        On the first failure, if resync=True, the client re-syncs the
        encryption key before retrying. Subsequent failures retry without
        re-syncing (stale key is unlikely to be the cause after one resync).

        Concurrent calls on one client are serialized: each call holds the
        control lock until it returns, so its requests, retries and resync
        never interleave with those of another call.

        Args:
            data: Control values to set, keyed by name.
            retry_count: Number of retries after the first attempt.
            resync: Whether to resync the client key after the first failed attempt.
            timeout: Seconds to wait for each response (control or resync) before
                counting the attempt as failed.

        Returns:
            True if the device accepted the command, False if every attempt failed.
        """
        state_desired = {
            "state": {
                "desired": {
                    "CommandType": "app",
                    "DeviceId": "",
                    "EnduserId": "",
                    **data,
                }
            }
        }
        payload = json.dumps(state_desired)
        logger.debug("REQUEST: %s", payload)
        async with self._control_lock:
            for attempt in range(retry_count + 1):
                if await self._send_control(payload, timeout):
                    return True
                if attempt == 0 and resync:
                    logger.debug("set_control_value failed, resyncing...")
                    try:
                        async with asyncio.timeout(timeout):
                            await self._sync()
                    except TimeoutError:
                        logger.debug("resync timed out after %s s", timeout)
                else:
                    logger.debug(
                        "set_control_value failed, retrying (attempt %d/%d)...",
                        attempt + 1,
                        retry_count,
                    )
        logger.error("set_control_value failed: %s", data)
        return False

    async def _send_control(self, payload: str, timeout: float) -> bool:
        """Send one encrypted control request.

        Must be called with the control lock held.

        Args:
            payload: JSON control payload, unencrypted.
            timeout: Seconds to wait for the response.

        Returns:
            True if the device reported success, False if it reported anything
            else or did not answer within timeout.
        """
        payload_encrypted = self._enc.encrypt(payload)
        request = Message(
            code=POST,
            transport_tuning=Unreliable,
            uri=f"coap://{self.host}:{self.port}{self.CONTROL_PATH}",
            payload=payload_encrypted.encode(),
        )
        try:
            async with asyncio.timeout(timeout):
                response = await self._ctx.request(request).response
        except TimeoutError:
            logger.debug("set_control_value timed out after %s s", timeout)
            return False
        logger.debug("RESPONSE: %s", response.payload)
        result = json.loads(response.payload)
        return result.get("status") == "success"
