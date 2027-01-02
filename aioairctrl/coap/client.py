"""CoAP client for Philips air purifiers."""

import json
import logging
import os

from aiocoap import (
    Context,
    Message,
    Unreliable,
)
from aiocoap.numbers.codes import (
    GET,
    POST,
)

from aioairctrl.coap.encryption import DigestMismatchException, EncryptionContext

logger = logging.getLogger(__name__)


class Client:
    # How often to ask for the client key if the device sends an invalid one
    SYNC_ATTEMPTS = 3

    STATUS_PATH = "/sys/dev/status"
    CONTROL_PATH = "/sys/dev/control"
    SYNC_PATH = "/sys/dev/sync"

    def __init__(self, host, port=5683):
        self.host = host
        self.port = port
        # Both are set together in _init; kept as None so shutdown() is safe to
        # call even if _init never completed.
        self._client_context: Context | None = None
        self._encryption_context: EncryptionContext | None = None

    @property
    def _ctx(self) -> Context:
        if self._client_context is None:
            raise RuntimeError("Client not initialized or already shut down; use Client.create()")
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
        """Close the connection. Does nothing if it is already closed."""
        # aiocoap cannot shut down a context twice.
        context, self._client_context = self._client_context, None
        if context is not None:
            await context.shutdown()

    async def _sync(self):
        """Exchange a nonce with the device to obtain the initial client key.

        The client sends a random 4-byte hex string; the device responds with
        the client key that must be used for all subsequent encrypted messages.

        Some devices send an invalid key now and then, for example with zero bytes
        in it, so ask again in that case. If no key is valid, the current one is kept:
        without a valid key, commands fail, but the status can still be read.
        """
        for _ in range(self.SYNC_ATTEMPTS):
            client_key = await self._request_client_key()
            try:
                self._enc.set_client_key(client_key)
                return
            except ValueError:
                logger.warning("device sent an invalid key: %r", client_key)

    async def _request_client_key(self) -> str:
        logger.debug("syncing")
        sync_request = os.urandom(4).hex().upper()
        request = Message(
            code=POST,
            transport_tuning=Unreliable,
            uri=f"coap://{self.host}:{self.port}{self.SYNC_PATH}",
            payload=sync_request.encode(),
        )
        response = await self._ctx.request(request).response
        client_key = response.payload.decode(errors="replace")
        logger.debug("synced: %s", client_key)
        return client_key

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
        """Async generator that yields state_reported dicts as the device pushes updates.

        A status that cannot be read is logged and skipped. Some devices send one now and then.
        """

        def decrypt_status(response):
            payload_encrypted = response.payload.decode()
            payload = self._enc.decrypt(payload_encrypted)
            logger.debug("observation status: %s", payload)
            status = json.loads(payload)
            return status["state"]["reported"]

        def read_status(response):
            """Return the status, or None if it cannot be read."""
            try:
                return decrypt_status(response)
            except (DigestMismatchException, ValueError, KeyError, TypeError) as err:
                logger.warning("dropping unreadable status notification: %r", err)
                return None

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
            if (status := read_status(response)) is not None:
                yield status
            if observation is not None:
                async for response in observation:
                    if (status := read_status(response)) is not None:
                        yield status
        finally:
            # Cancel the observation when the caller stops iterating, so aiocoap frees
            # its resources. If it ended by itself, for example because of a network
            # error, aiocoap has already cancelled it and does not allow it twice.
            if observation is not None and not observation.cancelled:
                observation.cancel()

    async def set_control_value(self, key, value, retry_count=5, resync=True) -> bool:
        return await self.set_control_values(
            data={key: value}, retry_count=retry_count, resync=resync
        )

    async def set_control_values(self, data: dict, retry_count=5, resync=True) -> bool:
        """Send a control command to the device, retrying on failure.

        On the first failure, if resync=True, the client re-syncs the
        encryption key before retrying. Subsequent failures retry without
        re-syncing (stale key is unlikely to be the cause after one resync).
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
        for attempt in range(retry_count + 1):
            payload_encrypted = self._enc.encrypt(payload)
            request = Message(
                code=POST,
                transport_tuning=Unreliable,
                uri=f"coap://{self.host}:{self.port}{self.CONTROL_PATH}",
                payload=payload_encrypted.encode(),
            )
            response = await self._ctx.request(request).response
            logger.debug("RESPONSE: %s", response.payload)
            result = json.loads(response.payload)
            if result.get("status") == "success":
                return True
            if attempt == 0 and resync:
                logger.debug("set_control_value failed, resyncing...")
                await self._sync()
            else:
                logger.debug(
                    "set_control_value failed, retrying (attempt %d/%d)...",
                    attempt + 1,
                    retry_count,
                )
        logger.error("set_control_value failed: %s", data)
        return False
