"""Tests for Baichuan payload messages with the reversed magic header"""

from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from reolink_aio.baichuan.baichuan import Baichuan
from reolink_aio.baichuan.base_protocol import BaichuanBaseClientProtocol
from reolink_aio.baichuan.util import HEADER_MAGIC, REVERSED_HEADER_MAGIC
from reolink_aio.exceptions import UnexpectedDataError

TEST_HOST = "127.0.0.1"
UDP_CHUNK_SIZE = 1330
EXTENSION_LEN = 106
FAKE_JPEG = b"\xff\xd8\xff\xe0" + bytes(range(256)) * 40 + b"\xff\xd9" + b"\x00" * 62
SNAP_XML = "<?xml version='1.0' encoding='utf-8'?><body><Snap version=\"1.1\"><channelId>0</channelId><pictureSize>{size}</pictureSize></Snap></body>"


def _bc_message(magic: str, cmd_id: int, mess_id: int, status: int, payload: bytes = b"", extension: bytes = b"\x5a" * EXTENSION_LEN) -> bytes:
    """Baichuan message with a 24 byte header, message class 0000 and a (fake encrypted) extension in front of the payload"""
    header = (
        bytes.fromhex(magic)
        + cmd_id.to_bytes(4, byteorder="little")
        + (len(extension) + len(payload)).to_bytes(4, byteorder="little")
        + mess_id.to_bytes(4, byteorder="little")
        + status.to_bytes(2, byteorder="little")
        + bytes.fromhex("0000")
        + len(extension).to_bytes(4, byteorder="little")
    )
    return header + extension + payload


def _reversed_magic_snapshot(image: bytes, parts: int = 3) -> bytes:
    """Image split over several cmd_id 109 messages with the reversed magic and mess_id 0, closed by an empty message with status 201"""
    part_len = -(-len(image) // parts)
    chunks = [image[start:end] for start, end in zip(range(0, len(image), part_len), range(part_len, len(image) + part_len, part_len))]
    data = b"".join(_bc_message(REVERSED_HEADER_MAGIC, 109, 0, 200, chunk) for chunk in chunks)
    return data + _bc_message(REVERSED_HEADER_MAGIC, 109, 0, 201)


class _FakeConnection:
    """Answers cmd_id 109 with the Snap XML and then lets the protocol receive the payload in UDP sized chunks"""

    def __init__(self, protocol: BaichuanBaseClientProtocol, payload_data: bytes) -> None:
        self._protocol = protocol
        self._payload_data = payload_data

    async def send(self, _data: bytes, cmd_id: int, full_mess_id: int, _channel: int | None, _log_mess: str) -> tuple[bytes, int, bytes]:
        response = _bc_message(HEADER_MAGIC, cmd_id, full_mess_id, 200)
        loop = asyncio.get_running_loop()
        for start in range(0, len(self._payload_data), UDP_CHUNK_SIZE):
            end = start + UDP_CHUNK_SIZE
            loop.call_soon(self._protocol.bc_data_received, self._payload_data[start:end])
        return (response[: 24 + EXTENSION_LEN], 24, b"")


class TestBaichuanReversedMagic(unittest.IsolatedAsyncioTestCase):
    """Payload messages with the reversed magic header (Argus PT snapshot over UDP)"""

    async def asyncSetUp(self) -> None:
        self.baichuan = Baichuan(
            host=TEST_HOST,
            username="user",
            password="password",
            http_api=SimpleNamespace(nvr_name="test", _updating=False),  # type: ignore[arg-type]
        )
        self.baichuan._logged_in = True  # noqa: SLF001
        self.baichuan._connect_if_needed = AsyncMock()  # type: ignore[method-assign]
        self.baichuan._aes_encrypt = Mock(side_effect=lambda body: body)  # type: ignore[method-assign]
        self.protocol = BaichuanBaseClientProtocol(asyncio.get_running_loop(), TEST_HOST, push_callback=self.baichuan._push_callback)  # noqa: SLF001

    def _set_payload(self, payload_data: bytes, picture_size: int) -> None:
        self.baichuan._connection = _FakeConnection(self.protocol, payload_data)  # type: ignore[assignment]  # noqa: SLF001
        self.baichuan._decrypt = Mock(return_value=SNAP_XML.format(size=picture_size))  # type: ignore[method-assign]

    async def test_reversed_magic_header_is_parsed(self) -> None:
        push_callback = Mock()
        protocol = BaichuanBaseClientProtocol(asyncio.get_running_loop(), TEST_HOST, push_callback=push_callback)
        message = _bc_message(REVERSED_HEADER_MAGIC, 109, 0, 201)

        protocol.bc_data_received(message[0:3])  # start of the magic header only
        protocol.bc_data_received(message[3:])

        push_callback.assert_called_once_with(109, message, 24, b"")

    async def test_snapshot_with_reversed_magic_payload(self) -> None:
        # the camera reports a pictureSize larger than the payload it sends
        self._set_payload(_reversed_magic_snapshot(FAKE_JPEG), picture_size=len(FAKE_JPEG) + 192)

        image = await asyncio.wait_for(self.baichuan.snapshot(0), 5)

        self.assertEqual(image, FAKE_JPEG)
        self.assertEqual(self.baichuan._payload_queue, {})  # noqa: SLF001

    async def test_snapshot_size_mismatch_without_reversed_magic(self) -> None:
        self.baichuan._mess_id = 0  # noqa: SLF001
        full_mess_id = (1 << 8) + 1  # first mess_id of channel 0
        payload_data = _bc_message(HEADER_MAGIC, 109, full_mess_id, 200, FAKE_JPEG) + _bc_message(HEADER_MAGIC, 109, full_mess_id, 200)
        self._set_payload(payload_data, picture_size=len(FAKE_JPEG) + 192)

        with self.assertRaises(UnexpectedDataError):
            await asyncio.wait_for(self.baichuan.snapshot(0), 5)
