from __future__ import annotations

import asyncio
import hashlib
import os
import struct
from typing import Any


def _xor_keystream(secret: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    counter = 0
    pos = 0
    while pos < len(data):
        block = hashlib.sha256(secret + nonce + struct.pack(">I", counter)).digest()
        chunk = data[pos : pos + len(block)]
        for i, b in enumerate(chunk):
            out[pos + i] = b ^ block[i]
        pos += len(chunk)
        counter += 1
    return bytes(out)


def encode_obfs_frame(secret: bytes, payload: bytes) -> bytes:
    nonce = os.urandom(4)
    masked = _xor_keystream(secret, nonce, payload)
    return struct.pack(">H", len(masked) + 4) + nonce + masked


def decode_obfs_frame(secret: bytes, body: bytes) -> bytes:
    if len(body) < 5:
        raise ValueError("Short obfuscated frame")
    nonce, masked = body[:4], body[4:]
    return _xor_keystream(secret, nonce, masked)


class _SpokeLocalUDP(asyncio.DatagramProtocol):
    def __init__(self, relay: "SpokeTCPObfuscationClient") -> None:
        self.relay = relay
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.relay.last_wg_addr = addr
        self.relay.send_to_hub(data)


class SpokeTCPObfuscationClient:
    """Optional WireGuard UDP-over-TCP obfuscation client on the Spoke (local 127.0.0.1:51829 -> Hub TCP:8449)."""

    def __init__(self) -> None:
        self.enabled: bool = os.getenv("WG_TCP_OBFS_ENABLED", "false").lower() == "true"
        self.remote_host: str = os.getenv("WG_TCP_OBFS_HOST", "")
        self.remote_port: int = int(os.getenv("WG_TCP_OBFS_PORT", "8449"))
        self.local_udp_port: int = int(os.getenv("WG_TCP_OBFS_LOCAL_PORT", "51829"))
        self.secret_str: str = os.getenv("WG_TCP_OBFS_KEY", "vardnet-obfs-default-key")
        self.last_wg_addr: tuple[str, int] | None = None
        self.connected: bool = False
        self.last_error: str | None = None
        self._udp_transport: asyncio.DatagramTransport | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._task: asyncio.Task[None] | None = None

    @property
    def _secret(self) -> bytes:
        return hashlib.sha256(self.secret_str.encode("utf-8")).digest()

    @property
    def local_endpoint(self) -> str:
        return f"127.0.0.1:{self.local_udp_port}"

    def send_to_hub(self, data: bytes) -> None:
        if self._writer and not self._writer.is_closing():
            self._writer.write(encode_obfs_frame(self._secret, data))

    async def _connect_loop(self) -> None:
        while self.enabled and self.remote_host:
            try:
                reader, writer = await asyncio.open_connection(self.remote_host, self.remote_port)
                self._writer = writer
                self.connected = True
                self.last_error = None
                while self.enabled:
                    hdr = await reader.readexactly(2)
                    (frame_len,) = struct.unpack(">H", hdr)
                    if frame_len < 5 or frame_len > 65535:
                        break
                    body = await reader.readexactly(frame_len)
                    raw_wg = decode_obfs_frame(self._secret, body)
                    if self._udp_transport and self.last_wg_addr:
                        self._udp_transport.sendto(raw_wg, self.last_wg_addr)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.last_error = str(exc)
            finally:
                self.connected = False
                if self._writer and not self._writer.is_closing():
                    self._writer.close()
                self._writer = None
            await asyncio.sleep(3.0)

    async def apply(
        self,
        enabled: bool | None = None,
        remote_host: str | None = None,
        remote_port: int | None = None,
        secret: str | None = None,
    ) -> dict[str, Any]:
        if enabled is not None:
            self.enabled = bool(enabled)
        if remote_host is not None:
            self.remote_host = remote_host.strip()
        if remote_port is not None:
            self.remote_port = int(remote_port)
        if secret is not None and secret.strip():
            self.secret_str = secret.strip()

        await self.stop()
        if self.enabled and self.remote_host:
            loop = asyncio.get_running_loop()
            self._udp_transport, _ = await loop.create_datagram_endpoint(
                lambda: _SpokeLocalUDP(self),
                local_addr=("127.0.0.1", self.local_udp_port),
            )
            self._task = asyncio.create_task(self._connect_loop())
        return self.status()

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        if self._writer and not self._writer.is_closing():
            self._writer.close()
        self._writer = None
        if self._udp_transport:
            self._udp_transport.close()
            self._udp_transport = None
        self.connected = False

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "connected": self.connected,
            "remote_host": self.remote_host,
            "remote_port": self.remote_port,
            "local_udp_endpoint": self.local_endpoint,
            "key_fingerprint": hashlib.sha256(self.secret_str.encode("utf-8")).hexdigest()[:12],
            "last_error": self.last_error,
        }
