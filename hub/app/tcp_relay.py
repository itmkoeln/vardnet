from __future__ import annotations

import asyncio
import hashlib
import os
import struct
from typing import Any


def _xor_keystream(secret: bytes, nonce: bytes, data: bytes) -> bytes:
    """Derive a per-packet SHA-256 counter keystream to mask WireGuard headers against DPI."""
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


class _HubUDPBridge(asyncio.DatagramProtocol):
    def __init__(self, writer: asyncio.StreamWriter, secret: bytes) -> None:
        self.writer = writer
        self.secret = secret
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, _addr: tuple[str, int]) -> None:
        if not self.writer.is_closing():
            self.writer.write(encode_obfs_frame(self.secret, data))


class HubTCPObfuscationServer:
    """Optional WireGuard-over-TCP obfuscation relay on the Hub (bypasses UDP-blocking firewalls & DPI)."""

    def __init__(self) -> None:
        self.enabled: bool = os.getenv("WG_TCP_OBFS_ENABLED", "false").lower() == "true"
        self.port: int = int(os.getenv("WG_TCP_OBFS_PORT", "8449"))
        self.wg_port: int = int(os.getenv("WG_LISTEN_PORT", "51820"))
        self.secret_str: str = os.getenv("WG_TCP_OBFS_KEY", "vardnet-obfs-default-key")
        self._server: asyncio.AbstractServer | None = None
        self.active_clients: int = 0
        self.last_error: str | None = None

    @property
    def _secret(self) -> bytes:
        return hashlib.sha256(self.secret_str.encode("utf-8")).digest()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.active_clients += 1
        loop = asyncio.get_running_loop()
        udp_proto = _HubUDPBridge(writer, self._secret)
        udp_transport: asyncio.DatagramTransport | None = None
        try:
            udp_transport, _ = await loop.create_datagram_endpoint(
                lambda: udp_proto,
                remote_addr=("127.0.0.1", self.wg_port),
            )
            while True:
                hdr = await reader.readexactly(2)
                (frame_len,) = struct.unpack(">H", hdr)
                if frame_len < 5 or frame_len > 65535:
                    break
                body = await reader.readexactly(frame_len)
                raw_wg = decode_obfs_frame(self._secret, body)
                udp_transport.sendto(raw_wg)
        except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError):
            pass
        finally:
            self.active_clients = max(0, self.active_clients - 1)
            if udp_transport is not None:
                udp_transport.close()
            if not writer.is_closing():
                writer.close()

    async def apply(
        self,
        enabled: bool | None = None,
        port: int | None = None,
        secret: str | None = None,
        wg_port: int | None = None,
    ) -> dict[str, Any]:
        if enabled is not None:
            self.enabled = bool(enabled)
        if port is not None:
            if not (1 <= int(port) <= 65535):
                raise ValueError("TCP obfuscation port must be between 1 and 65535.")
            self.port = int(port)
        if secret is not None and secret.strip():
            self.secret_str = secret.strip()
        if wg_port is not None:
            self.wg_port = int(wg_port)

        await self.stop()
        if self.enabled:
            try:
                self._server = await asyncio.start_server(self._handle_client, "0.0.0.0", self.port)
                self.last_error = None
            except OSError as exc:
                self.last_error = str(exc)
                self._server = None
        return self.status()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running": self._server is not None,
            "port": self.port,
            "wg_target_port": self.wg_port,
            "active_clients": self.active_clients,
            "key_fingerprint": hashlib.sha256(self.secret_str.encode("utf-8")).hexdigest()[:12],
            "last_error": self.last_error,
        }
