#!/usr/bin/env python3
"""Validate the WebSocket executor against a local mock web terminal."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import struct
from typing import Any

import cloud_container_exec


GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


async def read_http_headers(reader: asyncio.StreamReader) -> dict[str, str]:
    raw = b""
    while b"\r\n\r\n" not in raw:
        chunk = await reader.read(4096)
        if not chunk:
            raise ConnectionError("client closed before handshake")
        raw += chunk
    lines = raw.decode("iso-8859-1").split("\r\n")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    return headers


async def send_handshake(writer: asyncio.StreamWriter, headers: dict[str, str]) -> None:
    key = headers["sec-websocket-key"]
    accept = base64.b64encode(hashlib.sha1((key + GUID).encode("ascii")).digest()).decode("ascii")
    writer.write(
        (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n"
            "\r\n"
        ).encode("ascii")
    )
    await writer.drain()


async def read_frame(reader: asyncio.StreamReader) -> str | bytes | None:
    header = await reader.readexactly(2)
    first, second = header
    opcode = first & 0x0F
    masked = bool(second & 0x80)
    length = second & 0x7F

    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]

    mask_key = await reader.readexactly(4) if masked else b""
    payload = await reader.readexactly(length) if length else b""
    if masked:
        payload = bytes(byte ^ mask_key[i % 4] for i, byte in enumerate(payload))

    if opcode == 0x8:
        return None
    if opcode == 0x1:
        return payload.decode("utf-8", errors="replace")
    return payload


async def send_text(writer: asyncio.StreamWriter, text: str) -> None:
    payload = text.encode("utf-8")
    first = 0x80 | 0x1
    if len(payload) < 126:
        header = struct.pack("!BB", first, len(payload))
    elif len(payload) < (1 << 16):
        header = struct.pack("!BBH", first, 126, len(payload))
    else:
        header = struct.pack("!BBQ", first, 127, len(payload))
    writer.write(header + payload)
    await writer.drain()


def mock_terminal_output(command_line: str) -> str:
    begin_match = re.search(r"(__CODEX_BEGIN_[A-Za-z0-9_]+__)", command_line)
    done_match = re.search(r"(__CODEX_DONE_[A-Za-z0-9_]+__)", command_line)
    if not begin_match or not done_match:
        return "mock terminal could not find codex markers\n"

    begin = begin_match.group(1)
    done = done_match.group(1)
    if "pwd" in command_line:
        body = "/apps\n"
        exit_code = 0
    else:
        body = f"mock terminal received: {command_line}\n"
        exit_code = 0

    return f"\r\n{begin}\r\n{body}{done}:{exit_code}\r\n"


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        headers = await read_http_headers(reader)
        await send_handshake(writer, headers)
        command_line = ""

        while True:
            frame = await read_frame(reader)
            if frame is None:
                break
            if isinstance(frame, bytes):
                continue

            payload: Any = json.loads(frame)
            if payload.get("Op") != "stdin":
                continue

            data = str(payload.get("Data", ""))
            if data == "\r":
                await send_text(writer, json.dumps({"Op": "stdout", "Data": mock_terminal_output(command_line)}))
                break
            command_line += data
    finally:
        writer.close()
        await writer.wait_closed()


async def main() -> int:
    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    url = f"ws://127.0.0.1:{port}/exec?stdout=true&tty=true&stdin=true"

    async with server:
        stdout, stderr, exit_code = await cloud_container_exec.run_wss(
            url=url,
            headers={"Origin": "https://console-cloud.midea.com"},
            command="pwd",
            cwd="/apps",
            timeout_seconds=5,
            send_mode="char",
        )
        server.close()
        await server.wait_closed()

    result = {"stdout": stdout, "stderr": stderr, "exit_code": exit_code}
    print(json.dumps(result, ensure_ascii=False))
    if stdout == "/apps\n" and stderr == "" and exit_code == 0:
        print("VALIDATION_OK")
        return 0

    print("VALIDATION_FAILED")
    return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
