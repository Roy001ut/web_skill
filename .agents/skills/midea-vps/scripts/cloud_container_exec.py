#!/usr/bin/env python3
"""Low-level WebSocket client and terminal parsing helpers.

The script intentionally keeps cloud-specific values out of the repository.
Provide the WebSocket URL and authentication headers at runtime.

`pure_backend_webtty_exec.py` imports this module for the built-in RFC 6455
client. It also remains usable as a standalone direct-WSS debugging helper.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import struct
import shlex
import sys
from urllib.parse import urlparse
import uuid
from typing import Any


ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def json_result(stdout: str, stderr: str, exit_code: int, **extra: Any) -> int:
    payload: dict[str, Any] = {
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": exit_code,
    }
    payload.update(extra)
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if exit_code == 0 else 1


def load_request(args: argparse.Namespace) -> dict[str, Any]:
    request: dict[str, Any] = {}

    if args.request_json:
        request.update(json.loads(args.request_json))
    elif not sys.stdin.isatty():
        raw = sys.stdin.read().strip()
        if raw:
            request.update(json.loads(raw))

    for key in ("env", "service", "workload", "container", "cwd", "command"):
        value = getattr(args, key, None)
        if value is not None:
            request[key] = value

    if args.timeout_seconds is not None:
        request["timeout_seconds"] = args.timeout_seconds

    return request


def parse_headers(args: argparse.Namespace) -> dict[str, str]:
    headers: dict[str, str] = {}

    cookie = args.cookie or os.getenv("CLOUD_CONTAINER_COOKIE")
    if cookie:
        headers["Cookie"] = cookie

    authorization = args.authorization or os.getenv("CLOUD_CONTAINER_AUTHORIZATION")
    if authorization:
        headers["Authorization"] = authorization

    origin = args.origin or os.getenv("CLOUD_CONTAINER_ORIGIN")
    if origin:
        headers["Origin"] = origin

    env_headers = os.getenv("CLOUD_CONTAINER_HEADERS")
    if env_headers:
        loaded = json.loads(env_headers)
        if not isinstance(loaded, dict):
            raise ValueError("CLOUD_CONTAINER_HEADERS must be a JSON object")
        headers.update({str(k): str(v) for k, v in loaded.items()})

    for item in args.header or []:
        if ":" not in item:
            raise ValueError(f"Header must use 'Name: value' format: {item}")
        name, value = item.split(":", 1)
        headers[name.strip()] = value.strip()

    return headers


def stdin_frame(data: str) -> str:
    return json.dumps({"Op": "stdin", "Data": data}, ensure_ascii=False)


class StdlibWebSocket:
    """Small RFC 6455 client fallback for text terminal sessions."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    async def __aenter__(self) -> "StdlibWebSocket":
        return self

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        await asyncio.to_thread(self.close)

    @classmethod
    async def connect(
        cls, url: str, headers: dict[str, str], timeout_seconds: int
    ) -> "StdlibWebSocket":
        return await asyncio.to_thread(cls._connect_sync, url, headers, timeout_seconds)

    @classmethod
    def _connect_sync(
        cls, url: str, headers: dict[str, str], timeout_seconds: int
    ) -> "StdlibWebSocket":
        parsed = urlparse(url)
        if parsed.scheme not in {"ws", "wss"}:
            raise ValueError("WebSocket URL must start with ws:// or wss://")
        if not parsed.hostname:
            raise ValueError("WebSocket URL is missing a hostname")

        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        raw_sock = socket.create_connection((parsed.hostname, port), timeout=timeout_seconds)
        if parsed.scheme == "wss":
            context = ssl.create_default_context()
            sock = context.wrap_socket(raw_sock, server_hostname=parsed.hostname)
        else:
            sock = raw_sock
        sock.settimeout(timeout_seconds)

        key = headers.get("Sec-WebSocket-Key") or headers.get("sec-websocket-key")
        if not key:
            key = base64.b64encode(os.urandom(16)).decode("ascii")
        host = parsed.hostname
        if parsed.port:
            host = f"{host}:{parsed.port}"

        request_headers = {
            "Host": host,
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": key,
            "Sec-WebSocket-Version": "13",
        }
        request_headers.update(headers)

        request = [f"GET {path} HTTP/1.1"]
        request.extend(f"{name}: {value}" for name, value in request_headers.items())
        request.append("")
        request.append("")
        sock.sendall("\r\n".join(request).encode("utf-8"))

        response = b""
        while b"\r\n\r\n" not in response:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
            if len(response) > 65536:
                raise ConnectionError("WebSocket handshake response is too large")

        header_text = response.decode("iso-8859-1", errors="replace")
        header_lines = header_text.split("\r\n")
        if not header_lines or " 101 " not in header_lines[0]:
            raise ConnectionError(f"WebSocket handshake failed: {header_lines[0] if header_lines else ''}")

        response_headers: dict[str, str] = {}
        for line in header_lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                response_headers[name.strip().lower()] = value.strip()

        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if response_headers.get("sec-websocket-accept") != expected_accept:
            raise ConnectionError("WebSocket handshake returned an invalid accept key")

        return cls(sock)

    async def send(self, text: str) -> None:
        await asyncio.to_thread(self._send_text, text)

    async def recv(self) -> str | bytes:
        return await asyncio.to_thread(self._recv_message)

    def close(self) -> None:
        try:
            self._send_frame(b"", opcode=0x8)
        except OSError:
            pass
        self.sock.close()

    def _send_text(self, text: str) -> None:
        self._send_frame(text.encode("utf-8"), opcode=0x1)

    def _send_frame(self, payload: bytes, opcode: int) -> None:
        mask_key = os.urandom(4)
        first = 0x80 | opcode
        length = len(payload)
        if length < 126:
            header = struct.pack("!BB", first, 0x80 | length)
        elif length < (1 << 16):
            header = struct.pack("!BBH", first, 0x80 | 126, length)
        else:
            header = struct.pack("!BBQ", first, 0x80 | 127, length)
        masked = bytes(byte ^ mask_key[i % 4] for i, byte in enumerate(payload))
        self.sock.sendall(header + mask_key + masked)

    def _recv_message(self) -> str | bytes:
        parts: list[bytes] = []
        text_message = True

        while True:
            first, second = self._read_exact(2)
            fin = bool(first & 0x80)
            opcode = first & 0x0F
            masked = bool(second & 0x80)
            length = second & 0x7F

            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]

            mask_key = self._read_exact(4) if masked else b""
            payload = self._read_exact(length) if length else b""
            if masked:
                payload = bytes(byte ^ mask_key[i % 4] for i, byte in enumerate(payload))

            if opcode == 0x8:
                raise ConnectionError("WebSocket connection closed by server")
            if opcode == 0x9:
                self._send_frame(payload, opcode=0xA)
                continue
            if opcode == 0xA:
                continue
            if opcode == 0x1:
                text_message = True
                parts.append(payload)
            elif opcode == 0x2:
                text_message = False
                parts.append(payload)
            elif opcode == 0x0:
                parts.append(payload)
            else:
                continue

            if fin:
                data = b"".join(parts)
                return data.decode("utf-8", errors="replace") if text_message else data

    def _read_exact(self, size: int) -> bytes:
        chunks: list[bytes] = []
        remaining = size
        while remaining:
            chunk = self.sock.recv(remaining)
            if not chunk:
                raise ConnectionError("Unexpected EOF from WebSocket")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)


def extract_output(message: Any) -> tuple[str, str]:
    """Return stdout/stderr chunks from common terminal WebSocket payloads."""
    if isinstance(message, bytes):
        return message.decode("utf-8", errors="replace"), ""

    text = str(message)
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return text, ""

    if not isinstance(payload, dict):
        return text, ""

    op = str(payload.get("Op") or payload.get("op") or "").lower()
    data = (
        payload.get("Data")
        or payload.get("data")
        or payload.get("stdout")
        or payload.get("Stderr")
        or payload.get("stderr")
        or ""
    )
    chunk = str(data)

    if op == "stderr" or "stderr" in payload:
        return "", chunk
    return chunk, ""


def build_wrapped_command(command: str, cwd: str | None, token: str) -> tuple[str, str, str]:
    begin = f"__CODEX_BEGIN_{token}__"
    done = f"__CODEX_DONE_{token}__"
    cd_prefix = f"cd {shlex.quote(cwd)} && " if cwd else ""
    wrapped = (
        f"printf '\\n{begin}\\n'; "
        f"{cd_prefix}{{\n{command}\n}}; "
        "__codex_status=$?; "
        f"printf '\\n{done}:%s\\n' \"$__codex_status\""
    )
    return wrapped, begin, done


def normalize_terminal_text(text: str) -> str:
    text = ANSI_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text


def parse_command_result(stdout: str, stderr: str, begin: str, done: str) -> tuple[str, str, int]:
    stdout = normalize_terminal_text(stdout)
    stderr = normalize_terminal_text(stderr)

    lines = stdout.splitlines()
    begin_index = next((i for i, line in enumerate(lines) if line.strip() == begin), None)

    done_index = None
    exit_code = 124
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith(f"{done}:"):
            done_index = i
            raw_exit = stripped.split(":", 1)[1]
            try:
                exit_code = int(raw_exit)
            except ValueError:
                exit_code = 125
            break

    if begin_index is not None and done_index is not None and done_index > begin_index:
        body = "\n".join(lines[begin_index + 1 : done_index])
    elif done_index is not None:
        body = "\n".join(lines[:done_index])
    else:
        body = stdout

    if body and not body.endswith("\n"):
        body += "\n"
    return body, stderr, exit_code


async def send_command(ws: Any, wrapped_command: str, send_mode: str) -> None:
    if send_mode == "line":
        await ws.send(stdin_frame(wrapped_command))
    else:
        for char in wrapped_command:
            await ws.send(stdin_frame(char))
    await ws.send(stdin_frame("\r"))


async def connect_websocket(url: str, headers: dict[str, str], timeout_seconds: int, client: str) -> Any:
    if client == "stdlib":
        return await StdlibWebSocket.connect(url, headers, timeout_seconds)

    try:
        import websockets
    except ImportError as exc:
        del exc
        return await StdlibWebSocket.connect(url, headers, timeout_seconds)

    kwargs = {
        "open_timeout": timeout_seconds,
        "ping_interval": 20,
        "ping_timeout": 20,
    }

    try:
        return await websockets.connect(url, additional_headers=headers, **kwargs)
    except TypeError:
        return await websockets.connect(url, extra_headers=headers, **kwargs)


async def run_wss(
    url: str,
    headers: dict[str, str],
    command: str,
    cwd: str | None,
    timeout_seconds: int,
    send_mode: str,
    client: str = "auto",
) -> tuple[str, str, int]:
    token = uuid.uuid4().hex
    wrapped_command, begin, done = build_wrapped_command(command, cwd, token)

    stdout_parts: list[str] = []
    stderr_parts: list[str] = []

    async with await connect_websocket(url, headers, timeout_seconds, client) as ws:
        await send_command(ws, wrapped_command, send_mode)

        while True:
            try:
                message = await asyncio.wait_for(ws.recv(), timeout=timeout_seconds)
            except asyncio.TimeoutError:
                stdout = "".join(stdout_parts)
                stderr = "".join(stderr_parts)
                return stdout, f"{stderr}\nTimed out waiting for command completion marker.", 124

            stdout_chunk, stderr_chunk = extract_output(message)
            stdout_parts.append(stdout_chunk)
            stderr_parts.append(stderr_chunk)

            normalized = normalize_terminal_text("".join(stdout_parts))
            if re.search(rf"^{re.escape(done)}:\d+\s*$", normalized, re.MULTILINE):
                break

    return parse_command_result("".join(stdout_parts), "".join(stderr_parts), begin, done)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Execute a command through a configured Zhongli Cloud WSS terminal."
    )
    parser.add_argument("--request-json", help="JSON request object. If omitted, stdin JSON is accepted.")
    parser.add_argument("--wss-url", help="Full terminal WebSocket URL. Defaults to CLOUD_CONTAINER_WSS_URL.")
    parser.add_argument("--cookie", help="Cookie header value. Defaults to CLOUD_CONTAINER_COOKIE.")
    parser.add_argument("--authorization", help="Authorization header. Defaults to CLOUD_CONTAINER_AUTHORIZATION.")
    parser.add_argument("--origin", help="Origin header. Defaults to CLOUD_CONTAINER_ORIGIN.")
    parser.add_argument("--header", action="append", help="Extra header in 'Name: value' format.")
    parser.add_argument("--env")
    parser.add_argument("--service")
    parser.add_argument("--workload")
    parser.add_argument("--container")
    parser.add_argument("--cwd")
    parser.add_argument("--command")
    parser.add_argument("--timeout-seconds", type=int)
    parser.add_argument("--send-mode", choices=("char", "line"), default="char")
    parser.add_argument("--client", choices=("auto", "stdlib"), default="auto")
    parser.add_argument("--dry-run", action="store_true", help="Print the wrapped command without connecting.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        request = load_request(args)
        headers = parse_headers(args)
    except Exception as exc:
        return json_result("", f"Invalid executor input: {exc}", 2)

    command = request.get("command")
    if not command:
        return json_result("", "Missing required field: command", 2)

    cwd = request.get("cwd") or "/apps"
    timeout_seconds = int(request.get("timeout_seconds") or 30)
    wss_url = args.wss_url or os.getenv("CLOUD_CONTAINER_WSS_URL")

    token = "DRYRUN"
    wrapped_command, begin, done = build_wrapped_command(str(command), str(cwd) if cwd else None, token)
    if args.dry_run:
        return json_result(
            wrapped_command + "\n",
            "",
            0,
            protocol={"stdin_frame": {"Op": "stdin", "Data": "<char>"}, "begin": begin, "done": done},
        )

    if not wss_url:
        return json_result(
            "",
            "Missing WSS URL. Set CLOUD_CONTAINER_WSS_URL or pass --wss-url from browser DevTools.",
            2,
        )

    try:
        stdout, stderr, exit_code = asyncio.run(
            run_wss(
                wss_url,
                headers,
                str(command),
                str(cwd) if cwd else None,
                timeout_seconds,
                args.send_mode,
                args.client,
            )
        )
    except Exception as exc:
        return json_result("", f"WSS executor failed: {type(exc).__name__}: {exc}", 1)

    return json_result(stdout, stderr, exit_code)


if __name__ == "__main__":
    raise SystemExit(main())
