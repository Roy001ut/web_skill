#!/usr/bin/env python3
"""Pure backend Zhongli Cloud webtty executor using supplied Cookie replay.

This script does not use Playwright, CDP, or a browser page context. It expects
a complete Cookie header supplied by the `midea-cookie` skill or another approved
credential source, calls backend HTTP APIs to discover the target pod/container,
constructs the webtty WSS URL, and sends stdin frames directly from Python.

Do not print raw cookies, tokens, Authorization headers, or raw WSS query values.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import cloud_container_exec


TARGET_HOST = "bizgw-cloud.midea.com"
ORIGIN = "https://console-cloud.midea.com"
REFERER = "https://console-cloud.midea.com/"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36"
)
DEFAULT_COOKIE_ENV = "CLOUD_CONTAINER_COOKIE"
ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)(?P<prefix>\b(?:authorization|cookie|token|access[_-]?token|"
    r"refresh[_-]?token|secret|secret[_-]?key|app[_-]?key|password|passwd|"
    r"sign|signature|x-amz-signature|x-amz-credential)\b\s*[=:]\s*)"
    r"(?P<quote>['\"]?)(?P<value>[^'\"\s;&]+)"
)
JSON_SECRET_RE = re.compile(
    r"(?i)(?P<prefix>\"(?:authorization|cookie|token|access[_-]?token|"
    r"refresh[_-]?token|secret|secret[_-]?key|app[_-]?key|password|passwd|"
    r"sign|signature|x-amz-signature|x-amz-credential)\"\s*:\s*)"
    r"(?P<value>\[[^\]]*\]|\"[^\"]*\"|[^,}\s]+)"
)
URL_QUERY_SECRET_RE = re.compile(
    r"(?i)(?P<prefix>[?&](?:authorization|token|access[_-]?token|refresh[_-]?token|"
    r"secret|secret[_-]?key|app[_-]?key|password|passwd|sign|signature|"
    r"x-amz-signature|x-amz-credential)=)(?P<value>[^&\s，]+)"
)
SENSITIVE_KEYS = {
    "authorization",
    "cookie",
    "cookie_header",
    "cookieheader",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "secretkey",
    "secret_key",
    "appkey",
    "app_key",
    "password",
    "passwd",
    "sign",
    "signature",
    "x-amz-signature",
    "x-amz-credential",
}


def redact_text(value: str) -> str:
    value = BEARER_RE.sub("Bearer <redacted>", value)
    value = JSON_SECRET_RE.sub(lambda match: f"{match.group('prefix')}<redacted>", value)
    value = URL_QUERY_SECRET_RE.sub(lambda match: f"{match.group('prefix')}<redacted>", value)
    return SECRET_ASSIGNMENT_RE.sub(
        lambda match: f"{match.group('prefix')}{match.group('quote')}<redacted>",
        value,
    )


def redact_payload(value: Any, key: str | None = None) -> Any:
    if key and key.lower() in SENSITIVE_KEYS:
        return "<redacted>"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {str(k): redact_payload(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_payload(item) for item in value]
    return value


def json_result(payload: dict[str, Any]) -> int:
    print(json.dumps(redact_payload(payload), ensure_ascii=False))
    return 0 if payload.get("ok") else 1


def emit_json_line(payload: dict[str, Any]) -> None:
    print(json.dumps(redact_payload(payload), ensure_ascii=False), flush=True)


def redact_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    query = urllib.parse.urlencode(
        [(key, "<redacted>") for key, _value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)]
    )
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, parsed.fragment))


def normalize_terminal_text(text: str) -> str:
    return ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n").replace("\x07", "")


def extract_terminal_chunk(message: Any) -> str:
    text = message.decode("utf-8", errors="replace") if isinstance(message, bytes) else str(message)
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return text
    if not isinstance(payload, dict):
        return text
    return str(payload.get("Data") or payload.get("data") or payload.get("stdout") or payload.get("stderr") or "")


def set_read_timeout(ws: Any, timeout_seconds: float) -> None:
    sock = getattr(ws, "sock", None)
    if sock is not None:
        sock.settimeout(timeout_seconds)


def get_cookie_header(args: argparse.Namespace) -> tuple[str, int, str]:
    if args.cookie_file:
        cookie = Path(args.cookie_file).read_text(encoding="utf-8").strip()
        if cookie:
            return cookie, cookie.count(";") + 1, f"file:{args.cookie_file}"

    cookie = os.getenv(args.cookie_env, "").strip()
    if cookie:
        return cookie, cookie.count(";") + 1, f"env:{args.cookie_env}"

    raise RuntimeError(
        "Missing Cookie header. Source fresh cookies with the midea-cookie skill, "
        f"then pass them through --cookie-file or env {args.cookie_env} for this command only."
    )


def classify_http_status(status: int) -> str:
    if status == 401:
        return "auth_cookie_expired_or_incomplete"
    if status == 403:
        return "forbidden_by_policy_or_permission"
    if status == 404:
        return "target_or_terminal_not_found"
    return "http_error"


def classify_exception(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return classify_http_status(exc.code)
    text = f"{type(exc).__name__}: {exc}"
    for status in (401, 403, 404):
        if f" {status} " in text or f": {status}" in text or text.endswith(str(status)):
            return classify_http_status(status)
    if "Missing Cookie" in text:
        return "missing_cookie"
    if "handshake" in text.lower():
        return "websocket_handshake_failed"
    return "pure_backend_webtty_failed"


def http_json(url: str, cookie: str, args: argparse.Namespace, extra_headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    headers = {
        "Cookie": cookie,
        "User-Agent": args.user_agent,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": args.accept_language,
        "Referer": REFERER,
        "_standardResponse_": "true",
    }
    if extra_headers:
        headers.update(extra_headers)
    request = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(request, timeout=args.timeout_seconds) as response:
        return response.status, json.loads(response.read().decode("utf-8", errors="replace"))


def discover_target(cookie: str, args: argparse.Namespace) -> dict[str, Any]:
    account_status, account = http_json(f"https://{TARGET_HOST}/account/v1/current", cookie, args)
    account_response = account.get("response", {})
    username = args.mip or account_response.get("username") or account_response.get("openId")

    workload_url = (
        f"https://{TARGET_HOST}/micnas/apis/app.micnas.midea.com/v1/"
        f"namespaces/{urllib.parse.quote(args.namespace)}/workloads/{urllib.parse.quote(args.workload)}"
    )
    workload_status, workload = http_json(workload_url, cookie, args)
    workload_response = workload.get("response", {})

    cluster = args.cluster
    if not cluster:
        cluster = (
            (workload_response.get("status", {}).get("templateStatus") or [{}])[0].get("clusterName")
            or (
                workload_response.get("spec", {})
                .get("scheduleStrategy", {})
                .get("replicaScheduling", {})
                .get("staticSchedule")
                or [{}]
            )[0].get("clusterName")
        )

    container = args.container
    if not container:
        container = (
            workload_response.get("spec", {})
            .get("template", {})
            .get("spec", {})
            .get("containers")
            or [{}]
        )[0].get("name")

    label_selector = args.label_selector or workload_response.get("status", {}).get("labelSelector")
    if not label_selector:
        label_selector = f"workload.micnas.midea.com/name={args.workload}"

    pods_url = (
        f"https://{TARGET_HOST}/micnas/api/v1/namespaces/{urllib.parse.quote(args.namespace)}/pods?"
        + urllib.parse.urlencode({"labelSelector": label_selector})
    )
    pods_status, pods = http_json(pods_url, cookie, args, {"x-micnas-cluster-name": str(cluster)})
    items = pods.get("response", {}).get("items") or []
    if args.pod:
        pod_name = args.pod
    elif items:
        pod_name = items[args.pod_index % len(items)].get("metadata", {}).get("name")
    else:
        pod_name = None

    return {
        "username": username,
        "cluster": cluster,
        "container": container,
        "pod": pod_name,
        "pod_count": len(items),
        "http": {
            "account_current": {"status": account_status, "code": account.get("code"), "has_username": bool(username)},
            "workload": {
                "status": workload_status,
                "code": workload.get("code"),
                "has_cluster": bool(cluster),
                "has_container": bool(container),
                "has_label_selector": bool(label_selector),
            },
            "pods": {"status": pods_status, "code": pods.get("code"), "item_count": len(items), "has_pod": bool(pod_name)},
        },
    }


def build_wss_url(target: dict[str, Any], args: argparse.Namespace) -> str:
    query = urllib.parse.urlencode(
        {
            "stdout": "true",
            "tty": "true",
            "stdin": "true",
            "kind": args.kind,
            "mip": target["username"],
            "newNs": args.namespace,
        }
    )
    return (
        f"wss://{TARGET_HOST}/micnas/wsapis/webtty.micnas.midea.com/v1"
        f"/clusters/{urllib.parse.quote(str(target['cluster']))}"
        f"/namespaces/{urllib.parse.quote(args.namespace)}"
        f"/pods/{urllib.parse.quote(str(target['pod']))}"
        f"/containers/{urllib.parse.quote(str(target['container']))}/exec?{query}"
    )


async def read_until(ws: Any, predicate, timeout_seconds: int) -> str:
    chunks: list[str] = []
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    while asyncio.get_running_loop().time() < deadline:
        try:
            message = await asyncio.wait_for(ws.recv(), timeout=1)
        except asyncio.TimeoutError:
            continue
        chunks.append(extract_terminal_chunk(message))
        text = normalize_terminal_text("".join(chunks))
        if predicate(text):
            return text
    return normalize_terminal_text("".join(chunks))


async def run_raw_command(wss_url: str, cookie: str, args: argparse.Namespace) -> dict[str, Any]:
    headers = {
        "Cookie": cookie,
        "Origin": ORIGIN,
        "User-Agent": args.user_agent,
        "Accept-Language": args.accept_language,
    }
    async with await cloud_container_exec.StdlibWebSocket.connect(wss_url, headers, args.timeout_seconds) as ws:
        set_read_timeout(ws, 1)
        await ws.send(json.dumps({"Rows": args.rows, "Cols": args.cols, "Op": "resize"}))
        prompt = await read_until(ws, lambda text: "$" in text or "#" in text, args.prompt_timeout_seconds)
        for char in args.command:
            await ws.send(json.dumps({"Op": "stdin", "Data": char}, ensure_ascii=False))
        await ws.send(json.dumps({"Op": "stdin", "Data": "\r"}))
        output = await read_until(ws, lambda text: args.expect in text if args.expect else False, args.command_timeout_seconds)

    combined = normalize_terminal_text(prompt + output)
    return {
        "ok": bool(args.expect and args.expect in combined) if args.expect else bool(output),
        "stage": "command_output_seen" if output else "command_output_empty",
        "prompt_seen": "$" in prompt or "#" in prompt,
        "stdout": combined,
        "stderr": "",
        "exit_code": 0 if output else 124,
    }


async def run_wrapped_command(wss_url: str, cookie: str, args: argparse.Namespace) -> dict[str, Any]:
    command = args.command if isinstance(args.command, str) else collect_commands(args)[0]
    async with WebTTYSession(wss_url, cookie, args) as session:
        return await session.exec(command)


class WebTTYSession:
    """Long-lived WebTTY connection for sequential commands in one process."""

    def __init__(self, wss_url: str, cookie: str, args: argparse.Namespace) -> None:
        self.wss_url = wss_url
        self.args = args
        self.headers = {
            "Cookie": cookie,
            "Origin": ORIGIN,
            "User-Agent": args.user_agent,
            "Accept-Language": args.accept_language,
        }
        self.ws_context: Any | None = None
        self.ws: Any | None = None

    async def __aenter__(self) -> "WebTTYSession":
        await self.connect()
        return self

    async def connect(self) -> None:
        self.ws_context = await cloud_container_exec.connect_websocket(
            self.wss_url,
            self.headers,
            self.args.timeout_seconds,
            self.args.client,
        )
        if hasattr(self.ws_context, "__aenter__"):
            self.ws = await self.ws_context.__aenter__()
        else:
            self.ws = self.ws_context
        set_read_timeout(self.ws, 1)
        await self.ws.send(json.dumps({"Rows": self.args.rows, "Cols": self.args.cols, "Op": "resize"}))
        await read_until(self.ws, lambda text: "$" in text or "#" in text, self.args.prompt_timeout_seconds)

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close(exc_type, exc, tb)

    async def close(self, exc_type: Any = None, exc: Any = None, tb: Any = None) -> None:
        if self.ws_context is not None and hasattr(self.ws_context, "__aexit__"):
            await self.ws_context.__aexit__(exc_type, exc, tb)
            self.ws_context = None
            self.ws = None
            return
        close = getattr(self.ws, "close", None)
        if close is None:
            return
        result = close()
        if asyncio.iscoroutine(result):
            await result
        self.ws_context = None
        self.ws = None

    async def keepalive(self) -> None:
        if self.ws is None:
            raise RuntimeError("WebTTY session is not connected")
        await self.ws.send(json.dumps({"Rows": self.args.rows, "Cols": self.args.cols, "Op": "resize"}))

    async def exec(self, command: str, expect: str | None = None) -> dict[str, Any]:
        if self.ws is None:
            raise RuntimeError("WebTTY session is not connected")

        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        token = cloud_container_exec.uuid.uuid4().hex
        wrapped_command, begin, done = cloud_container_exec.build_wrapped_command(command, self.args.cwd, token)

        await cloud_container_exec.send_command(self.ws, wrapped_command, self.args.send_mode)

        deadline = asyncio.get_running_loop().time() + self.args.command_timeout_seconds
        while asyncio.get_running_loop().time() < deadline:
            try:
                message = await asyncio.wait_for(self.ws.recv(), timeout=1)
            except (asyncio.TimeoutError, TimeoutError):
                continue

            stdout_chunk, stderr_chunk = cloud_container_exec.extract_output(message)
            stdout_parts.append(stdout_chunk)
            stderr_parts.append(stderr_chunk)

            normalized = cloud_container_exec.normalize_terminal_text("".join(stdout_parts))
            if re.search(rf"^{re.escape(done)}:\d+\s*$", normalized, re.MULTILINE):
                break
        else:
            stdout = "".join(stdout_parts)
            stderr = "".join(stderr_parts)
            parsed_stdout, parsed_stderr, _exit_code = cloud_container_exec.parse_command_result(stdout, stderr, begin, done)
            return {
                "ok": False,
                "stage": "command_timeout",
                "command": command,
                "stdout": parsed_stdout,
                "stderr": f"{parsed_stderr}\nTimed out waiting for command completion marker.",
                "exit_code": 124,
            }

        stdout, stderr, exit_code = cloud_container_exec.parse_command_result(
            "".join(stdout_parts), "".join(stderr_parts), begin, done
        )
        expected = self.args.expect if expect is None else expect
        expect_seen = not expected or expected in stdout or expected in stderr
        ok = exit_code == 0 and expect_seen
        if ok:
            stage = "command_completed"
        elif exit_code != 0:
            stage = "command_failed"
        else:
            stage = "expect_not_seen"
        return {
            "ok": ok,
            "stage": stage,
            "command": command,
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": exit_code,
        }


async def run_wrapped_commands(wss_url: str, cookie: str, args: argparse.Namespace, commands: list[str]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    async with WebTTYSession(wss_url, cookie, args) as session:
        for command in commands:
            results.append(await session.exec(command))
    return results


def collect_commands(args: argparse.Namespace) -> list[str]:
    commands: list[str] = []
    if args.command_file:
        commands.append(Path(args.command_file).read_text(encoding="utf-8"))
    if args.commands_file:
        for line in Path(args.commands_file).read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                commands.append(stripped)
    commands.extend(args.command or [])
    return commands or ["ls"]


def interactive_result_base(args: argparse.Namespace, target: dict[str, Any], wss_url: str) -> dict[str, Any]:
    return {
        "target": {
            "namespace": args.namespace,
            "workload": args.workload,
            "cluster": target["cluster"],
            "pod": target["pod"],
            "container": target["container"],
            "pod_count": target["pod_count"],
        },
        "http": target["http"],
        "captured_wss_redacted": redact_url(wss_url),
        "execution_mode": args.execution_mode,
    }


def parse_interactive_line(line: str) -> dict[str, str] | None:
    stripped = line.rstrip("\n")
    if not stripped:
        return None
    if stripped.strip() in {".exit", ".quit"}:
        return {"control": "exit"}
    if stripped.lstrip().startswith("{"):
        payload = json.loads(stripped)
        if not isinstance(payload, dict):
            raise ValueError("Interactive JSON input must be an object")
        command = payload.get("command")
        if not isinstance(command, str) or not command:
            raise ValueError("Interactive JSON input requires a non-empty string field: command")
        result = {"command": command}
        expect = payload.get("expect")
        if isinstance(expect, str):
            result["expect"] = expect
        return result
    return {"command": stripped}


async def read_interactive_line(args: argparse.Namespace, session: WebTTYSession) -> str:
    line_task = asyncio.create_task(asyncio.to_thread(sys.stdin.readline))
    keepalive_seconds = max(args.interactive_keepalive_seconds, 0)
    try:
        while True:
            timeout = keepalive_seconds if keepalive_seconds else None
            done, _pending = await asyncio.wait({line_task}, timeout=timeout)
            if line_task in done:
                return line_task.result()
            if keepalive_seconds:
                await session.keepalive()
    finally:
        if not line_task.done():
            line_task.cancel()


async def run_interactive(args: argparse.Namespace) -> int:
    if args.execution_mode != "wrapped":
        emit_json_line(
            {
                "ok": False,
                "stage": "interactive_raw_unsupported",
                "stderr": "Interactive mode requires wrapped execution mode.",
                "exit_code": 2,
            }
        )
        return 2

    cookie, cookie_count, cookie_source = get_cookie_header(args)
    target = discover_target(cookie, args)
    missing = [key for key in ("username", "cluster", "container", "pod") if not target.get(key)]
    if missing:
        emit_json_line(
            {
                "ok": False,
                "stage": "target_discovery_incomplete",
                "cookie_source": cookie_source,
                "cookie_count": cookie_count,
                "missing": missing,
                "http": target.get("http", {}),
                "stdout": "",
                "stderr": "",
                "exit_code": 2,
            }
        )
        return 2

    wss_url = build_wss_url(target, args)
    base = interactive_result_base(args, target, wss_url)

    command_count = 0
    async with WebTTYSession(wss_url, cookie, args) as session:
        emit_json_line(
            {
                "ok": True,
                "stage": "interactive_ready",
                "cookie_source": cookie_source,
                "cookie_count": cookie_count,
                "protocol": {
                    "input": "one raw command per line, or JSON object per line with command/expect",
                    "exit": ".exit",
                },
                **base,
            }
        )
        while True:
            line = await read_interactive_line(args, session)
            if line == "":
                break
            try:
                parsed = parse_interactive_line(line)
            except Exception as exc:
                emit_json_line(
                    {
                        "ok": False,
                        "stage": "interactive_input_error",
                        "sequence": command_count + 1,
                        "stdout": "",
                        "stderr": f"{type(exc).__name__}: {exc}",
                        "exit_code": 2,
                    }
                )
                continue
            if parsed is None:
                continue
            if parsed.get("control") == "exit":
                break

            command_count += 1
            result = await session.exec(parsed["command"], parsed.get("expect"))
            emit_json_line(
                {
                    **result,
                    "sequence": command_count,
                }
            )

    emit_json_line({"ok": True, "stage": "interactive_closed", "command_count": command_count, "exit_code": 0})
    return 0


async def run(args: argparse.Namespace) -> dict[str, Any]:
    commands = collect_commands(args)
    cookie, cookie_count, cookie_source = get_cookie_header(args)
    target = discover_target(cookie, args)
    missing = [key for key in ("username", "cluster", "container", "pod") if not target.get(key)]
    if missing:
        return {
            "ok": False,
            "stage": "target_discovery_incomplete",
            "cookie_source": cookie_source,
            "cookie_count": cookie_count,
            "missing": missing,
            "http": target.get("http", {}),
            "stdout": "",
            "stderr": "",
            "exit_code": 2,
        }

    wss_url = build_wss_url(target, args)
    if args.execution_mode == "raw":
        if len(commands) > 1:
            return {
                "ok": False,
                "stage": "raw_multiple_commands_unsupported",
                "target": {
                    "namespace": args.namespace,
                    "workload": args.workload,
                    "cluster": target["cluster"],
                    "pod": target["pod"],
                    "container": target["container"],
                    "pod_count": target["pod_count"],
                },
                "http": target["http"],
                "captured_wss_redacted": redact_url(wss_url),
                "commands": commands,
                "execution_mode": args.execution_mode,
                "stdout": "",
                "stderr": "Raw mode supports one command. Use wrapped mode to reuse one WSS for multiple commands.",
                "exit_code": 2,
            }
        args.command = commands[0]
        command_result = await run_raw_command(wss_url, cookie, args)
        results = [command_result | {"command": commands[0]}]
    else:
        results = await run_wrapped_commands(wss_url, cookie, args, commands)

    ok = all(result["ok"] for result in results)
    stage = (
        "direct_wss_command_executed"
        if ok and len(results) == 1
        else "direct_wss_commands_executed"
        if ok
        else next((result["stage"] for result in results if not result["ok"]), "command_failed")
    )
    payload = {
        "ok": ok,
        "stage": stage,
        "cookie_source": cookie_source,
        "cookie_count": cookie_count,
        "target": {
            "namespace": args.namespace,
            "workload": args.workload,
            "cluster": target["cluster"],
            "pod": target["pod"],
            "container": target["container"],
            "pod_count": target["pod_count"],
        },
        "http": target["http"],
        "captured_wss_redacted": redact_url(wss_url),
        "command_count": len(commands),
        "execution_mode": args.execution_mode,
        "results": results,
    }
    if len(results) == 1:
        payload.update(
            {
                "command": results[0]["command"],
                "stdout": results[0]["stdout"],
                "stderr": results[0]["stderr"],
                "exit_code": results[0]["exit_code"],
            }
        )
    else:
        payload.update(
            {
                "commands": commands,
                "stdout": "".join(result["stdout"] for result in results),
                "stderr": "".join(result["stderr"] for result in results),
                "exit_code": 0 if ok else next((result["exit_code"] for result in results if result["exit_code"] != 0), 1),
            }
        )
    return payload


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Zhongli Cloud webtty command through pure backend Cookie replay.")
    parser.add_argument("--cookie-file", default="", help="Temp file containing a Cookie header from the midea-cookie skill.")
    parser.add_argument("--cookie-env", default=DEFAULT_COOKIE_ENV, help="Env var containing a Cookie header.")
    parser.add_argument("--namespace", default="app-c-iop-g55sc")
    parser.add_argument("--workload", default="c-iop-java-rag-recall-nh")
    parser.add_argument("--cluster", default="")
    parser.add_argument("--pod", default="")
    parser.add_argument("--pod-index", type=int, default=0)
    parser.add_argument("--container", default="")
    parser.add_argument("--label-selector", default="")
    parser.add_argument("--kind", default="Workload")
    parser.add_argument("--mip", default="")
    parser.add_argument("--command", action="append", default=None, help="Remote command to run. May be passed multiple times to reuse one WSS in wrapped mode.")
    parser.add_argument("--command-file", default="", help="Read the remote command from a local file.")
    parser.add_argument("--commands-file", default="", help="Read one remote command per non-empty, non-comment line and run them on one WSS.")
    parser.add_argument("--interactive", action="store_true", help="Keep one WSS open and read commands from stdin, returning one JSON result line per command.")
    parser.add_argument("--interactive-keepalive-seconds", type=int, default=15, help="Send a harmless resize frame while interactive mode waits for the next stdin command. Use 0 to disable.")
    parser.add_argument("--expect", default="", help="Optional text that must appear in stdout/stderr after command completion.")
    parser.add_argument("--execution-mode", choices=("wrapped", "raw"), default="wrapped")
    parser.add_argument("--cwd", default="/apps")
    parser.add_argument("--send-mode", choices=("char", "line"), default="char")
    parser.add_argument("--client", choices=("auto", "stdlib"), default="stdlib")
    parser.add_argument("--rows", type=int, default=20)
    parser.add_argument("--cols", type=int, default=79)
    parser.add_argument("--timeout-seconds", type=int, default=20)
    parser.add_argument("--prompt-timeout-seconds", type=int, default=5)
    parser.add_argument("--command-timeout-seconds", type=int, default=30)
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT)
    parser.add_argument("--accept-language", default="zh-CN,zh;q=0.9,en;q=0.8")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.interactive:
            return asyncio.run(run_interactive(args))
        return json_result(asyncio.run(run(args)))
    except Exception as exc:
        stage = classify_exception(exc)
        http_status = exc.code if isinstance(exc, urllib.error.HTTPError) else None
        return json_result(
            {
                "ok": False,
                "stage": stage,
                "command": args.command,
                "http_status": http_status,
                "stdout": "",
                "stderr": f"{type(exc).__name__}: {exc}",
                "exit_code": 1,
            }
        )


if __name__ == "__main__":
    raise SystemExit(main())
