#!/usr/bin/env python3
"""Read Midea cookies from an already logged-in Edge CDP session.

Use this on Windows when browser_cookie3 cannot decrypt Edge cookies because
Edge uses App-Bound/DPAPI protected storage. The script connects to a local
Edge DevTools endpoint, reads cookies through the browser session itself, and
prints or saves a Cookie header without exposing values in status output.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from cloud_container_exec import StdlibWebSocket


DEFAULT_CDP_URL = "auto"
DEFAULT_COOKIE_URLS = [
    "https://bizgw-cloud.midea.com/",
    "https://console-cloud.midea.com/",
]
COMMON_CDP_PORTS = [9222, 9223, 9229, 9333, 9515]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read Midea cookies from an Edge CDP session.")
    parser.add_argument(
        "--cdp-url",
        default=DEFAULT_CDP_URL,
        help="CDP endpoint, for example http://127.0.0.1:9222. Use auto to discover a local Edge/Chrome CDP endpoint.",
    )
    parser.add_argument("--domain", default="bizgw-cloud.midea.com")
    parser.add_argument("--format", choices=("header", "json"), default="json")
    parser.add_argument("--output-file", default="", help="Optional path to write the Cookie header.")
    parser.add_argument(
        "--open-edge-if-needed",
        action="store_true",
        help="When --cdp-url auto finds no CDP endpoint, open Edge with a random remote debugging port and retry.",
    )
    parser.add_argument(
        "--target-url",
        default="https://console-cloud.midea.com/",
        help="URL to open when --open-edge-if-needed starts Edge.",
    )
    parser.add_argument("--edge-start-timeout", type=int, default=15)
    parser.add_argument(
        "--url",
        action="append",
        dest="urls",
        help="Cookie URL scope. Can be repeated. Defaults cover bizgw and console cloud.",
    )
    return parser.parse_args()


def normalize_cdp_url(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    if value.startswith("http://") or value.startswith("https://"):
        return value.rstrip("/")
    if value.isdigit():
        return f"http://127.0.0.1:{value}"
    return value.rstrip("/")


def cdp_version(cdp_url: str, timeout: float = 0.5) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(f"{cdp_url.rstrip('/')}/json/version", timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace"))
    except Exception:
        return None
    browser = str(payload.get("Browser") or payload.get("User-Agent") or "")
    if "Edg/" not in browser and "Chrome/" not in browser and "Chromium" not in browser:
        return None
    return payload


def candidate_ports_from_netstat() -> list[int]:
    ports: set[int] = set()
    try:
        completed = subprocess.run(
            ["netstat", "-ano", "-p", "tcp"],
            text=True,
            capture_output=True,
            timeout=3,
            check=False,
        )
    except Exception:
        return []
    for line in completed.stdout.splitlines():
        if "LISTENING" not in line.upper():
            continue
        for match in re.finditer(r"(?:127\.0\.0\.1|0\.0\.0\.0|\[::1\]|\[::\]):(\d+)", line):
            port = int(match.group(1))
            if port >= 1024:
                ports.add(port)
    return sorted(ports)


def candidate_urls_from_devtools_files() -> list[str]:
    urls: list[str] = []
    local_app_data = os.getenv("LOCALAPPDATA", "")
    candidates = []
    if local_app_data:
        candidates.append(Path(local_app_data) / "Microsoft" / "Edge" / "User Data" / "DevToolsActivePort")
        candidates.append(Path(local_app_data) / "Google" / "Chrome" / "User Data" / "DevToolsActivePort")
    for path in candidates:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        if lines and lines[0].strip().isdigit():
            urls.append(f"http://127.0.0.1:{lines[0].strip()}")
    return urls


def discover_cdp_urls() -> list[str]:
    urls: list[str] = []
    env_url = normalize_cdp_url(os.getenv("MIDEA_EDGE_CDP_URL", ""))
    if env_url:
        urls.append(env_url)
    urls.extend(candidate_urls_from_devtools_files())
    urls.extend(f"http://127.0.0.1:{port}" for port in COMMON_CDP_PORTS)
    urls.extend(f"http://127.0.0.1:{port}" for port in candidate_ports_from_netstat())

    seen = set()
    valid = []
    for url in urls:
        if url in seen:
            continue
        seen.add(url)
        if cdp_version(url):
            valid.append(url)
    return valid


def choose_free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def open_edge_with_cdp(target_url: str) -> str:
    port = choose_free_local_port()
    cdp_url = f"http://127.0.0.1:{port}"
    subprocess.Popen(
        [
            "cmd",
            "/c",
            "start",
            "",
            "msedge.exe",
            f"--remote-debugging-port={port}",
            "--profile-directory=Default",
            target_url,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cdp_url


def wait_for_cdp_url(cdp_url: str, timeout_seconds: int) -> bool:
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        if cdp_version(cdp_url):
            return True
        time.sleep(1)
    return False


def load_pages(cdp_url: str) -> list[dict[str, Any]]:
    with urllib.request.urlopen(f"{cdp_url.rstrip('/')}/json/list", timeout=3) as response:
        return json.loads(response.read().decode("utf-8"))


def resolve_cdp_url(cdp_url: str, args: argparse.Namespace) -> tuple[str, list[dict[str, Any]]]:
    normalized = normalize_cdp_url(cdp_url)
    candidates = discover_cdp_urls() if normalized.lower() == "auto" else [normalized]
    if not candidates and normalized.lower() == "auto" and args.open_edge_if_needed:
        opened_url = open_edge_with_cdp(args.target_url)
        if wait_for_cdp_url(opened_url, args.edge_start_timeout):
            candidates = [opened_url]
    if not candidates:
        raise RuntimeError(
            "No local Edge/Chrome CDP endpoint found. Start Edge with --remote-debugging-port=<port>, "
            "or pass --open-edge-if-needed. If Edge is already running without CDP, close Edge or allow Codex "
            "to close and reopen it."
        )

    first_error = ""
    first_pages: list[dict[str, Any]] = []
    first_url = candidates[0]
    for url in candidates:
        try:
            pages = load_pages(url)
        except Exception as exc:
            first_error = first_error or f"{url}: {type(exc).__name__}: {exc}"
            continue
        if not first_pages:
            first_pages = pages
            first_url = url
        if any(item.get("type") == "page" and "console-cloud.midea.com" in (item.get("url") or "") for item in pages):
            return url, pages
    if first_pages:
        return first_url, first_pages
    raise RuntimeError(first_error or "No readable CDP target list found.")


async def cdp_call(ws: StdlibWebSocket, state: dict[str, int], method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    msg_id = state["id"]
    state["id"] += 1
    await ws.send(json.dumps({"id": msg_id, "method": method, "params": params or {}}))
    while True:
        message = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        if message.get("id") != msg_id:
            continue
        if "error" in message:
            raise RuntimeError(message["error"])
        return message.get("result") or {}


async def get_cookie_header(args: argparse.Namespace) -> tuple[str, int, list[str], str, str]:
    cdp_url, pages = resolve_cdp_url(args.cdp_url, args)
    page = next(
        (
            item
            for item in pages
            if item.get("type") == "page" and "console-cloud.midea.com" in (item.get("url") or "")
        ),
        None,
    )
    if not page:
        raise RuntimeError("No console-cloud.midea.com page found in Edge CDP targets.")

    async with await StdlibWebSocket.connect(page["webSocketDebuggerUrl"], {}, 5) as ws:
        state = {"id": 1}
        await cdp_call(ws, state, "Network.enable")
        result = await cdp_call(ws, state, "Network.getCookies", {"urls": args.urls or DEFAULT_COOKIE_URLS})

    requested = args.domain.lstrip(".").lower()
    cookies = result.get("cookies") or []
    wanted = []
    for cookie in cookies:
        domain = (cookie.get("domain") or "").lstrip(".").lower()
        if requested == domain or requested.endswith("." + domain) or domain.endswith("midea.com"):
            wanted.append(cookie)

    header = "; ".join(f"{cookie['name']}={cookie.get('value', '')}" for cookie in wanted if cookie.get("name"))
    domains = sorted({cookie.get("domain", "") for cookie in wanted if cookie.get("domain")})
    return header, len(wanted), domains, page.get("url", ""), cdp_url


def main() -> int:
    args = parse_args()
    try:
        header, count, domains, page_url, cdp_url = asyncio.run(get_cookie_header(args))
    except Exception as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "stage": "edge_cdp_cookie_failed",
                    "domain": args.domain,
                    "error": f"{type(exc).__name__}: {exc}",
                },
                ensure_ascii=False,
            )
        )
        return 1

    if args.output_file and header:
        Path(args.output_file).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output_file).write_text(header, encoding="utf-8")

    if args.format == "header":
        print(header)
    else:
        payload = {
            "ok": bool(header),
            "stage": "edge_cdp_cookie_saved" if args.output_file and header else "edge_cdp_cookie_read",
            "domain": args.domain,
            "cookieCountApprox": count,
            "domains": domains,
            "page": page_url,
            "cdpUrl": cdp_url,
        }
        if args.output_file:
            payload["path"] = args.output_file
        print(json.dumps(payload, ensure_ascii=False))
    return 0 if header else 1


if __name__ == "__main__":
    raise SystemExit(main())
