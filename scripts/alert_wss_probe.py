#!/usr/bin/env python3
"""Build and validate Zhongli Cloud WebTTY WSS candidates from monitor alerts.

This script is an interface layer between alert text and the low-level
`midea-vps` WebTTY executor:

- parse alert text for cluster/namespace/pod/container/node/poduid;
- optionally call the monitor resolver described by the `midea-vps` skill;
- resolve the current username/mip from `/account/v1/current`;
- build WebTTY WSS candidate URLs;
- validate the candidates by running one bounded read-only command through
  `cloud_container_exec.py`.

By default the JSON output redacts WSS query values. Use `--include-wss` only
for machine handoff, not for chat or logs.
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
DEFAULT_COOKIE_ENV = "CLOUD_CONTAINER_COOKIE"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36"
)

SECRET_PATTERNS = [
    (re.compile(r"(?i)(Cookie\s*[:=]\s*)([^\r\n]+)"), r"\1<redacted>"),
    (re.compile(r"(?i)(Authorization\s*[:=]\s*)([^\r\n]+)"), r"\1<redacted>"),
    (re.compile(r"(?i)(token\s*[:=]\s*)([^\s,;&]+)"), r"\1<redacted>"),
    (re.compile(r"(?i)(password\s*[:=]\s*)([^\s,;&]+)"), r"\1<redacted>"),
    (re.compile(r"(?i)(secretKey\s*[:=]\s*)([^\s,;&]+)"), r"\1<redacted>"),
    (re.compile(r"(?i)(appKey\s*[:=]\s*)([^\s,;&]+)"), r"\1<redacted>"),
    (re.compile(r"(?i)(signature\s*[:=]\s*)([^\s,;&]+)"), r"\1<redacted>"),
    (re.compile(r"(?i)(-D[^=\s]*(?:token|password|secret|appKey|signature)[^=\s]*=)([^\s]+)"), r"\1<redacted>"),
]


FIELD_PATTERNS: dict[str, list[str]] = {
    "node_ip": [
        r"主机IP\s*[:：]\s*(?P<value>[0-9.]+)",
        r"\bnode\s*[:=]\s*(?P<value>[0-9.]+)",
        r"\bnode-ip\s*[:=]\s*(?P<value>[0-9.]+)",
    ],
    "host_name": [
        r"主机名称\s*[:：]\s*(?P<value>[A-Za-z0-9_.-]+)",
    ],
    "cluster": [
        r"\bcluster\s*[:：=?]\s*(?P<value>[A-Za-z0-9_.-]+)",
        r"集群\s*[:：]\s*(?P<value>[A-Za-z0-9_.-]+)",
    ],
    "namespace": [
        r"\bnamespace\s*[:：=?]\s*(?P<value>[A-Za-z0-9_.-]+)",
        r"命名空间\s*[:：]\s*(?P<value>[A-Za-z0-9_.-]+)",
    ],
    "pod": [
        r"\bpod\s*[:：=?]\s*(?P<value>[A-Za-z0-9_.-]+)",
        r"pod\s*[:：]\s*(?P<value>[A-Za-z0-9_.-]+)",
    ],
    "pod_uid": [
        r"\bpoduid\s*[:=]\s*(?P<value>[A-Za-z0-9_.-]+)",
        r"\bpodUid\s*[:=]\s*(?P<value>[A-Za-z0-9_.-]+)",
        r"\bpod-uid\s*[:=]\s*(?P<value>[A-Za-z0-9_.-]+)",
    ],
    "container": [
        r"容器\s*[:：]\s*(?P<value>[A-Za-z0-9_.-]+)",
        r"\bcontainer\s*[:：=?]\s*(?P<value>[A-Za-z0-9_.-]+)",
    ],
    "workload": [
        r"\bworkload\s*[:=]\s*(?P<value>[A-Za-z0-9_.-]+)",
        r"工作负载\s*[:：]\s*(?P<value>[A-Za-z0-9_.-]+)",
    ],
    "before_detail_url": [
        r"(?P<value>https://console-cloud\.midea\.com/\S*before-detail\S*)",
    ],
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build and validate WebTTY WSS candidates from a Midea monitor alert."
    )
    parser.add_argument("--alert-text", default="", help="Raw alert text. If omitted, stdin is read.")
    parser.add_argument("--alert-file", default="", help="File containing raw alert text.")
    parser.add_argument("--cookie-file", default="", help="Cookie header file from midea-cookie/CDP handoff.")
    parser.add_argument("--cookie-env", default=DEFAULT_COOKIE_ENV)
    parser.add_argument("--command", default="pwd", help="Read-only validation command.")
    parser.add_argument("--cwd", default="/apps")
    parser.add_argument("--timeout-seconds", type=int, default=20)
    parser.add_argument("--send-mode", choices=("char", "line"), default="char")
    parser.add_argument("--client", choices=("auto", "stdlib"), default="stdlib")
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT)
    parser.add_argument("--accept-language", default="zh-CN,zh;q=0.9,en;q=0.8")
    parser.add_argument("--path-namespace", action="append", help="Candidate WSS path namespace. Can be repeated.")
    parser.add_argument("--namespace", default="", help="Override app namespace/newNs parsed from alert.")
    parser.add_argument("--cluster", default="", help="Override cluster parsed from alert.")
    parser.add_argument("--pod", default="", help="Override pod parsed from alert.")
    parser.add_argument("--container", default="", help="Override container parsed from alert.")
    parser.add_argument("--workload", default="", help="Override workload parsed/resolved from alert.")
    parser.add_argument("--pod-uid", default="", help="Override poduid parsed from alert/before-detail URL.")
    parser.add_argument("--node-ip", default="", help="Override node IP parsed from alert/before-detail URL.")
    parser.add_argument("--mip", default="", help="Override mip/username. Otherwise /account/v1/current is used.")
    parser.add_argument("--kind", default="Workload")
    parser.add_argument("--no-monitor-resolver", action="store_true", help="Skip node+poduid monitor resolver call.")
    parser.add_argument("--dry-run", action="store_true", help="Only parse/build candidates; do not read cookie or connect.")
    parser.add_argument("--include-wss", action="store_true", help="Include raw WSS URL in JSON output for downstream tooling.")
    return parser.parse_args()


def json_result(payload: dict[str, Any]) -> int:
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if payload.get("ok") else 1


def clean_value(value: str) -> str:
    return value.strip().strip(" ,，。;；)）]】")


def read_alert_text(args: argparse.Namespace) -> str:
    if args.alert_file:
        return Path(args.alert_file).read_text(encoding="utf-8")
    if args.alert_text:
        return args.alert_text
    return sys.stdin.read()


def first_match(text: str, patterns: list[str]) -> str:
    for pattern in patterns:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            value = clean_value(match.group("value"))
            if value:
                return value
    return ""


def parse_before_detail_url(parsed: dict[str, str]) -> None:
    url = parsed.get("before_detail_url")
    if not url:
        return

    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    node = first_query_value(query, "node", "nodeIp", "node-ip")
    pod_uid = first_query_value(query, "poduid", "podUid", "pod-uid")
    if node and not parsed.get("node_ip"):
        parsed["node_ip"] = node
    if pod_uid and not parsed.get("pod_uid"):
        parsed["pod_uid"] = pod_uid


def first_query_value(query: dict[str, list[str]], *names: str) -> str:
    for name in names:
        values = query.get(name)
        if values:
            return clean_value(values[0])
    return ""


def parse_alert(text: str, args: argparse.Namespace) -> dict[str, str]:
    parsed = {key: first_match(text, patterns) for key, patterns in FIELD_PATTERNS.items()}
    parse_before_detail_url(parsed)

    # Monitor alert text may include comma-separated labels in one sentence.
    label_prefix = r"(?:^|[,，?\s])"
    label_sep = r"[:：=?]"
    label_value = r"(?P<value>[A-Za-z0-9_.-]+)"
    label_patterns = {
        "container": rf"{label_prefix}container\s*{label_sep}\s*{label_value}",
        "pod": rf"{label_prefix}pod\s*{label_sep}\s*{label_value}",
        "cluster": rf"{label_prefix}cluster\s*{label_sep}\s*{label_value}",
        "namespace": rf"{label_prefix}namespace\s*{label_sep}\s*{label_value}",
    }
    for key, pattern in label_patterns.items():
        if parsed.get(key):
            continue
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            parsed[key] = clean_value(match.group("value"))

    overrides = {
        "namespace": args.namespace,
        "cluster": args.cluster,
        "pod": args.pod,
        "container": args.container,
        "workload": args.workload,
        "pod_uid": args.pod_uid,
        "node_ip": args.node_ip,
    }
    for key, value in overrides.items():
        if value:
            parsed[key] = value
    return parsed


def missing_target_fields(target: dict[str, str]) -> list[str]:
    return [key for key in ("cluster", "namespace", "pod", "container") if not target.get(key)]


def get_cookie_header(args: argparse.Namespace) -> tuple[str, str, int]:
    if args.cookie_file:
        cookie = Path(args.cookie_file).read_text(encoding="utf-8").strip()
        if cookie:
            return cookie, f"file:{args.cookie_file}", cookie.count(";") + 1
    cookie = os.getenv(args.cookie_env, "").strip()
    if cookie:
        return cookie, f"env:{args.cookie_env}", cookie.count(";") + 1
    raise RuntimeError("Missing Cookie header. Pass --cookie-file or set CLOUD_CONTAINER_COOKIE.")


def http_json(url: str, cookie: str, args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    headers = {
        "Cookie": cookie,
        "User-Agent": args.user_agent,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": args.accept_language,
        "Referer": REFERER,
        "_standardResponse_": "true",
    }
    request = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(request, timeout=args.timeout_seconds) as response:
        raw = response.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"raw": raw[:500]}
        return response.status, payload


def payload_response(payload: dict[str, Any]) -> dict[str, Any]:
    response = payload.get("response")
    return response if isinstance(response, dict) else {}


def get_mip(cookie: str, args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    if args.mip:
        return args.mip, {"source": "arg", "has_username": True}
    status, payload = http_json(f"https://{TARGET_HOST}/account/v1/current", cookie, args)
    response = payload_response(payload)
    username = response.get("username") or response.get("openId") or ""
    return str(username), {"status": status, "code": payload.get("code"), "has_username": bool(username)}


def resolve_monitor_target(target: dict[str, str], cookie: str, args: argparse.Namespace) -> dict[str, Any]:
    if args.no_monitor_resolver:
        return {"used": False, "reason": "disabled"}
    node_ip = target.get("node_ip")
    pod_uid = target.get("pod_uid")
    if not node_ip or not pod_uid:
        return {"used": False, "reason": "missing_node_or_poduid"}

    url = (
        f"https://{TARGET_HOST}/micnas/exapis/external.micnas.midea.com/v1"
        f"/monitor/getWorkloadUrl/node/{urllib.parse.quote(node_ip)}"
        f"/poduid/{urllib.parse.quote(pod_uid)}"
    )
    status, payload = http_json(url, cookie, args)
    response = payload_response(payload)
    workload_url = response.get("workloadUrl") or response.get("url") or ""
    parsed_url = urllib.parse.urlsplit(str(workload_url))
    query = urllib.parse.parse_qs(parsed_url.query)

    workload = first_query_value(query, "id", "workload", "workloadId")
    namespace = first_query_value(query, "namespaceId", "namespace", "newNs")
    env = first_query_value(query, "envId")
    if workload and not target.get("workload"):
        target["workload"] = workload
    if namespace and not target.get("namespace"):
        target["namespace"] = namespace

    return {
        "used": True,
        "status": status,
        "code": payload.get("code"),
        "has_workload_url": bool(workload_url),
        "resolved": {
            "workload": workload,
            "namespace": namespace,
            "env": env,
        },
    }


def candidate_path_namespaces(target: dict[str, str], args: argparse.Namespace) -> list[str]:
    raw: list[str] = []
    if args.path_namespace:
        raw.extend(args.path_namespace)
    raw.extend([target["namespace"], "default"])

    values: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if item and item not in seen:
            values.append(item)
            seen.add(item)
    return values


def build_wss_url(target: dict[str, str], path_namespace: str, mip: str, args: argparse.Namespace) -> str:
    query = urllib.parse.urlencode(
        {
            "stdout": "true",
            "tty": "true",
            "stdin": "true",
            "kind": args.kind,
            "mip": mip,
            "newNs": target["namespace"],
        }
    )
    return (
        f"wss://{TARGET_HOST}/micnas/wsapis/webtty.micnas.midea.com/v1"
        f"/clusters/{urllib.parse.quote(target['cluster'])}"
        f"/namespaces/{urllib.parse.quote(path_namespace)}"
        f"/pods/{urllib.parse.quote(target['pod'])}"
        f"/containers/{urllib.parse.quote(target['container'])}/exec?{query}"
    )


def redact_wss(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    query = urllib.parse.urlencode(
        [(key, "<redacted>") for key, _value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)]
    )
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, parsed.fragment))


def redact_text(text: str) -> str:
    redacted = text
    for pattern, replacement in SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def classify_error(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 401:
            return "auth_failed"
        if exc.code == 403:
            return "forbidden"
        if exc.code == 404:
            return "target_not_found"
        return f"http_{exc.code}"

    text = f"{type(exc).__name__}: {exc}".lower()
    if "401" in text:
        return "auth_failed"
    if "403" in text:
        return "forbidden"
    if "404" in text:
        return "target_not_found"
    if "handshake" in text:
        return "handshake_failed"
    if "closed by server" in text:
        return "connection_closed"
    if "timed out" in text or "timeout" in text:
        return "timeout"
    return "connection_failed"


async def validate_candidate(wss_url: str, cookie: str, args: argparse.Namespace) -> dict[str, Any]:
    headers = {
        "Cookie": cookie,
        "Origin": ORIGIN,
        "User-Agent": args.user_agent,
        "Accept-Language": args.accept_language,
    }
    try:
        stdout, stderr, exit_code = await cloud_container_exec.run_wss(
            wss_url,
            headers,
            args.command,
            args.cwd,
            args.timeout_seconds,
            args.send_mode,
            args.client,
        )
        return {
            "ok": exit_code == 0,
            "stage": "wss_validated" if exit_code == 0 else "command_failed",
            "stdout": redact_text(stdout),
            "stderr": redact_text(stderr),
            "exit_code": exit_code,
        }
    except Exception as exc:
        return {
            "ok": False,
            "stage": classify_error(exc),
            "stdout": "",
            "stderr": f"{type(exc).__name__}: {exc}",
            "exit_code": 1,
        }


def build_candidate_summaries(target: dict[str, str], mip: str, args: argparse.Namespace) -> list[dict[str, Any]]:
    candidates = []
    for path_namespace in candidate_path_namespaces(target, args):
        wss_url = build_wss_url(target, path_namespace, mip, args)
        item = {
            "pathNamespace": path_namespace,
            "newNs": target["namespace"],
            "wssRedacted": redact_wss(wss_url),
        }
        if args.include_wss:
            item["wssUrl"] = wss_url
        candidates.append(item)
    return candidates


async def run(args: argparse.Namespace) -> dict[str, Any]:
    alert_text = read_alert_text(args)
    target = parse_alert(alert_text, args)

    if args.dry_run:
        missing = missing_target_fields(target)
        mip = args.mip or "<mip-from-account-current>"
        return {
            "ok": not missing,
            "stage": "wss_candidates_built" if not missing else "target_fields_missing",
            "missing": missing,
            "target": target,
            "candidates": [] if missing else build_candidate_summaries(target, mip, args),
            "stdout": "",
            "stderr": "" if not missing else "Alert text does not contain enough target fields.",
            "exit_code": 0 if not missing else 2,
        }

    cookie, cookie_source, cookie_count = get_cookie_header(args)
    resolver = resolve_monitor_target(target, cookie, args)

    missing = missing_target_fields(target)
    if missing:
        return {
            "ok": False,
            "stage": "target_fields_missing",
            "missing": missing,
            "target": target,
            "resolver": resolver,
            "cookie_source": cookie_source,
            "cookie_count": cookie_count,
            "stdout": "",
            "stderr": "Alert/resolver did not contain enough target fields to build WebTTY WSS candidates.",
            "exit_code": 2,
            "next_step": "Provide cluster, namespace, pod, and container, or a monitor before-detail URL with node and poduid.",
        }

    mip, account = get_mip(cookie, args)
    if not mip:
        return {
            "ok": False,
            "stage": "mip_missing",
            "target": target,
            "resolver": resolver,
            "cookie_source": cookie_source,
            "cookie_count": cookie_count,
            "account": account,
            "stdout": "",
            "stderr": "Could not resolve current username/mip from account API.",
            "exit_code": 2,
        }

    attempts = []
    for path_namespace in candidate_path_namespaces(target, args):
        wss_url = build_wss_url(target, path_namespace, mip, args)
        validation = await validate_candidate(wss_url, cookie, args)
        attempt = {
            "pathNamespace": path_namespace,
            "newNs": target["namespace"],
            "wssRedacted": redact_wss(wss_url),
            **validation,
        }
        if args.include_wss:
            attempt["wssUrl"] = wss_url
        attempts.append(attempt)

        if validation["ok"]:
            return {
                "ok": True,
                "stage": "wss_validated",
                "target": {
                    **target,
                    "pathNamespace": path_namespace,
                    "newNs": target["namespace"],
                    "mip": mip,
                },
                "resolver": resolver,
                "cookie_source": cookie_source,
                "cookie_count": cookie_count,
                "account": account,
                "command": args.command,
                "wssRedacted": redact_wss(wss_url),
                **({"wssUrl": wss_url} if args.include_wss else {}),
                "stdout": validation["stdout"],
                "stderr": validation["stderr"],
                "exit_code": validation["exit_code"],
                "attempts": attempts,
            }

    return {
        "ok": False,
        "stage": "wss_candidate_failed",
        "target": {**target, "mip": mip},
        "resolver": resolver,
        "cookie_source": cookie_source,
        "cookie_count": cookie_count,
        "account": account,
        "command": args.command,
        "stdout": "",
        "stderr": "No generated WSS candidate validated successfully.",
        "exit_code": 1,
        "attempts": attempts,
        "next_step": "Open the Zhongli Cloud command terminal once and compare/capture the actual WebTTY WSS.",
    }


def main() -> int:
    args = parse_args()
    try:
        return json_result(asyncio.run(run(args)))
    except Exception as exc:
        return json_result(
            {
                "ok": False,
                "stage": classify_error(exc),
                "stdout": "",
                "stderr": f"{type(exc).__name__}: {exc}",
                "exit_code": 1,
            }
        )


if __name__ == "__main__":
    raise SystemExit(main())
