---
name: midea-vps
description: Directly connect to Midea Zhongli Cloud VPS/container webtty terminals and run Linux shell commands through backend WSS replay. Use when asked to 直连VPS, 连接VPS, 执行容器命令, webtty, WSS exec, PRD/UAT workload shell, or run commands inside known backend workloads such as c-iop-java-rag-recall-nh.
---

# Midea VPS

## Purpose

Use this skill to run bounded Linux shell commands in Midea Zhongli Cloud
VPS/container webtty terminals and return stdout, stderr, exit code, and target
metadata.

The preferred path is direct backend WSS replay:

```text
Codex -> midea-cookie -> Python -> webtty WSS -> container shell
```

## Cookie Dependency

Cookie auth must be sourced through the `midea-cookie` skill. Follow that
skill's browser/domain rules and do not duplicate its cookie-reading workflow in
this skill.

For pure backend VPS access:

- Ask `midea-cookie` for a fresh Cookie header for `bizgw-cloud.midea.com`.
- Pass that Cookie to this skill's scripts through `CLOUD_CONTAINER_COOKIE` or a
  temporary `--cookie-file` for the single command.
- Do not print Cookie values, tokens, Authorization headers, or raw WSS query
  values.

## Primary Backend Flow

Run from this skill directory:

```bash
cd /Users/liangzd/.agents/skills/midea-vps
```

Then, after `midea-cookie` has provided a Cookie header:

```bash
CLOUD_CONTAINER_COOKIE="$COOKIE_HEADER" \
python3 scripts/pure_backend_webtty_exec.py --command "ls"
```

With an explicit temp file:

```bash
python3 scripts/pure_backend_webtty_exec.py \
  --cookie-file /tmp/midea-cookie.txt \
  --command "ls"
```

Default target:

```text
namespace: app-c-iop-g55sc
workload: c-iop-java-rag-recall-nh
kind: Workload
command: ls
execution-mode: wrapped
```

Backend discovery:

```text
GET /account/v1/current
GET /micnas/apis/app.micnas.midea.com/v1/namespaces/{namespace}/workloads/{workload}
GET /micnas/api/v1/namespaces/{namespace}/pods?labelSelector=...
  with x-micnas-cluster-name: {cluster}
build wss://bizgw-cloud.midea.com/.../exec?stdout=true&tty=true&stdin=true&kind=Workload&mip={username}&newNs={namespace}
```

The backend WSS path has been validated with complete browser session cookies:
HTTP discovery returned `200`, WSS returned `101 Switching Protocols`, and raw
`ls` frames returned container output.

## WebTTY Frames

The working frame shape is:

```json
{"Rows":20,"Cols":79,"Op":"resize"}
{"Op":"stdin","Data":"l"}
{"Op":"stdin","Data":"s"}
{"Op":"stdin","Data":"\r"}
```

Treat WSS `101` as handshake success. Treat command success only when stdout or
the wrapped command completion marker and exit code prove the command completed.
Use `--execution-mode raw` only for low-level terminal debugging.

The preferred executor mode is `wrapped`:

- waits for the terminal prompt before sending the command;
- prints a random begin/done marker around the command;
- parses the exit code from the done marker;
- strips command echo/prompt noise from `stdout`;
- redacts common secret values in output, including Cookie, Authorization,
  token, password, app key, secret key, signature, and signed URL query fields.

Use `--expect TEXT` only as an extra assertion after command completion. Do not
use ordinary expected text as the only proof of completion; WebTTY echoes typed
commands, so an expected marker can appear in input echo before the command has
actually run.

## Command Usage

Run one bounded Linux command:

```bash
python3 scripts/pure_backend_webtty_exec.py \
  --cookie-file /tmp/midea-cookie.txt \
  --command "pwd"
```

Run multiple commands in one process with one reused WSS connection:

```bash
python3 scripts/pure_backend_webtty_exec.py \
  --cookie-file /tmp/midea-cookie.txt \
  --command "pwd" \
  --command "hostname" \
  --command "date"
```

Run interactively when the next command depends on the previous result:

```bash
python3 scripts/pure_backend_webtty_exec.py \
  --cookie-file /tmp/midea-cookie.txt \
  --interactive
```

Interactive mode behavior:

- Establishes one WSS connection and keeps it open in the current Python process.
- Prints one `interactive_ready` JSON line after the WSS is connected.
- Reads one command from stdin per line.
- Prints one JSON result line per command.
- Accepts `.exit` or EOF to close the WSS and exit.
- Sends a harmless resize frame every 15 seconds while waiting for the next
  command; tune with `--interactive-keepalive-seconds`, or pass `0` to disable.

Interactive lifecycle:

- Do not send `.exit` between commands when the next command may depend on the
  previous result; keep the same WSS open and continue feeding stdin.
- Send `.exit` before ending the agent turn, before giving the final user
  answer, or whenever no more commands are needed for the current target.
- Send `.exit` before switching to a different namespace, workload, pod,
  container, or cookie/session identity; start a new interactive process for the
  new target.
- If a command result indicates the WSS/session is broken, stop using that
  interactive process and start a fresh one instead of sending more commands.

Interactive stdin can also be JSONL:

```json
{"command":"pwd"}
{"command":"hostname","expect":"mvxl"}
```

Run a command against a specific replica:

```bash
python3 scripts/pure_backend_webtty_exec.py \
  --cookie-file /tmp/midea-cookie.txt \
  --pod-index 1 \
  --command "hostname"
```

Run a multi-line shell snippet from a local file:

```bash
python3 scripts/pure_backend_webtty_exec.py \
  --cookie-file /tmp/midea-cookie.txt \
  --command-file /tmp/remote-command.sh \
  --command-timeout-seconds 60
```

Run multiple one-line commands from a local file, reusing one WSS connection:

```bash
python3 scripts/pure_backend_webtty_exec.py \
  --cookie-file /tmp/midea-cookie.txt \
  --commands-file /tmp/remote-commands.txt
```

Command input rules:

- Use `--command` for simple one-liners.
- Pass `--command` more than once to run commands sequentially on one WSS
  connection inside the current Python process.
- Use `--commands-file local-file.txt` for multiple one-line commands; blank
  lines and lines starting with `#` are ignored.
- Use `--interactive` when commands are decided dynamically after reading the
  previous result.
- Use `--command-file local-script.sh` for complex snippets; this avoids local
  shell quoting and remote variable expansion mistakes.
- Use `--pod` for an exact pod name, or `--pod-index` to choose among discovered
  replicas.
- Use `--cwd` when the command should run from a directory other than `/apps`.
- Use `--expect TEXT` only as an extra assertion after command completion.

Output contract:

- JSON is printed to stdout.
- `ok` reflects command completion, exit code, and optional `--expect`.
- `stdout`, `stderr`, and `exit_code` are the remote command result.
- For multiple commands, `results` contains one result object per command and
  top-level `stdout`/`stderr` are concatenated in execution order.
- `target` includes namespace, workload, cluster, pod, container, and pod count.
- Common secret values are redacted before output.

## Failure Classification

- `401`: Cookie/header replay is incomplete or expired; refresh through
  `midea-cookie`.
- `403`: permission, Origin, CSRF, or source-policy rejection.
- `404`: stale pod/session URL or expired terminal resource.
- `101` but no output: WSS worked; check terminal readiness or stdin frame shape.
- Missing Cookie: invoke `midea-cookie` first, then rerun with env/file handoff.
- `command_timeout`: WSS connected but the wrapped completion marker was not
  observed before `--command-timeout-seconds`.
- `expect_not_seen`: command exited successfully but the optional `--expect`
  assertion was not present in stdout/stderr.

## Safety Rules

- Prefer read-only commands unless the user explicitly asks for a write
  operation.
- Execute one command at a time unless batching is clearly safer.
- Always inspect `stdout`, `stderr`, and `exit_code`.
- Do not print credentials, cookies, tokens, env contents, Authorization
  headers, or raw WSS query values.
