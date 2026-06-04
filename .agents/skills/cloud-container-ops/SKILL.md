---
name: cloud-container-ops
description: Read-only Midea Zhongli Cloud container diagnostics for Midea Monitor alerts and known direct WebTTY WSS targets; this skill only orchestrates workflow and depends on midea-cookie, midea-vps, and the workspace alert_wss_probe.py helper.
---

# Cloud Container Ops

Use this skill for read-only diagnostics in Midea Zhongli Cloud containers.

Supported paths:

```text
Midea Monitor alert -> workspace alert_wss_probe.py -> WebTTY WSS validation/diagnosis
known direct WSS target -> midea-vps direct WebTTY executor
```

## Dependency Boundary

This skill is a business workflow. Do not reimplement Cookie extraction, WebTTY
framing, WSS session reuse, wrapped command parsing, or browser-terminal
execution here.

Dependencies:

```text
midea-cookie: owns Cookie acquisition for bizgw-cloud.midea.com
midea-vps: owns WebTTY/WSS execution, especially cloud_container_exec.py
workspace alert_wss_probe.py: owns Monitor alert parsing, WSS candidate building, validation
```

For Midea Monitor alerts, do not follow `midea-vps/SKILL.md` Primary Backend
Flow, do not use backend workload discovery from `midea-vps`, and do not use
`pure_backend_webtty_exec.py`. This skill does not own or vendor dependency
scripts.

## Cookie Workflow

Use `midea-cookie` for a fresh Cookie header for:

```text
bizgw-cloud.midea.com
```

For this Windows Edge workflow, prefer CDP handoff over `browser_cookie3`.
Use the fixed CDP endpoint:

```text
http://127.0.0.1:9222
```

Export Cookie to a temp file:

```powershell
New-Item -ItemType Directory -Force .agents\skills\cloud-container-ops\work | Out-Null
python <midea-cookie-edge-cdp-cookie-script> `
  --cdp-url http://127.0.0.1:9222 `
  --domain bizgw-cloud.midea.com `
  --output-file .agents\skills\cloud-container-ops\work\bizgw-cloud.cookie `
  --format json
```

If port `9222` is unavailable, ask the user to preserve or complete login state
before reopening Edge in CDP mode. A normal Edge process can swallow a new CDP
launch, so closing existing Edge first may be required with user consent.

After opening CDP Edge, retry once after 5 seconds when either condition is true:

```text
Cookie step succeeds but the reported page is still login-part/login or login-part/mip-login.
the WSS command returns 401 or stage=auth_cookie_expired_or_incomplete.
```

Do not use this retry for `403`, stale WSS, or command timeouts.

## Midea Monitor Alert Workflow

Use this path when the user provides a Midea Monitor alert body or asks to handle
a warning/alert target.

Default flow:

```text
alert text -> dry-run parse -> Cookie -> pwd validation -> bounded diagnostic
```

1. Dry-run parse the alert before cloud access:

```powershell
$alert | python <workspace-alert-wss-probe.py> `
  --dry-run `
  --command "pwd"
```

Confirm:

```text
ok=true
stage=wss_candidates_built
target has cluster, namespace, pod, container
first candidate pathNamespace is the alert namespace
second candidate pathNamespace is default
```

2. Run `pwd` validation with Cookie:

```powershell
$alert | python <workspace-alert-wss-probe.py> `
  --cookie-file .agents\skills\cloud-container-ops\work\bizgw-cloud.cookie `
  --command "pwd" `
  --timeout-seconds 25
```

Treat success as:

```text
ok=true
stage=wss_validated
stdout includes /apps
exit_code=0
```

3. If `pwd` succeeds, run a bounded read-only CPU diagnostic:

```powershell
$cmd = @'
echo '== identity =='; pwd; hostname; whoami; date;
echo '== cpu top =='; top -b -n 1 | head -n 25;
echo '== ps cpu =='; ps aux --sort=-%cpu | head -n 15;
echo '== ps mem =='; ps aux --sort=-%mem | head -n 15;
echo '== cgroup cpu =='; cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us 2>/dev/null || true; cat /sys/fs/cgroup/cpu/cpu.cfs_period_us 2>/dev/null || true;
echo '== proc1 status =='; grep -E 'VmPeak|VmSize|VmHWM|VmRSS|Threads' /proc/1/status 2>/dev/null || true
'@

$alert | python <workspace-alert-wss-probe.py> `
  --cookie-file .agents\skills\cloud-container-ops\work\bizgw-cloud.cookie `
  --command $cmd `
  --timeout-seconds 45
```

Summarize only after checking `ok`, `stage`, `stdout`, `stderr`, and
`exit_code`. Keep outputs bounded and report whether the alert maps to a process
such as Java PID 1.

For Java CPU follow-up, suggest bounded thread checks only after the initial
diagnostic:

```bash
top -H -b -n 1 -p 1 | head -n 40
jcmd 1 Thread.print 2>/dev/null | head -n 120
jstack 1 2>/dev/null | head -n 120
```

## Alert Target Rules

The workspace `alert_wss_probe.py` helper parses these fields from alert text:

```text
cluster
namespace
pod
container
```

English labels should parse with half-width or full-width separators and mixed
comma styles, for example `container: x, pod: y` and `container=x, pod=y`.
Windows stdin may degrade full-width punctuation to `?`; keep English labels in
the alert text so the alert probe can still recover the target fields.

The WSS candidate order for alerts is:

```text
1. pathNamespace=<alert namespace>, newNs=<alert namespace>
2. pathNamespace=default, newNs=<alert namespace>
```

Do not hand-build or print raw WSS URLs for chat. Use `--include-wss` only for
machine handoff when raw WSS is explicitly needed.

## Known Direct WSS Workflow

Use this path only when the user provides or asks to use a current WebTTY WSS
URL for a known target. For Monitor alerts, prefer the workspace alert probe
instead of hand-building WSS.

Example validation for a known direct WSS target:

```powershell
Set-Item Env:CLOUD_CONTAINER_COOKIE (Get-Content -Raw .agents/skills/cloud-container-ops/work/bizgw-cloud.cookie)
python <midea-vps-cloud-container-exec.py> `
  --wss-url "<current-webtty-wss>" `
  --origin "https://console-cloud.midea.com" `
  --workload "<workload-name>" `
  --container "<container-name>" `
  --cwd /apps `
  --command "pwd" `
  --timeout-seconds 30
```

For memory/OOM-style diagnosis, run `pwd` first. If it succeeds, combine bounded
read-only checks into one command:

```powershell
python <midea-vps-cloud-container-exec.py> `
  --wss-url "<current-webtty-wss>" `
  --origin "https://console-cloud.midea.com" `
  --workload "<workload-name>" `
  --container "<container-name>" `
  --cwd /apps `
  --command "free -m; ps aux --sort=-%mem | head -n 20; grep -E 'VmPeak|VmSize|VmHWM|VmRSS|Threads' /proc/1/status; cat /sys/fs/cgroup/memory/memory.oom_control 2>/dev/null || true" `
  --timeout-seconds 60
```

Report the conclusion as:

```text
direct OOM evidence
no direct OOM evidence
inconclusive
```

## Failure Handling

- Missing Cookie -> invoke `midea-cookie` again.
- `401` -> Cookie/header replay is incomplete or expired; refresh Cookie.
- `403` -> permission, Origin, CSRF, or source-policy issue.
- `404` or stale target -> ask the user to open the current Zhongli Cloud
  terminal once and provide/capture the fresh WSS.
- `command_timeout` -> WSS connected but command completion was not observed;
  retry a simple validation before complex checks.
- alert target missing fields -> use explicit `--cluster`, `--namespace`,
  `--pod`, and `--container` as a temporary fallback, or ask for a monitor
  before-detail URL with node and poduid.

## Safety

- Prefer read-only commands unless the user explicitly asks for a write
  operation.
- Keep log reads and diagnostic outputs bounded.
- Do not print cookies, tokens, Authorization headers, raw WSS query values, or
  env contents.
- Do not commit temp files under `work/`.
- Delete temporary Cookie files after the run unless the user asks to keep them
  for a short repeated-check session:

```powershell
Remove-Item -Force .agents\skills\cloud-container-ops\work\bizgw-cloud.cookie -ErrorAction SilentlyContinue
```
