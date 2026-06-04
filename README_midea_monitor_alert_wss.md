# Midea Monitor Alert -> WebTTY WSS Handoff

This handoff documents the verified path for turning a Midea Monitor alert into
a usable Zhongli Cloud WebTTY WSS candidate, then validating it with a read-only
container command.

## Current Goal

Given an alert body like:

```text
container: robot-knowledge-mgr-0,
pod: robot-knowledge-mgr-sd-6fcd66d784-ngnt5,
cluster: fin-prod-2,
namespace: app-c-iop-44mxf
```

produce a WebTTY WSS candidate and prove it works by running `pwd`.

## Script

Main interface:

```text
scripts/alert_wss_probe.py
```

What it does:

```text
alert text -> target fields -> Cookie account check -> WSS candidates -> pwd/diagnostic command
```

It reuses:

```text
midea-cookie: Cookie source
midea-vps/cloud_container_exec.py: direct WebTTY execution
```

It does not rely on the old backend discovery path for this alert flow.

## Verified Result

Verified on 2026-06-03 with:

```text
cluster: fin-prod-2
namespace: app-c-iop-44mxf
pod: robot-knowledge-mgr-sd-6fcd66d784-ngnt5
container: robot-knowledge-mgr-0
```

`pwd` result:

```json
{
  "ok": true,
  "stage": "wss_validated",
  "pathNamespace": "app-c-iop-44mxf",
  "newNs": "app-c-iop-44mxf",
  "stdout": "/apps\n",
  "stderr": "",
  "exit_code": 0
}
```

Important finding:

```text
pathNamespace=default returned HTTP 500.
pathNamespace=app-c-iop-44mxf succeeded.
```

So `alert_wss_probe.py` now tries the alert namespace first, then `default` as
fallback.

## Reproduce

First make sure Edge CDP is available at:

```text
http://127.0.0.1:9222
```

Then export a fresh Cookie through CDP:

```powershell
New-Item -ItemType Directory -Force .agents\skills\cloud-container-ops\work | Out-Null
python scripts\edge_cdp_cookie_header.py `
  --cdp-url http://127.0.0.1:9222 `
  --domain bizgw-cloud.midea.com `
  --output-file .agents\skills\cloud-container-ops\work\bizgw-cloud.cookie `
  --format json
```

Run `pwd` validation:

```powershell
$alert = @'
[Midea Monitor]发生告警：
告警内容：最近3分钟 容器CPU使用率大于70%，使用率为：88.45, container: robot-knowledge-mgr-0, pod: robot-knowledge-mgr-sd-6fcd66d784-ngnt5, cluster: fin-prod-2, namespace: app-c-iop-44mxf
'@

$alert | python scripts\alert_wss_probe.py `
  --cookie-file .agents\skills\cloud-container-ops\work\bizgw-cloud.cookie `
  --command "pwd" `
  --timeout-seconds 25
```

Dry-run without Cookie or cloud access:

```powershell
python scripts\alert_wss_probe.py `
  --alert-text "container: robot-knowledge-mgr-0, pod: robot-knowledge-mgr-sd-6fcd66d784-ngnt5, cluster: fin-prod-2, namespace: app-c-iop-44mxf" `
  --dry-run `
  --command "pwd"
```

Expected dry-run behavior:

```text
ok=true
stage=wss_candidates_built
first candidate pathNamespace=app-c-iop-44mxf
second candidate pathNamespace=default
```

## CPU Diagnostic Command

After `pwd` succeeds, run a bounded read-only CPU check:

```powershell
$cmd = @'
echo '== identity =='; pwd; hostname; whoami; date;
echo '== cpu top =='; top -b -n 1 | head -n 25;
echo '== ps cpu =='; ps aux --sort=-%cpu | head -n 15;
echo '== ps mem =='; ps aux --sort=-%mem | head -n 15;
echo '== cgroup cpu =='; cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us 2>/dev/null || true; cat /sys/fs/cgroup/cpu/cpu.cfs_period_us 2>/dev/null || true;
echo '== proc1 status =='; grep -E 'VmPeak|VmSize|VmHWM|VmRSS|Threads' /proc/1/status 2>/dev/null || true
'@

$alert | python scripts\alert_wss_probe.py `
  --cookie-file .agents\skills\cloud-container-ops\work\bizgw-cloud.cookie `
  --command $cmd `
  --timeout-seconds 45
```

Observed summary from the verified run:

```text
hostname: mvxl25525
user: apps
main process: PID 1 java
top: java around 100% CPU at sample time
ps: java cumulative CPU around 214%
cgroup quota: 400000 / 100000 = 4 cores
RSS: about 7.3G
Threads: 905
```

Initial conclusion:

```text
The alert target is reachable through direct WebTTY WSS.
The high CPU alert maps to the Java PID 1 process in the container.
Further root-cause analysis should inspect Java threads.
```

Good next commands:

```bash
top -H -b -n 1 -p 1 | head -n 40
jcmd 1 Thread.print 2>/dev/null | head -n 120
jstack 1 2>/dev/null | head -n 120
```

Keep outputs bounded.

## Security Notes

- Do not print Cookie values.
- Do not print raw WSS query values in chat.
- `alert_wss_probe.py` defaults to redacted WSS output.
- Use `--include-wss` only for machine handoff when the caller needs the raw
  WSS URL.
- The script redacts common sensitive stdout/stderr patterns such as Cookie,
  Authorization, token, password, appKey, secretKey, and signature.
- Delete temporary Cookie files after the run:

```powershell
Remove-Item -Force .agents\skills\cloud-container-ops\work\bizgw-cloud.cookie -ErrorAction SilentlyContinue
```

## Validation

Run before handoff:

```powershell
python -m py_compile scripts\alert_wss_probe.py
python scripts\alert_wss_probe.py --help
```

Already verified in this session.
