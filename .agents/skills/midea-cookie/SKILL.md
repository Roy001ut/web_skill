---
name: midea-cookie
description: Read Midea-related browser session cookies from the local machine for authenticated console, gateway, or proxy requests. Use it when another Midea skill needs browser-backed cookie auth instead of static tokens or stale env cookies, especially for production ES, ELK console proxies, or other Midea web sessions.
---

# Midea Cookie

Use this skill when a Midea script or workflow needs an authenticated browser session.

- Read cookies from the local browser with `scripts/browser_cookie_header.py`.
- Prefer browser cookies before asking the user to refresh a static token or edit env files.
- Use it for session-backed Midea hosts such as console gateways, cloud proxies, Kibana-style console endpoints, or other web-authenticated Midea domains.

Rules:

- Prefer the browser and domain explicitly requested by the user.
- If not specified, use the browser and cookie domain expected by the calling skill.
- `scripts/browser_cookie_header.py` requires `browser_cookie3` in the local Python environment.
- Do not print full cookies, tokens, or env file contents in the final answer.
- If you need to pass cookies into another script, write them to a temp file or env var for that command only.
- If the browser cookie jar is empty for the requested domain, tell the user to log into the relevant Midea page first.

Typical workflow:

1. Determine the target host or cookie domain from the calling skill.
2. Run `scripts/browser_cookie_header.py --browser <name> --domain <host>`.
3. Use the returned cookie header only for the downstream request that needs it.
4. If no cookie is found, tell the user to log into the target page in the browser first.
5. If the downstream request still fails, report whether the issue is:
   missing browser session,
   wrong browser/domain,
   or expired server-side session.

Examples:

```bash
python3 scripts/browser_cookie_header.py \
  --browser edge \
  --domain console-cloud.midea.com
```

```bash
python3 scripts/browser_cookie_header.py \
  --browser chrome \
  --domain iop.midea.com \
  --format json
```

Windows Edge CDP handoff example:

```bash
python3 scripts/edge_cdp_cookie_header.py \
  --cdp-url http://127.0.0.1:9222 \
  --domain bizgw-cloud.midea.com \
  --output-file .agents/skills/midea-vps/work/bizgw-cloud.cookie
```
