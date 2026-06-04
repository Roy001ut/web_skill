#!/usr/bin/env python3
"""Read browser cookies for Midea HTTP/proxy workflows.

This is a helper for the `midea-cookie` skill and for endpoints that truly use
a Cookie header. On Windows Edge, offline cookie decryption can be blocked by
App-Bound/DPAPI protection; use `edge_cdp_cookie_header.py` when Edge is the
required browser source.
"""

from __future__ import annotations

import argparse
import json
import sys

try:
    import browser_cookie3  # type: ignore
except Exception as exc:  # pragma: no cover
    raise SystemExit(f"browser_cookie3 is required: {exc}")


LOADERS = {
    "chrome": browser_cookie3.chrome,
    "chromium": browser_cookie3.chromium,
    "edge": browser_cookie3.edge,
    "firefox": browser_cookie3.firefox,
    "brave": browser_cookie3.brave,
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read browser cookies for one domain and emit a Cookie header.")
    parser.add_argument("--browser", choices=sorted(LOADERS), default="edge")
    parser.add_argument("--domain", required=True, help="Cookie domain to read, for example console-cloud.midea.com")
    parser.add_argument("--format", choices=("header", "json"), default="header")
    parser.add_argument("--login-url", default=None, help="Optional login URL hint returned when no cookies are found")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    requested = args.domain.lstrip(".").lower()

    def collect(jar):
        result = []
        for cookie in jar:
            domain = (cookie.domain or "").lstrip(".").lower()
            if domain and not (requested == domain or requested.endswith("." + domain)):
                continue
            result.append((cookie.name, cookie.value))
        return result

    loader = LOADERS[args.browser]
    pairs = collect(loader(domain_name=args.domain))
    if not pairs:
        pairs = collect(loader())

    if not pairs:
        print(json.dumps({
            "ok": False,
            "browser": args.browser,
            "domain": args.domain,
            "cookieCount": 0,
            "error": "No cookies found for domain",
            "loginHint": args.login_url or ""
        }, ensure_ascii=False))
        return 1

    header = "; ".join(f"{name}={value}" for name, value in pairs)
    if args.format == "json":
        print(json.dumps({
            "ok": True,
            "browser": args.browser,
            "domain": args.domain,
            "cookieCount": len(pairs),
            "cookieHeader": header
        }, ensure_ascii=False))
    else:
        sys.stdout.write(header)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
