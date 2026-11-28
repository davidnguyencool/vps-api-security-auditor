#!/usr/bin/env python3
"""Non-intrusive HTTP/API security header & TLS posture checker for self-hosted targets."""

import argparse
import ssl
import urllib.error
import urllib.parse
import urllib.request

RECOMMENDED_HEADERS = [
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
    "referrer-policy",
    "permissions-policy",
]

DISCLOSURE_HEADERS = [
    "server",
    "x-powered-by",
]


def check_tls(hostname: str, port: int = 443) -> str:
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(
            __import__("socket").create_connection((hostname, port), timeout=5),
            server_hostname=hostname,
        ) as sock:
            proto = sock.version() or "unknown"
            cert = sock.getpeercert()
            subject = dict(x[0] for x in cert.get("subject", ()))
            cn = subject.get("commonName", "N/A")
            return f"TLS={proto}, CertCN={cn}"
    except Exception as exc:
        return f"TLS check failed: {exc}"


def audit_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Target URL must start with http:// or https://")

    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    print(f"=== Target: {url} ===")
    if parsed.scheme == "https":
        print(f"[TLS] {check_tls(hostname, port)}")
    else:
        print("[WARN] Target uses plain HTTP instead of HTTPS.")

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SelfHostedSecurityAuditor/0.1"},
        method="GET",
    )

    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            status = resp.status
            headers = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as err:
        status = err.code
        headers = {k.lower(): v for k, v in err.headers.items()}
    except Exception as exc:
        print(f"[ERROR] Request failed: {exc}")
        return

    print(f"[HTTP] Status: {status}")

    print("\n[Security Headers]")
    for h in RECOMMENDED_HEADERS:
        val = headers.get(h)
        mark = "OK" if val else "MISSING"
        print(f"  - {h}: {mark}" + (f" ({val})" if val else ""))

    print("\n[Version / Banner Disclosure]")
    for h in DISCLOSURE_HEADERS:
        if h in headers:
            print(f"  - {h}: {headers[h]} (consider hiding in reverse proxy)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit self-hosted web/API HTTP headers")
    parser.add_argument("url", help="Self-hosted URL (e.g., https://api.example.local/health)")
    args = parser.parse_args()
    audit_url(args.url)


if __name__ == "__main__":
    main()
