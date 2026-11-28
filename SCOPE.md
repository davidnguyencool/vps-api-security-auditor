# Authorized Scope & Rules of Engagement

This repository contains defensive security auditing, configuration hardening,
and log triage utilities intended **strictly** for systems, web applications,
APIs, and Virtual Private Servers (VPS) that you personally own, operate, or
have explicit written authorization to test.

- Do **not** run checks or scripts against third-party domains, public APIs,
  or external infrastructure without explicit permission.
- `audit_vps.sh` and `audit_http_api.py` are designed for non-intrusive
  configuration inspection and validation.
- Always back up critical configurations before running `harden_vps.sh`.
