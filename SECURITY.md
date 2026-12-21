# Security Policy — ArgoCDCodeCert

## Reporting a Vulnerability in Upstream Argo CD

This repository (`ArgoCDCodeCert`) is an independent, read-only Pure-`Init` Lean 4.37.0 and Pure-Go formal verification suite targeting `argoproj/argo-cd v3.6.7` (`803c55c4f03d8800ec228b9c24dd302c23df2ec1`). All 12 modeled advisories (`A1–A12`) are **already-patched historical vulnerabilities** in `v3.6.7`.

If you discover a new or unpatched vulnerability in **Argo CD**, report it directly to the Argo Project security team via a private GitHub Security Advisory draft per upstream Argo CD `SECURITY.md` (v1.5):

- **Upstream Draft Advisory URL:** https://github.com/argoproj/argo-cd/security/advisories/new
- **Published Upstream Advisories:** https://github.com/argoproj/argo-cd/security/advisories

## Auto-Embargo & Responsible Disclosure Policy for This Verification Suite

- `scripts/audit_live_argocd.py` performs a bounded, defensive-only offline static audit of the pinned `v3.6.7` source tree (zero exploit, crash, or DoS payloads).
- If any unpatched defect is ever detected in a pinned upstream release, `artifacts/live_audit_report.json` latches `auto_embargo_latched = true`, `scripts/export_hf_bugs.py` emits `0` public export rows, and the repository remains strictly local (`0` remotes, `0` public PRs/issues) until coordinated upstream disclosure concludes.
- For issues strictly inside this verification repository's Lean specs, Go harnesses, or Python scripts, contact Jordan D. Endres (`jdendres93@gmail.com`).

> **Affiliation Disclaimer:** Independent research by Jordan D. Endres (`Independent Researcher`, `Madison, WI`, ORCID `0009-0007-1081-324X`); not affiliated with, endorsed by, or sponsored by Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, the Cloud Native Computing Foundation (CNCF), or the Argo Project.
