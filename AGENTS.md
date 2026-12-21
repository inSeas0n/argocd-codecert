# ArgoCDCodeCert Agent Guidelines

## Scope & Invariants
- Target: `argoproj/argo-cd` tag `v3.6.7` (`803c55c4f03d8800ec228b9c24dd302c23df2ec1`, Apache-2.0), cloned read-only under gitignored `third_party/argo-cd/`.
- Never modify `third_party/argo-cd/` in place; run all targeted white-box parity and CVE-reintroduction checks in disposable `TemporaryDirectory()` copies (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `GOPROXY=off`).
- Keep the Lean 4.37.0 workspace strictly inside `lean/` (`lake_dir = "lean"`, zero repo-root `lean-toolchain`).
- Enforce Pure-`Init` axioms strictly `<= {propext}` (`0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `native_decide`, `0` `grind`).
- Keep `lean/Vendor/ConstellationCoreSingle.lean` v1.1.0 verbatim unmodified (SHA-256 `b0d56d27bb430b7f0c67a993888b2a38a86057e965a201764f13cbce04540623`) and excluded from the project-owned 4-strata Tier-1 TCB denominator (`<= 5.0%`).

## Verification Commands
```bash
# 1. Pure-Init Lean 4.37.0 build, 112-theorem axiom lock, and 2,112 golden vectors
cd lean && lake build
lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean
lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean

# 2. Dual-Layer Pure-Go parity & 12/12 isolated TempDir CVE-reintro
cd .. && CGO_ENABLED=0 GOTOOLCHAIN=local go test -C harness -v .
python -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty

# 3. Dual-TCB audit, offline audit, and Python suite
python -m scripts.trust_audit self-test --pretty
python -m scripts.trust_audit boundary . --pretty
python -m scripts.audit_live_argocd . --pretty
python -m pytest tests/ -v && ruff check scripts/ tests/
```

## Hygiene
- Keep all tracked text files LF-only (`\n`), mark `#!` Python scripts executable (`+x`), and keep `README.md <= 8,192 B` and `llms.txt <= 2,560 B`.
- Never commit workstation paths, temp paths, embargoed identifiers, or unpatched live exploit payloads.
