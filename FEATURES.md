# Features

`conformance-audit` is a polyglot **backend boilerplate conformance harness**: one static Go binary that runs static analysis, architecture checks, supply-chain scans, dynamic security tests, and load/soak testing against a target repository and (optionally) a running HTTP instance.

## Supported target languages

The harness detects and analyzes boilerplates written in:

| Language | Detection / inputs |
|----------|-------------------|
| TypeScript / JavaScript | `tsconfig.json`, `package.json`, `.ts`/`.tsx`/`.js` sources |
| Go | `go.mod`, `.go` sources |
| Python | `pyproject.toml`, `requirements.txt` |
| Elixir | `mix.exs`, `.ex`/`.exs` sources |

Lockfiles and IaC across ecosystems are scanned where present (`pnpm-lock.yaml`, `package-lock.json`, `yarn.lock`, `go.sum`, `uv.lock`, `poetry.lock`, `requirements.txt`, `mix.lock`, Dockerfiles, etc.).

## Audit stages

Stages are selected with `--stages` (comma-separated). Use `all` to run every stage.

| Stage | What it does | Requires `--target` | Requires `--url` |
|-------|----------------|---------------------|------------------|
| `supplychain` | Git hook posture, lockfile integrity, obfuscation/binary heuristics, Unicode homoglyph checks | Yes | No |
| `sast` | Semgrep (custom rules + taint flows), Gitleaks, Trivy filesystem/IaC | Yes | No |
| `leak-sast` | Standalone Semgrep leak-oriented pass (without full `sast` suite) | Yes | No |
| `graph` / `source-graph` | Polyglot source module graph, layer rules, route findings, SBOM (CycloneDX + OSV/Trivy), package cycles, toxic-cycle overlay | Yes | No* |
| `dast` | OWASP ZAP, Nuclei, Schemathesis (OpenAPI-driven when configured) | Yes** | Yes |
| `pentest` | Manifest-driven black-box checks (JWT/session, HTTP hardening, BOLA/IDOR, RBAC, injection, SSRF canary, WebSockets, race/TOCTOU bursts, DNS rebind probes, etc.) | Yes** | Yes |
| `load` | Grafana k6 (`baseline` / `stress` / `soak`) with optional container/host memory leak sampling | Yes** | Yes |

\* Architecture graph is built from source; SBOM/CVE enrichment uses the target tree.  
\** Manifest defaults are inferred from `boilerplate.manifest.json` when present.

**Default stages** (if you omit `--stages`):  
`supplychain,sast,graph,dast,pentest,load`

### Tool execution

External scanners run in **auto** mode by default (`--mode auto|docker|local`): Docker images are preferred when available, with local-binary fallback (`internal/runner`). Pinned images include Semgrep, Gitleaks, Trivy, cdxgen, OSV-Scanner, ZAP, Nuclei, Schemathesis, and k6 (see design spec under `docs/superpowers/specs/`).

## Manifest-driven capabilities

Target apps declare routes and optional capabilities in root **`boilerplate.manifest.json`** (schema: `schemas/boilerplate-manifest.schema.json`).

| Capability | Enables |
|------------|---------|
| `health` | **Required** — liveness check for bootstrapping and load tests |
| `auth` | Register / login / me / refresh flows for pen-test and k6 scripts |
| `crud` | BOLA/IDOR and collection CRUD probes |
| `rbac` | Privilege-escalation checks against admin routes |
| `ssrfTest` | SSRF canary callback validation |
| `websockets` | Unauthenticated WebSocket handshake checks |
| `rateLimit` | Login burst / rate-limit bypass probes |
| `graphql` | GraphQL surface checks when enabled |
| `upload` | File upload abuse checks |
| `diagnostics` | Runtime stats / pprof / GC hooks for memory soak analysis |
| `architecture` | Layer definitions, forbidden flows, public routes, guard requirements |

If no manifest exists, the CLI synthesizes a minimal manifest (health at `GET /health`) from the target tree.

## Policy gate (CI exit code)

By default **`StrictSecurityPolicy`** is applied (`internal/policy`). The process exits non-zero when any of the following fail, among others:

- Source or package dependency cycles (when enabled)
- Architecture layer violations, unprotected routes, shadow routes
- Critical/High SAST or malware findings above configured limits
- Any pen-test check failure
- Load test SLA failure or memory drift over thresholds on soak/baseline profiles
- Egress monitor violations during dynamic stages

Override with `--policy <path-to-policy.json>` and time-boxed exceptions via `--waivers <path-to-waivers.json>`.

## Report bundle

Outputs under `--output` (default `reports/`), in `reports/<manifest-name>/`:

| Artifact | Purpose |
|----------|---------|
| `scorecard.json` | Machine-readable summary and policy evaluation |
| `results.sarif` | GitHub Advanced Security / Code Scanning upload |
| `dependency-graph.mmd` | Mermaid dependency graph |
| `dashboard.html` | Interactive graph and load/pen-test dashboard |

## This repository’s own CI

`.github/workflows/ci.yml` runs `go vet`, `go test -race`, `govulncheck`, builds `conformance-audit`, and **dogfoods** `--stages supplychain,source-graph` against this repo on every push/PR.

## Related documentation

- Integration walkthrough for consumer repos: [`SETUP.md`](./SETUP.md)
- Full design: `docs/superpowers/specs/2026-11-23-polyglot-security-load-conformance-design.md`
- Example NestJS consumer integration plan: `docs/superpowers/plans/2026-11-24-nestjs-ci-conformance-integration.md`