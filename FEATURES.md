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
| `supplychain` | Git hook posture, lockfile integrity, GitHub/GitLab CI hardening, obfuscation/binary heuristics, Unicode homoglyph checks | Yes | No |
| `sast` | Semgrep (custom OWASP Web/API/LLM rules + taint flows), Gitleaks + pure-Go secret scanner, Trivy filesystem | Yes | No |
| `leak-sast` | Standalone static resource-leak pass (without full `sast` suite) | Yes | No |
| `graph` / `source-graph` | Polyglot source module graph, layer rules, route findings, OpenAPI security linter, CycloneDX SBOM + OSV/KEV/EPSS/license extraction, package cycles, toxic-cycle overlay | Yes | No* |
| `iac` | Dockerfile, Docker Compose, Kubernetes, Helm, and Terraform security posture checks (+ optional Checkov/Trivy) | Yes | No |
| `container` | Container image vulnerability scan (Trivy), runtime `docker inspect` / `docker image inspect` hardening, and optional Sigstore Cosign verification | No | No |
| `ai` | Coding-agent rule/skill prompt-injection & MCP secret scanning, plus OWASP LLM Top 10 source checks | Yes | No |
| `dast` | OWASP ZAP, Nuclei, Schemathesis with authenticated session (Bearer, Cookie, CSRF) propagation | Yes** | Yes |
| `pentest` | Manifest-driven black-box checks (JWT/session, HTTP hardening, BOLA/IDOR, BOPLA, RBAC, injection, SSRF canary, WebSockets, race/TOCTOU bursts, DNS rebind, OWASP LLM probes) | Yes** | Yes |
| `iast` | Local loopback OTLP/HTTP trace & webhook collector flagging runtime tainted SQL, shell exec, path traversal, and SSRF spans | No | Yes |
| `infra` | TLS/SSL version & cipher posture, certificate expiry, and exposed sensitive TCP port probes | No | Yes*** |
| `load` | Grafana k6 (`baseline` / `stress` / `soak`) with optional container/host memory leak sampling | Yes** | Yes |
| `cnapp` | Generates least-privilege Kubernetes `NetworkPolicy` + Pod `securityContext` + `seccomp` bundle and audits existing runtime policies | No | No |
| `continuous` | Offline/online re-scan of an existing CycloneDX `sbom.cdx.json` (`--sbom`) against `osv-scanner --sbom`, CISA KEV, licenses, and optional FIRST EPSS | No | No |

\* Architecture graph is built from source; SBOM/CVE enrichment uses the target tree.  
\** Manifest defaults are inferred from `boilerplate.manifest.json` when present.  
\*** Or `--tls-addr host:port` for direct TLS probing.

**Default stages** (if you omit `--stages`):  
`supplychain,sast,graph,dast,pentest,load`

### Additional CLI flags

- `--sbom <path>` — Existing CycloneDX SBOM JSON file for `continuous` re-scan
- `--sign-key <path>` — Ed25519 private key file (hex or PEM) for signing SLSA v1.0 provenance (`provenance.intoto.sig.json`)
- `--verify-pub <path>` — Ed25519 public key file (hex or PEM) for verifying DSSE provenance signatures (and Cosign key ref)
- `--tls-addr <host:port>` — Override target address for TLS/SSL posture checks in `infra`
- `--infra-ports <csv>` — Extra TCP ports to probe in `infra` (e.g. `5432,6379,9200`)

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