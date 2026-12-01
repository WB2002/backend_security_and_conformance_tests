# OWASP DevSecOps Full-Pipeline Conformance Design Specification

**Date:** 2026-12-01  
**Target Module:** `github.com/pc/backend-boilerplate-conformance-tests` (`conformance-audit`)  
**Languages Audited:** TypeScript/JavaScript, Go, Python, Elixir  

## 1. Objective & Scope

Upgrade `conformance-audit`, its report bundle, and its GitHub Actions / consumer CI workflows to achieve end-to-end coverage across all **13 OWASP DevSecOps Pipeline Guide capabilities** and all **3 maturity tiers** identified in the gap analysis—while preserving the project's strict **zero-CGO, zero-external-Go-dependency (`go 1.23` stdlib only)** architecture.

### Feasibility & Architectural Boundary Across All 13 OWASP Controls

| # | OWASP Capability | Supported in `conformance-audit`? | Implementation Mechanism |
| :- | :--- | :--- | :--- |
| 1 | **Git Credential Leakage (Secret Scanning)** | **Yes (Native + Pinned Tool)** | Gitleaks + Trivy + pure-Go offline provider/AI token detector (`internal/sast/secret_patterns.go`) + full-history CI checkouts (`fetch-depth: 0`). |
| 2 | **SCA (Software Composition Analysis)** | **Yes (Native + Pinned Tools)** | CycloneDX + OSV + Trivy + `govulncheck` + **License compliance** (`CategoryLicense`) + cross-scanner `(CVE, Package)` deduplication + KEV/EPSS/reachability gating. |
| 3 | **SAST** | **Yes (Embedded Semgrep + Polyglot)** | Expanded embedded Semgrep pack (`owasp-web-api-llm.yaml`), `gosec`, `bandit`, `sobelow`, TS boundary checks, and static resource leak analysis. |
| 4 | **IaC Scanning** | **Yes (Standalone `iac` Stage)** | Pure-Go offline analyzer (`internal/iac`) for Dockerfiles, Kubernetes/Helm charts, Compose, and Terraform `.tf` + optional `trivy config`. |
| 5 | **Container Scanning** | **Yes (Standalone `container` Stage)** | Decoupled `--image` / `--container` stage (`internal/container`) auditing image/runtime posture via `docker inspect` + `RunTrivyImageScan`. |
| 6 | **Software Supply-Chain Security** | **Yes (SBOM + SLSA + Signing + CI)** | Persisted `sbom.cdx.json` (with pure-Go lockfile fallback), SLSA v1.0 in-toto provenance (`provenance.intoto.jsonl`), pure-Go Ed25519 DSSE signing/verification + optional Cosign, and GitHub Actions + GitLab CI workflow scanners. |
| 7 | **IAST** | **Yes (OTLP / Webhook Sink Collector)** | Embedded local HTTP collector (`internal/iast`) ingesting OpenTelemetry `/v1/traces` JSON spans and `/__conformance/iast` sink events correlated to `pentest`/`dast` requests. |
| 8 | **API Security** | **Yes (OWASP API Top 10 2023)** | Existing 23 checks + BOPLA `excessive-data-exposure`, API4 pagination/payload limits, API9 static OpenAPI security linter & `ghost-route` drift, and API10 unsafe upstream consumption. |
| 9 | **DAST** | **Yes (Cookie/CSRF + Scoped Nuclei)** | Full session propagation (Bearer + `Cookie` + CSRF header) into Nuclei (scoped `-tags`), OWASP ZAP OpenAPI scan, and stateful Schemathesis (`--stateful=links`). |
| 10 | **CNAPP** | **Yes (Build-to-Runtime Policy Export)** | Synthesizes enforceable Kubernetes `NetworkPolicy`, Kyverno `ClusterPolicy`, and Falco runtime YAML (`cnapp-runtime-policies.yaml`) from manifest + allowed egress hosts, and audits repo K8s policies. *(Live multi-cloud AWS/GCP IAM SaaS polling remains external to offline repo CI).* |
| 11 | **Infrastructure Scanning** | **Yes (`infra` Stage)** | Pure-Go `crypto/tls` protocol/cipher/certificate/SAN scanner + opt-in exposed infrastructure port/banner scanner (`Redis, Mongo, Postgres, Docker TCP, Prometheus, Kubelet`). |
| 12 | **Continuous Scanning** | **Yes (`continuous` Stage + Cron)** | Standalone `--sbom <file>` advisory re-scan against live OSV/KEV/EPSS without rebuilding target apps, waiver-expiration horizon warnings, `.github/workflows/nightly-continuous-security.yml`, and `.github/dependabot.yml`. |
| 13 | **Compliance Check / PaC + AI/LLM Security** | **Yes (`policy/pac`, `compliance`, `ai`)** | Declarative JSON PaC rule engine + optional OPA/Conftest `.rego`, multi-framework compliance matrix (OWASP DevSecOps, API Top 10, Top 10, LLM Top 10, ASVS 4.0, SLSA v1.0), and static+dynamic AI/LLM governance (`CLAUDE.md`/`.mcp.json`/slopsquatting + OWASP LLM Top 10 probes). |

---

## 2. Global Constraints

1. **Pure Go 1.23 Standard Library Only (`CGO_ENABLED=0`):** Zero third-party Go modules may be added to `go.mod`. Cryptography (`crypto/ed25519`, `crypto/sha256`, `crypto/tls`), HTTP, JSON, regex, and AST parsing use stdlib packages exclusively.
2. **Self-Audit & Timeout Hygiene:** Every HTTP client and `net.Dialer` must define an explicit timeout (`<= 5s`) and close response bodies; `conformance-audit` must pass `./bin/conformance-audit --target . --stages supplychain,source-graph,leak-sast,iac,ai --mode local` with zero policy violations.
3. **Target Containment & Size Caps:** Any file read from `--target` must validate symlink containment inside `targetDir` via `filepath.EvalSymlinks` and cap individual file reads at `2 MiB`.
4. **Zero Mandatory Target Dependencies:** Target repositories never need Go or security tools installed in their own runtime dependencies; external tools run via `internal/runner` with `@sha256` pinned images or degrade cleanly to pure-Go offline analyzers in `--mode local`.
5. **Backward Compatibility:** Existing CLI flags, `StrictSecurityPolicy()` defaults for existing fields, `RunAutomatedPenTestSuite`, `RunSASTSuite`, and `RunDASTSuite` signatures remain backward-compatible so all existing tests continue to pass.

---

## 3. Data Model & Manifest Contract Extensions

### 3.1 New Categories & Finding Metadata (`internal/types/types.go`)
- `FindingCategory` additions:
  - `CategoryLicense = "license"`
  - `CategoryProvenance = "provenance"`
  - `CategoryIAST = "iast"`
  - `CategoryInfra = "infra"`
  - `CategoryCNAPP = "cnapp"`
  - `CategoryAISecurity = "ai-security"`
- `SecurityFinding` additions:
  - `License string` (`json:"license,omitempty"`)
  - `OWASP string` (`json:"owasp,omitempty"`)
  - `Compliance []string` (`json:"compliance,omitempty"`)

### 3.2 Manifest Capabilities (`schemas/boilerplate-manifest.schema.json` & `types.go`)
- `LLMCapability` (`capabilities.llm`): `{Enabled bool, Method string, Path string, PromptField string, ResponsePath string}`
- `IASTCapability` (`capabilities.iast`): `{Enabled bool, ListenPort int}` (0 binds an ephemeral local port exported as `OTEL_EXPORTER_OTLP_ENDPOINT` / returned by collector)
- `InfraCapability` (`capabilities.infra`): `{Enabled bool, TLSAddr string, ProbePorts []int}`

### 3.3 Policy-as-Code, Provenance & Compliance Types
- `PolicyRule`: `{ID string, Description string, Category FindingCategory, Severity Severity, CWE string, OWASP string, ReachableOnly bool, KEVOnly bool, MinEPSS float64, License string, Action string}` (`"deny"` or `"warn"`).
- `SecurityPolicy` additions:
  - `DeniedLicenses []string` (default `["AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0"]`)
  - `AllowUnreachableHighSCA bool` (default `false`; when `true`, unreachable `SeverityHigh` SCA findings do not count toward `MaxHighFindings` **unless** `KEV == true`)
  - `MaxMediumIaCFindings int` (default `-1` disabled; `>= 0` enforces cap on Medium IaC findings)
  - `FailOnGhostRoute bool` (default `true`)
  - `RequireProvenanceIfSigned bool` (default `true`)
  - `WaiverExpiryWarningDays int` (default `7`)
  - `Rules []PolicyRule` (`json:"rules,omitempty"`)
- `ControlStatus`: `{Framework string, ControlID string, Title string, Status string, FindingCount int}` (`Status`: `"pass" | "fail" | "not-evaluated"`).
- `ComplianceSummary`: `{OverallPassed bool, Controls []ControlStatus}`.
- `ProvenanceSummary`: `{SBOMPath string, StatementPath string, SignaturePath string, SubjectDigests map[string]string, Signed bool, Verified bool, BuilderID string}`.

---

## 4. Stage & Report Bundle Specification

### 4.1 CLI Stages & Flags (`cmd/conformance-audit/main.go`)
- Supported stages (`--stages`): `supplychain`, `sast`, `leak-sast`, `iac`, `container`, `graph`, `source-graph`, `ai`, `dast`, `pentest`, `iast`, `infra`, `cnapp`, `continuous`, `load`, `all`.
- Default `--stages` (when `--sbom` is empty): `supplychain,sast,iac,container,graph,ai,dast,pentest,infra,cnapp,load` (static-only stages run when `--url` is empty; `container` runs when `--image` or `--container` is provided).
- New CLI flags:
  - `--sbom <path>`: Existing CycloneDX JSON file for standalone `continuous` advisory re-scan.
  - `--sign-key <path>`: Hex/PEM Ed25519 private key file (or `CONFORMANCE_SIGN_PRIVATE_KEY` env) to sign DSSE provenance.
  - `--verify-pub <path>`: Hex/PEM Ed25519 public key file (or `CONFORMANCE_VERIFY_PUBLIC_KEY` env) to verify DSSE provenance.
  - `--tls-addr <host:port>`: Optional explicit TLS endpoint for `infra` TLS scanning when `--url` is HTTP.
  - `--infra-ports <csv>`: Optional comma-separated TCP ports on target host to probe for exposed unauthenticated services.

### 4.2 Report Bundle Outputs (`reports/<targetName>/`)
- `scorecard.json` + `scorecard.sha256`
- `sbom.cdx.json` (persisted CycloneDX 1.5 JSON whenever `graph` or `--sbom` runs)
- `provenance.intoto.jsonl` + optional `provenance.intoto.sig.json` (SLSA v1.0 in-toto statement & Ed25519 DSSE envelope)
- `cnapp-runtime-policies.yaml` (synthesized K8s `NetworkPolicy`, Kyverno `ClusterPolicy`, and Falco rules when `cnapp` stage runs)
- `results.sarif` (enriched with CWE, OWASP, and Compliance rule metadata)
- `dependency-graph.mmd` & `dashboard.html` (including **Compliance & OWASP Posture Matrix**, **Provenance & SBOM**, and **Policy Warnings**)
