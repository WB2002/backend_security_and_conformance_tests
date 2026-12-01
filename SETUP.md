# Setup

This guide covers:

1. Building and running `conformance-audit` locally  
2. **Mirroring this repository** to a company GitHub remote (copy + `origin` update)  
3. **Wiring the harness into another repo’s** CI/CD pipeline  

---

## Prerequisites

- **Go 1.23+** (CI in this repo uses Go 1.27; `go.mod` declares 1.23)
- **Docker** (recommended for `--mode auto` so Semgrep, Gitleaks, Trivy, k6, etc. run in pinned images)
- Optional: **k6**, **Semgrep**, **Gitleaks**, **Trivy** on the host if you use `--mode local`

---

## Build and run locally

```bash
git clone <this-repo-url>
cd backend_boilerplate_conformance_tests   # or your checkout directory name

go build -o ./bin/conformance-audit ./cmd/conformance-audit

# Static-only self-audit (no running HTTP app)
./bin/conformance-audit --target . --stages supplychain,source-graph --mode local --output reports

# Full audit against another repo (static stages only)
./bin/conformance-audit \
  --target /path/to/your-backend \
  --manifest /path/to/your-backend/boilerplate.manifest.json \
  --stages sast,graph \
  --mode auto \
  --output reports
```

Dynamic stages (`dast`, `pentest`, `load`, or `all`) require a **running base URL**:

```bash
./bin/conformance-audit \
  --target /path/to/your-backend \
  --manifest /path/to/your-backend/boilerplate.manifest.json \
  --url http://127.0.0.1:3000 \
  --stages pentest,load \
  --profile baseline \
  --output reports
```

See [`FEATURES.md`](./FEATURES.md) for stage and capability details.

---

## Copy to company GitHub and point `origin` at it

Use this when you want a **company-owned copy** of the harness while keeping (or dropping) a personal remote.

### Option A — New directory clone (safest; personal repo unchanged)

```bash
# From the directory that contains this project
git clone --origin personal git@github-personal:WB2002/backend_security_and_conformance_tests.git company-conformance-harness
cd company-conformance-harness

# Create the empty repo in your company org first (GitHub UI or gh), then:
git remote add origin git@github-company:<ORG>/<REPO>.git   # your company SSH host alias + path
git remote remove personal   # optional: only if you do not need the personal remote in this clone

git push -u origin main
```

### Option B — Same working copy, add company remote and push

Keeps your existing folder; **do not** replace `origin` until you are sure you no longer need the personal default.

```bash
cd /path/to/backend_boilerplate_conformance_tests

git remote rename origin personal
git remote add origin git@github-company:<ORG>/<REPO>.git
git push -u origin main
```

### Option C — `gh` create and push (HTTPS or SSH)

```bash
gh auth switch --user <company-github-account>
gh repo create <ORG>/backend-security-conformance-tests --private --source=. --remote=company
git push -u company main
```

**Tips**

- Use a dedicated SSH host alias (e.g. `github-company` vs `github-personal`) so personal and company keys do not conflict.
- After mirroring, set the consumer repo’s `CONFORMANCE_REPO` variable to `ORG/REPO` (see CI section below).
- Update `go.mod` `module` path only if your organization requires a different import path; it is not required for CI checkout + `go build`.

---

## Integrate into another repository’s CI/CD

The harness is designed as a **separate repository** that consumer backends check out and build in CI—target apps do **not** need Go or scanner tools in their own `package.json` / runtime image.

### Step 1 — Declare the contract in the target repo

1. Add **`boilerplate.manifest.json`** at the repository root (schema: `schemas/boilerplate-manifest.schema.json` in this repo).
2. Optionally add **`.gitleaks.toml`** and Semgrep paths so test fixtures are allowlisted (see `internal/sast` behavior).
3. Add a runner script, e.g. `scripts/ci/run-conformance-audit.sh`, that:
   - Resolves the `conformance-audit` binary (`CONFORMANCE_AUDIT_BIN`, or build from a checkout of this repo).
   - For **static-only** stages (`sast`, `graph`, `supplychain`), invokes the binary with `--target` and `--manifest` only.
   - For **dynamic** stages, boots the app (or uses an existing deployment URL), passes `--url`, and tears down on exit.

A full NestJS reference implementation is documented in  
`docs/superpowers/plans/2026-11-24-nestjs-ci-conformance-integration.md`.

### Step 2 — GitHub Actions workflow (consumer repo)

Minimal pattern:

```yaml
name: Conformance

on:
  pull_request:
  push:
    branches: [main, master]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  conformance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          repository: ${{ vars.CONFORMANCE_REPO || format('{0}/backend_security_and_conformance_tests', github.repository_owner) }}
          path: .conformance-runner
          token: ${{ secrets.CONFORMANCE_REPO_TOKEN || github.token }}
          persist-credentials: false

      - uses: actions/setup-go@f111f3307d8850f501ac008e886eec1fd1932a34
        with:
          go-version: "1.23"
          cache: false

      - name: Build conformance-audit
        run: |
          cd .conformance-runner
          CGO_ENABLED=0 go build -o bin/conformance-audit ./cmd/conformance-audit

      # --- add your app setup (Node, databases, pnpm install, etc.) ---

      - name: Run conformance gate
        env:
          CONFORMANCE_AUDIT_BIN: ${{ github.workspace }}/.conformance-runner/bin/conformance-audit
        run: |
          ./scripts/ci/run-conformance-audit.sh \
            --stages supplychain,sast,graph,pentest,load \
            --profile baseline \
            --output reports

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@ce28f5bb42b7a9f2c824e633a3f6ee835bab6858 # v3
        with:
          sarif_file: reports/<manifest-name>/results.sarif

      - name: Upload report bundle
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        with:
          name: conformance-report
          path: reports/
```

**Repository configuration**

| Setting | Purpose |
|---------|---------|
| Variable `CONFORMANCE_REPO` | `org/backend_security_and_conformance_tests` (company copy of this harness) |
| Secret `CONFORMANCE_REPO_TOKEN` | PAT or GitHub App token with `contents: read` on the harness repo (only needed if default `GITHUB_TOKEN` cannot read it) |

**Suggested stage split**

| Trigger | Suggested `--stages` |
|---------|----------------------|
| PR / push | `supplychain,sast,graph,pentest,load` with `--profile baseline` |
| Nightly `schedule` | `all` with `--profile soak` |
| Fast pre-commit (optional) | `supplychain,sast,graph` only (no `--url`) |

### Step 3 — GitLab / other CI

The same steps apply generically:

1. Clone this harness (or use a cached artifact built from it).
2. `go build -o bin/conformance-audit ./cmd/conformance-audit`
3. Run the binary with `--target` pointing at `$CI_PROJECT_DIR`.
4. Publish `reports/**` and fail the job on non-zero exit (policy gate).

### Step 4 — Environment variables (dynamic tests)

`internal/config` reads common conformance settings from the environment (e.g. `BASE_URL`, `MOCK_UPSTREAM_PORT`, `ADMIN_EMAIL`, `CONFORMANCE_HARNESS_TOKEN`). See `.env.example` in this repo for names used during pen-test and DAST.

---

## Verify integration

```bash
# In the consumer repo, static smoke test
CONFORMANCE_AUDIT_BIN=/path/to/conformance-audit \
  ./scripts/ci/run-conformance-audit.sh --stages graph --mode local

echo $?   # 0 = policy pass
ls reports/
```

---

## Getting help

- Feature matrix: [`FEATURES.md`](./FEATURES.md)  
- Design spec: `docs/superpowers/specs/2026-11-23-polyglot-security-load-conformance-design.md`