package graph

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestOSVGHSAWithCVEAliasPopulatesCVEAndReceivesEPSS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cve") != "CVE-2025-29927" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2025-29927","epss":"0.94210"}]}`))
	}))
	defer srv.Close()

	prevURL := epssBaseURL
	epssBaseURL = srv.URL
	t.Cleanup(func() { epssBaseURL = prevURL })

	cdx := []byte(`{
  "components": [
    { "bom-ref": "pkg:npm/next@14.2.0", "name": "next", "version": "14.2.0" }
  ],
  "dependencies": []
}`)
	osv := []byte(`{
  "results": [
    {
      "packages": [
        {
          "package": { "name": "next", "version": "14.2.0", "ecosystem": "npm" },
          "vulnerabilities": [
            {
              "id": "GHSA-f82v-jwr5-mffw",
              "aliases": ["CVE-2025-29927"],
              "summary": "Next.js middleware authorization bypass",
              "database_specific": { "severity": "HIGH" }
            }
          ]
        }
      ]
    }
  ]
}`)

	_, findings, err := ParseCycloneDXSBOMGraph(cdx, osv)
	if err != nil {
		t.Fatalf("ParseCycloneDXSBOMGraph failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].CVE != "CVE-2025-29927" {
		t.Fatalf("expected finding.CVE to prefer CVE alias CVE-2025-29927, got %q", findings[0].CVE)
	}

	enriched := EnrichFindingsWithEPSS(context.Background(), findings, true)
	if len(enriched) != 1 || enriched[0].EPSS < 0.94 || enriched[0].EPSS > 0.95 {
		t.Fatalf("expected EPSS ~0.94210 from alias CVE enrichment, got %+v", enriched)
	}
}

func TestRunSBOMAndOSVScanWithSBOM_FallbackLicenseAndDeduplication(t *testing.T) {
	// Review Focus #2: cdxgen missing in local mode falls back to pure-Go lockfile SBOM synthesis.
	repo := t.TempDir()
	_ = os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "demo"},
			"node_modules/agpl-pkg": {"version": "1.2.0", "license": "AGPL-3.0-only"}
		}
	}`), 0o644)

	noToolExec := func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		return runner.ToolExecutionResult{ExitCode: -1}, exec.ErrNotFound
	}
	g, findings, sbomBytes, err := RunSBOMAndOSVScanWithSBOM(context.Background(), repo, runner.ModeLocal, noToolExec)
	if err != nil {
		t.Fatalf("unexpected error on cdxgen fallback: %v", err)
	}
	if len(sbomBytes) == 0 || len(g.Nodes) == 0 {
		t.Fatalf("expected synthesized CycloneDX SBOM and package node, got bytes=%d nodes=%d", len(sbomBytes), len(g.Nodes))
	}
	if !slices.ContainsFunc(findings, func(f types.SecurityFinding) bool {
		return f.Category == types.CategoryLicense && f.License == "AGPL-3.0-only"
	}) {
		t.Fatalf("expected CategoryLicense finding for AGPL-3.0-only, got %+v", findings)
	}

	// Deduplication across Trivy + OSV + govulncheck preserves Reachable=true, KEV=true, max EPSS.
	tBool, fBool := true, false
	dups := []types.SecurityFinding{
		{ID: "trivy-1", Category: types.CategorySCA, Tool: "trivy", Severity: types.SeverityHigh, CVE: "CVE-2026-1111", PackageName: "pkg/foo", Reachable: &fBool},
		{ID: "osv-1", Category: types.CategorySCA, Tool: "osv-scanner", Severity: types.SeverityCritical, CVE: "CVE-2026-1111", PackageName: "pkg/foo", KEV: true, EPSS: 0.87},
		{ID: "gv-1", Category: types.CategorySCA, Tool: "govulncheck", Severity: types.SeverityHigh, CVE: "CVE-2026-1111", PackageName: "pkg/foo", Reachable: &tBool},
	}
	merged := DeduplicateFindings(dups)
	if len(merged) != 1 || merged[0].Severity != types.SeverityCritical || !merged[0].KEV || merged[0].Reachable == nil || !*merged[0].Reachable || merged[0].EPSS != 0.87 {
		t.Fatalf("unexpected deduplicated finding: %+v", merged)
	}
}

func TestSynthesizeCycloneDXFromLockfiles_PolyglotAndSymlinkContainment(t *testing.T) {
	repo := t.TempDir()
	outside := t.TempDir()

	// Valid lockfiles inside repo
	_ = os.WriteFile(filepath.Join(repo, "go.sum"), []byte("github.com/gin-gonic/gin v1.10.0 h1:abc=\ngithub.com/gin-gonic/gin v1.10.0/go.mod h1:def=\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\npackages:\n  'express@4.19.2':\n    resolution: {integrity: sha512-x}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "uv.lock"), []byte("version = 1\n\n[[package]]\nname = \"fastapi\"\nversion = \"0.115.0\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "mix.lock"), []byte("%{\n  \"jason\": {:hex, :jason, \"1.4.1\", \"abc\", [:mix], [], \"hexpm\", \"def\"},\n}\n"), 0o644)

	// Symlink escaping targetDir must be ignored
	outsideLock := filepath.Join(outside, "package-lock.json")
	_ = os.WriteFile(outsideLock, []byte(`{"lockfileVersion":3,"packages":{"node_modules/escaped-pkg":{"version":"9.9.9","license":"GPL-3.0-only"}}}`), 0o644)
	_ = os.Symlink(outsideLock, filepath.Join(repo, "package-lock.json"))

	sbomBytes, err := SynthesizeCycloneDXFromLockfiles(repo)
	if err != nil {
		t.Fatalf("SynthesizeCycloneDXFromLockfiles failed: %v", err)
	}

	var doc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Purl    string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(sbomBytes, &doc); err != nil {
		t.Fatalf("invalid CycloneDX JSON: %v", err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.5" {
		t.Fatalf("expected CycloneDX 1.5, got %s %s", doc.BOMFormat, doc.SpecVersion)
	}

	got := make(map[string]string)
	for _, c := range doc.Components {
		got[c.Name] = c.Version
	}
	for name, wantVer := range map[string]string{
		"github.com/gin-gonic/gin": "v1.10.0",
		"express":                  "4.19.2",
		"fastapi":                  "0.115.0",
		"jason":                    "1.4.1",
	} {
		if got[name] != wantVer {
			t.Fatalf("expected component %s@%s, got %q (all=%v)", name, wantVer, got[name], got)
		}
	}
	if _, leaked := got["escaped-pkg"]; leaked {
		t.Fatalf("symlink outside targetDir should not be read, got escaped-pkg in %v", got)
	}
}
