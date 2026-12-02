package continuous_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/continuous"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestRescanCycloneDXSBOM_FlagsKEVAndLicenseOffline(t *testing.T) {
	t.Run("with osv-scanner output flags KEV CVE as critical and extracts denied license", func(t *testing.T) {
		dir := t.TempDir()
		sbomPath := filepath.Join(dir, "sbom.cdx.json")
		sbomJSON := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {
      "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "name": "log4j-core",
      "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "licenses": [{ "license": { "id": "Apache-2.0" } }]
    },
    {
      "bom-ref": "pkg:npm/copyleft-lib@1.0.0",
      "name": "copyleft-lib",
      "version": "1.0.0",
      "purl": "pkg:npm/copyleft-lib@1.0.0",
      "licenses": [{ "license": { "id": "AGPL-3.0-only" } }]
    }
  ],
  "dependencies": []
}`
		if err := os.WriteFile(sbomPath, []byte(sbomJSON), 0o644); err != nil {
			t.Fatalf("write sbom: %v", err)
		}

		mockOSV := func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
			return runner.ToolExecutionResult{
				ExitCode: 1,
				Stdout: `{
  "results": [
    {
      "packages": [
        {
          "package": { "name": "log4j-core", "version": "2.14.1", "ecosystem": "Maven" },
          "vulnerabilities": [
            {
              "id": "GHSA-jfh8-c2jp-5v3q",
              "aliases": ["CVE-2021-44228"],
              "summary": "Apache Log4j2 Remote Code Execution (Log4Shell)",
              "database_specific": { "severity": "HIGH" }
            }
          ]
        }
      ]
    }
  ]
}`,
			}, nil
		}

		g, findings, rawSBOM, err := continuous.RescanCycloneDXSBOM(context.Background(), sbomPath, false, runner.ModeLocal, mockOSV)
		if err != nil {
			t.Fatalf("RescanCycloneDXSBOM failed: %v", err)
		}
		if len(rawSBOM) == 0 || len(g.Nodes) != 2 {
			t.Fatalf("expected 2 SBOM nodes and non-empty raw SBOM, got nodes=%d bytes=%d", len(g.Nodes), len(rawSBOM))
		}
		if !slices.ContainsFunc(findings, func(f types.SecurityFinding) bool {
			return f.Category == types.CategorySCA && f.CVE == "CVE-2021-44228" && f.KEV && f.Severity == types.SeverityCritical
		}) {
			t.Fatalf("expected critical KEV finding for CVE-2021-44228, got %+v", findings)
		}
		if !slices.ContainsFunc(findings, func(f types.SecurityFinding) bool {
			return f.Category == types.CategoryLicense && f.License == "AGPL-3.0-only"
		}) {
			t.Fatalf("expected AGPL-3.0-only license finding, got %+v", findings)
		}
	})

	t.Run("fully offline without osv-scanner degrades cleanly and flags embedded CycloneDX KEV and license", func(t *testing.T) {
		dir := t.TempDir()
		sbomPath := filepath.Join(dir, "sbom-embedded.cdx.json")
		sbomJSON := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {
      "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "name": "log4j-core",
      "version": "2.14.1",
      "licenses": [{ "license": { "id": "AGPL-3.0-only" } }]
    }
  ],
  "dependencies": [],
  "vulnerabilities": [
    {
      "id": "CVE-2021-44228",
      "description": "Log4Shell embedded in SBOM",
      "affects": [{ "ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }]
    }
  ]
}`
		if err := os.WriteFile(sbomPath, []byte(sbomJSON), 0o644); err != nil {
			t.Fatalf("write sbom: %v", err)
		}

		noToolExec := func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
			return runner.ToolExecutionResult{ExitCode: -1}, exec.ErrNotFound
		}

		g, findings, _, err := continuous.RescanCycloneDXSBOM(context.Background(), sbomPath, false, runner.ModeLocal, noToolExec)
		if err != nil {
			t.Fatalf("offline RescanCycloneDXSBOM failed: %v", err)
		}
		if len(g.Nodes) != 1 {
			t.Fatalf("expected 1 SBOM node, got %d", len(g.Nodes))
		}
		if !slices.ContainsFunc(findings, func(f types.SecurityFinding) bool {
			return f.Category == types.CategorySCA && f.CVE == "CVE-2021-44228" && f.KEV && f.Severity == types.SeverityCritical
		}) {
			t.Fatalf("expected embedded KEV finding CVE-2021-44228, got %+v", findings)
		}
		if !slices.ContainsFunc(findings, func(f types.SecurityFinding) bool {
			return f.Category == types.CategoryLicense && f.License == "AGPL-3.0-only"
		}) {
			t.Fatalf("expected AGPL-3.0-only license finding, got %+v", findings)
		}
	})
}
