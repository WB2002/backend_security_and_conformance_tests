package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/load"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/pentest"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/policy"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/provenance"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestBuildDASTOptions_RequireOpenAPIOnAllStages(t *testing.T) {
	m := types.BoilerplateManifest{
		Name:       "test-api",
		OpenAPIURL: "/openapi.json",
	}

	tests := []struct {
		name               string
		stagesFlag         string
		wantDASTEnabled    bool
		wantRequireOpenAPI bool
	}{
		{
			name:               "explicit dast stage requires OpenAPI",
			stagesFlag:         "supplychain,dast",
			wantDASTEnabled:    true,
			wantRequireOpenAPI: true,
		},
		{
			name:               "all stages keeps fail-closed RequireOpenAPI",
			stagesFlag:         "all",
			wantDASTEnabled:    true,
			wantRequireOpenAPI: true,
		},
		{
			name:               "ALL uppercase trimmed keeps fail-closed RequireOpenAPI",
			stagesFlag:         " ALL ",
			wantDASTEnabled:    true,
			wantRequireOpenAPI: true,
		},
		{
			name:               "sast only disables DAST and RequireOpenAPI",
			stagesFlag:         "sast",
			wantDASTEnabled:    false,
			wantRequireOpenAPI: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stages := parseStages(tc.stagesFlag)
			if got := stageEnabled(stages, "dast"); got != tc.wantDASTEnabled {
				t.Fatalf("stageEnabled(%q, dast) = %v, want %v", tc.stagesFlag, got, tc.wantDASTEnabled)
			}
			opts := buildDASTOptions("http://127.0.0.1:3000", m, "tok-1", stages, runner.ModeLocal)
			if opts.RequireOpenAPI != tc.wantRequireOpenAPI {
				t.Fatalf("RequireOpenAPI for stages %q = %v, want %v", tc.stagesFlag, opts.RequireOpenAPI, tc.wantRequireOpenAPI)
			}
		})
	}
}

func TestResolvePhaseDurations(t *testing.T) {
	w, c := resolvePhaseDurations(load.ProfileBaseline, false, false, 0, 0)
	if w != 5*time.Second || c != 5*time.Second {
		t.Fatalf("baseline defaults = (%v, %v), want (5s, 5s)", w, c)
	}
	w, c = resolvePhaseDurations(load.ProfileStress, false, false, 0, 0)
	if w != 5*time.Second || c != 5*time.Second {
		t.Fatalf("stress defaults = (%v, %v), want (5s, 5s)", w, c)
	}
	w, c = resolvePhaseDurations(load.ProfileSoak, false, false, 0, 0)
	if w != 20*time.Second || c != 30*time.Second {
		t.Fatalf("soak defaults = (%v, %v), want (20s, 30s)", w, c)
	}
	w, c = resolvePhaseDurations(load.ProfileSoak, true, true, 12*time.Second, 18*time.Second)
	if w != 12*time.Second || c != 18*time.Second {
		t.Fatalf("explicit overrides = (%v, %v), want (12s, 18s)", w, c)
	}
}

func TestRunStaticGraphStage_ArchitectureAndLeakSAST(t *testing.T) {
	repo := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("go.mod", "module example.com/cli-wire\n\ngo 1.24\n")
	mustWrite("internal/db/store.go", "package db\n\nimport \"database/sql\"\n\nfunc Insert(d *sql.DB) error { _, err := d.Exec(\"SELECT 1\"); return err }\n")
	mustWrite("internal/controllers/orders.go", "package controllers\n\nimport (\n\t\"net/http\"\n\t\"example.com/cli-wire/internal/db\"\n)\n\nfunc Register(mux *http.ServeMux) {\n\tmux.HandleFunc(\"POST /orders\", func(w http.ResponseWriter, r *http.Request) { _ = db.Insert(nil) })\n}\n")
	mustWrite("internal/leaky/fetch.go", "package leaky\n\nimport \"net/http\"\n\nfunc Ping(u string) error {\n\tresp, err := http.Get(u)\n\tif err != nil { return err }\n\t_ = resp.StatusCode\n\treturn nil\n}\n")

	m := types.BoilerplateManifest{
		Name:     "cli-wire",
		Language: types.LangGo,
		Capabilities: types.ManifestCapabilities{
			Health: types.EndpointSpec{Method: "GET", Path: "/health"},
			Diagnostics: &types.DiagnosticsCapability{
				Enabled:         true,
				PprofBaseURL:    "/debug/pprof",
				RuntimeStatsURL: "/debug/stats",
				GCTriggerURL:    "/debug/gc",
			},
		},
		Architecture: &types.ArchitectureRules{
			Layers: []types.LayerDefinition{
				{Name: "controller", PathPrefixes: []string{"internal/controllers/"}},
				{Name: "db", PathPrefixes: []string{"internal/db/"}},
			},
			ForbiddenFlows: []types.LayerFlowRule{
				{From: "controller", To: "db", Reason: "controllers must not import db directly"},
			},
			RequireAuthOnNonPublic: true,
		},
	}

	resolvedDiag := resolveDiagnosticsCapability("http://127.0.0.1:8080", m.Capabilities.Diagnostics)
	if resolvedDiag == nil || resolvedDiag.PprofBaseURL != "http://127.0.0.1:8080/debug/pprof" || resolvedDiag.GCTriggerURL != "http://127.0.0.1:8080/debug/gc" {
		t.Fatalf("unexpected resolved diagnostics config: %+v", resolvedDiag)
	}

	if !shouldMonitorEgress([]string{"pentest"}, 123, "") {
		t.Fatalf("expected egress monitor enabled during pentest with pid")
	}
	if !shouldMonitorEgress([]string{"abuse"}, 123, "") {
		t.Fatalf("expected egress monitor enabled during abuse with pid")
	}
	if !shouldMonitorEgress([]string{"load"}, 0, "app-ctr") {
		t.Fatalf("expected egress monitor enabled during load with container")
	}
	if shouldMonitorEgress([]string{"supplychain", "leak-sast"}, 123, "") {
		t.Fatalf("did not expect egress monitor enabled for static-only stages")
	}

	card := types.ConformanceScorecard{TargetName: m.Name, Language: m.Language}
	var stageErrs []string
	runGraphAndArchitectureStage(context.Background(), repo, m, "", parseStages("source-graph,leak-sast"), runner.ModeLocal, false, &card, &stageErrs)

	if len(stageErrs) != 0 {
		t.Fatalf("unexpected stage errors: %v", stageErrs)
	}
	if len(card.SourceGraph.LayerViolations) == 0 {
		t.Fatalf("expected LayerViolations from AnalyzeArchitectureAndRouteFlows, got none")
	}
	if len(card.SourceGraph.RouteFindings) == 0 {
		t.Fatalf("expected RouteFindings from AnalyzeArchitectureAndRouteFlows, got none")
	}
	if !slices.ContainsFunc(card.Findings, func(f types.SecurityFinding) bool { return f.ID == "leak-go-unclosed-resp-body" }) {
		t.Fatalf("expected leak-sast finding leak-go-unclosed-resp-body in %+v", card.Findings)
	}
}

func TestLoadOpenAPIDoc_ContainmentAndSizeLimit(t *testing.T) {
	parentDir := t.TempDir()
	targetDir := filepath.Join(parentDir, "repo")
	if err := os.MkdirAll(filepath.Join(targetDir, "specs"), 0o755); err != nil {
		t.Fatal(err)
	}

	outsideFile := filepath.Join(parentDir, "outside.json")
	if err := os.WriteFile(outsideFile, []byte(`{"secret":"outside-leak"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	validSpec := filepath.Join(targetDir, "specs", "openapi.json")
	wantSpec := `{"openapi":"3.0.0","paths":{"/health":{}}}`
	if err := os.WriteFile(validSpec, []byte(wantSpec), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Valid regular file inside targetDir loads cleanly.
	for _, specPath := range []string{"/specs/openapi.json", "specs/openapi.json"} {
		got := loadOpenAPIDoc(context.Background(), targetDir, "", specPath)
		if string(got) != wantSpec {
			t.Fatalf("loadOpenAPIDoc(%q) = %q, want %q", specPath, string(got), wantSpec)
		}
	}

	// 2. Traversal paths must not read outside targetDir.
	for _, escapePath := range []string{"/../../../etc/passwd", "../outside.json", "/../outside.json", "specs/../../outside.json"} {
		if got := loadOpenAPIDoc(context.Background(), targetDir, "", escapePath); len(got) != 0 {
			t.Fatalf("expected traversal path %q to be rejected, got %q", escapePath, string(got))
		}
	}

	// 3. Symlink inside targetDir escaping to outsideFile must be rejected.
	escapeLink := filepath.Join(targetDir, "escape-link.json")
	if err := os.Symlink(outsideFile, escapeLink); err != nil {
		t.Skipf("symlink not supported in test environment: %v", err)
	}
	if got := loadOpenAPIDoc(context.Background(), targetDir, "", "escape-link.json"); len(got) != 0 {
		t.Fatalf("expected escaping symlink to be rejected, got %q", string(got))
	}

	// Standard fallback candidate symlink escaping targetDir must also be rejected.
	fallbackLink := filepath.Join(targetDir, "openapi.json")
	if err := os.Symlink(outsideFile, fallbackLink); err != nil {
		t.Skipf("symlink not supported in test environment: %v", err)
	}
	if got := loadOpenAPIDoc(context.Background(), targetDir, "", ""); len(got) != 0 {
		t.Fatalf("expected escaping fallback symlink openapi.json to be rejected, got %q", string(got))
	}
	_ = os.Remove(fallbackLink)

	// 4. Oversized regular file inside targetDir is bounded to 2 MiB.
	hugeFile := filepath.Join(targetDir, "specs", "huge.json")
	hugeData := make([]byte, 2*1024*1024+4096)
	for i := range hugeData {
		hugeData[i] = 'a'
	}
	if err := os.WriteFile(hugeFile, hugeData, 0o644); err != nil {
		t.Fatal(err)
	}
	gotHuge := loadOpenAPIDoc(context.Background(), targetDir, "", "/specs/huge.json")
	if len(gotHuge) != 2*1024*1024 {
		t.Fatalf("expected oversized local OpenAPI read bounded to %d bytes, got %d", 2*1024*1024, len(gotHuge))
	}
}

func TestRunAllStaticOWASPStages_ProducesComplianceSBOMCNAPPAndSignedProvenance(t *testing.T) {
	repo := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("go.mod", "module example.com/static-owasp\n\ngo 1.23\n\nrequire github.com/example/clean v1.0.0\n")
	mustWrite("go.sum", "github.com/example/clean v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n")
	mustWrite("cmd/api/main.go", "package main\n\nfunc main() {}\n")
	mustWrite("Dockerfile", "FROM gcr.io/distroless/static-debian12:nonroot@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nUSER 65532:65532\nCOPY app /app\nENTRYPOINT [\"/app\"]\n")

	privHex, pubHex, err := provenance.GenerateEd25519KeypairHex()
	if err != nil {
		t.Fatalf("GenerateEd25519KeypairHex: %v", err)
	}
	keyDir := t.TempDir()
	privPath := filepath.Join(keyDir, "sign.key")
	pubPath := filepath.Join(keyDir, "verify.pub")
	if err := os.WriteFile(privPath, []byte(privHex), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte(pubHex), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	m := types.BoilerplateManifest{
		Name:     "static-owasp",
		Language: types.LangGo,
		Capabilities: types.ManifestCapabilities{
			Health: types.EndpointSpec{Method: "GET", Path: "/health"},
		},
	}

	card, polRes, paths, err := runAuditPipeline(context.Background(), auditRunOptions{
		TargetDir:     repo,
		Manifest:      m,
		Stages:        parseStages("supplychain,source-graph,leak-sast,iac,ai,cnapp"),
		Mode:          runner.ModeLocal,
		OutputDir:     outDir,
		Policy:        policy.StrictSecurityPolicy(),
		SignKeyPath:   privPath,
		VerifyPubPath: pubPath,
	})
	if err != nil {
		t.Fatalf("runAuditPipeline failed: %v", err)
	}
	if !polRes.Passed {
		t.Fatalf("expected hardened static OWASP pipeline to pass, got violations=%v", polRes.Violations)
	}
	if card.Compliance == nil || len(card.Compliance.Controls) == 0 {
		t.Fatalf("expected compliance summary populated on scorecard, got %+v", card.Compliance)
	}
	if card.Provenance == nil || !card.Provenance.Signed || !card.Provenance.Verified {
		t.Fatalf("expected signed & verified provenance summary, got %+v", card.Provenance)
	}

	for _, p := range []string{
		paths.ScorecardPath,
		paths.ChecksumPath,
		paths.SARIFPath,
		paths.MermaidPath,
		paths.HTMLPath,
		paths.SBOMPath,
		paths.CNAPPPath,
		paths.ProvenancePath,
		paths.SignaturePath,
	} {
		data, readErr := os.ReadFile(p)
		if readErr != nil || len(data) == 0 {
			t.Fatalf("expected non-empty bundle artifact %q (err=%v)", p, readErr)
		}
	}

	sigBytes, err := os.ReadFile(paths.SignaturePath)
	if err != nil {
		t.Fatalf("read signature: %v", err)
	}
	verifiedStmt, err := provenance.VerifyDSSE(sigBytes, []byte(pubHex))
	if err != nil {
		t.Fatalf("VerifyDSSE on written signature failed: %v", err)
	}

	// Verify provenance.intoto.jsonl attests the EXACT on-disk scorecard.json (and bundle artifacts) byte-for-byte.
	provBytes, err := os.ReadFile(paths.ProvenancePath)
	if err != nil {
		t.Fatalf("read provenance: %v", err)
	}
	if string(verifiedStmt) != string(provBytes) {
		t.Fatalf("DSSE verified payload does not match on-disk provenance.intoto.jsonl")
	}
	var stmt struct {
		Subject []struct {
			Name   string            `json:"name"`
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if err := json.Unmarshal(provBytes, &stmt); err != nil {
		t.Fatalf("unmarshal provenance statement: %v", err)
	}
	subjByName := make(map[string]string, len(stmt.Subject))
	for _, s := range stmt.Subject {
		subjByName[s.Name] = s.Digest["sha256"]
	}
	for name, diskPath := range map[string]string{
		"scorecard.json":              paths.ScorecardPath,
		"results.sarif":               paths.SARIFPath,
		"sbom.cdx.json":               paths.SBOMPath,
		"cnapp-runtime-policies.yaml": paths.CNAPPPath,
	} {
		diskBytes, rErr := os.ReadFile(diskPath)
		if rErr != nil {
			t.Fatalf("read on-disk %s: %v", name, rErr)
		}
		sum := sha256.Sum256(diskBytes)
		wantHex := hex.EncodeToString(sum[:])
		if gotHex := subjByName[name]; gotHex != wantHex {
			t.Fatalf("provenance digest mismatch for %s: got %q, want on-disk sha256 %q", name, gotHex, wantHex)
		}
	}

	ports := parseExtraPorts("8080, 9090, bad, -1, 70000, 22")
	if !slices.Equal(ports, []int{8080, 9090, 22}) {
		t.Fatalf("parseExtraPorts unexpected: %v", ports)
	}
}

func TestRunAuditPipeline_WaiversProvenanceAndComplianceStageOrdering(t *testing.T) {
	controlStatus := func(card types.ConformanceScorecard, fw, id string) string {
		if card.Compliance == nil {
			return ""
		}
		for _, c := range card.Compliance.Controls {
			if c.Framework == fw && c.ControlID == id {
				return c.Status
			}
		}
		return ""
	}

	repo := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Intentional IaC finding (root USER / floating tag) that we will waive.
	mustWrite("go.mod", "module example.com/waiver-compliance\n\ngo 1.23\n")
	mustWrite("Dockerfile", "FROM alpine:latest\nUSER root\nCOPY app /app\nENTRYPOINT [\"/app\"]\n")

	m := types.BoilerplateManifest{
		Name:     "waiver-compliance",
		Language: types.LangGo,
		Capabilities: types.ManifestCapabilities{
			Health: types.EndpointSpec{Method: "GET", Path: "/health"},
		},
	}

	// 1. First run without waivers to collect the exact IaC finding IDs.
	unwaivedCard, _, _, err := runAuditPipeline(context.Background(), auditRunOptions{
		TargetDir: repo,
		Manifest:  m,
		Stages:    parseStages("supplychain,ai,iac"),
		Mode:      runner.ModeLocal,
		OutputDir: t.TempDir(),
		Policy:    policy.StrictSecurityPolicy(),
	})
	if err != nil {
		t.Fatalf("unwaived runAuditPipeline failed: %v", err)
	}
	if len(unwaivedCard.Findings) == 0 {
		t.Fatalf("expected at least one IaC finding on unhardened Dockerfile")
	}
	if got := controlStatus(unwaivedCard, "OWASP-DevSecOps", "DSO-05"); got != "fail" {
		t.Fatalf("expected DSO-05=fail before waivers, got %q", got)
	}

	// 2. Waive all findings and re-run with stages="supplychain,ai,iac".
	waivers := types.WaiverFile{}
	future := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	for _, f := range unwaivedCard.Findings {
		waivers.Waivers = append(waivers.Waivers, types.SecurityWaiver{
			FindingID:     f.ID,
			Justification: "accepted temporary risk for test",
			ApprovedBy:    "sec-lead@example.com",
			ExpiresAt:     future,
		})
	}

	waivedCard, waivedPol, _, err := runAuditPipeline(context.Background(), auditRunOptions{
		TargetDir:  repo,
		Manifest:   m,
		Stages:     parseStages("supplychain,ai,iac"),
		Mode:       runner.ModeLocal,
		OutputDir:  t.TempDir(),
		Policy:     policy.StrictSecurityPolicy(),
		Waivers:    waivers,
		HasWaivers: true,
	})
	if err != nil {
		t.Fatalf("waived runAuditPipeline failed: %v", err)
	}
	if !waivedPol.Passed {
		t.Fatalf("expected waived run to pass policy, got violations=%v", waivedPol.Violations)
	}
	if got := controlStatus(waivedCard, "OWASP-DevSecOps", "DSO-05"); got != "pass" {
		t.Fatalf("expected waived IaC finding not to fail DSO-05, got %q", got)
	}
	if got := controlStatus(waivedCard, "OWASP-DevSecOps", "DSO-12"); got != "pass" {
		t.Fatalf("expected CLI stage 'supplychain' to mark DSO-12=pass, got %q", got)
	}
	if got := controlStatus(waivedCard, "OWASP-DevSecOps", "DSO-13"); got != "pass" {
		t.Fatalf("expected CLI stage 'ai' to mark DSO-13=pass, got %q", got)
	}

	// 3. Mismatched signing/verification keys must fail DSO-12, A08:2021, and SLSA-BUILD-L2.
	privHex1, _, err := provenance.GenerateEd25519KeypairHex()
	if err != nil {
		t.Fatal(err)
	}
	_, pubHex2, err := provenance.GenerateEd25519KeypairHex()
	if err != nil {
		t.Fatal(err)
	}
	keyDir := t.TempDir()
	privPath := filepath.Join(keyDir, "sign1.key")
	wrongPubPath := filepath.Join(keyDir, "verify2.pub")
	if err := os.WriteFile(privPath, []byte(privHex1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wrongPubPath, []byte(pubHex2), 0o644); err != nil {
		t.Fatal(err)
	}

	badProvCard, badProvPol, _, err := runAuditPipeline(context.Background(), auditRunOptions{
		TargetDir:     repo,
		Manifest:      m,
		Stages:        parseStages("supplychain,ai,iac"),
		Mode:          runner.ModeLocal,
		OutputDir:     t.TempDir(),
		Policy:        policy.StrictSecurityPolicy(),
		Waivers:       waivers,
		HasWaivers:    true,
		SignKeyPath:   privPath,
		VerifyPubPath: wrongPubPath,
	})
	if err != nil {
		t.Fatalf("bad provenance runAuditPipeline failed: %v", err)
	}
	if badProvPol.Passed {
		t.Fatalf("expected mismatched provenance verification to fail policy")
	}
	for _, tc := range []struct{ fw, id string }{
		{"OWASP-DevSecOps", "DSO-12"},
		{"OWASP-Top10-2021", "A08:2021"},
		{"SLSA-1.0", "SLSA-BUILD-L2"},
	} {
		if got := controlStatus(badProvCard, tc.fw, tc.id); got != "fail" {
			t.Errorf("expected unverified signed provenance to fail %s:%s, got %q", tc.fw, tc.id, got)
		}
	}
}

func TestBuildCoverageSummary_StaticVsDynamicAndUnverifiedOps(t *testing.T) {
	inv := types.APIInventory{
		OpenAPILoaded: true,
		OpenAPISource: "openapi.json",
		Operations: []types.APIOperation{
			{Method: "GET", PathTemplate: "/health", Public: true, Sources: []string{"openapi", "manifest"}},
			{Method: "POST", PathTemplate: "/auth/login", Public: true, Sources: []string{"openapi", "manifest"}},
			{Method: "GET", PathTemplate: "/auth/me", Public: false, Sources: []string{"openapi", "manifest"}},
			{Method: "GET", PathTemplate: "/v1/orders", Public: false, Sources: []string{"openapi"}},
			{Method: "DELETE", PathTemplate: "/v1/alpha/{}", Public: false, Sources: []string{"openapi"}},
			{Method: "POST", PathTemplate: "/v1/zeta", Public: false, Sources: []string{"openapi"}},
		},
	}

	// 1. Static-only run: DynamicStagesRun == false passes StrictSecurityPolicy even with 0% verified ops and undeclared skips.
	staticPT := pentest.PenTestSuiteOutcome{
		Results: []types.PenTestCheckResult{
			{ID: "graphql-introspection-batch-depth", Name: "GraphQL", Status: "skipped", Severity: types.SeverityMedium, Details: "GraphQL disabled", DeclaredCapability: false},
		},
	}
	staticCov := buildCoverageSummary(inv, nil, staticPT, false)
	if staticCov == nil {
		t.Fatalf("expected non-nil static CoverageSummary")
	}
	if staticCov.DynamicStagesRun {
		t.Fatalf("expected DynamicStagesRun=false on static-only run")
	}
	if staticCov.InventoriedOperations != 6 || staticCov.NonPublicOperations != 4 {
		t.Fatalf("unexpected static inventory counts: %+v", staticCov)
	}
	if staticCov.VerifiedOperations != 0 || staticCov.OperationCoverage != 0 {
		t.Fatalf("expected 0 verified operations in static-only run, got %+v", staticCov)
	}
	if staticCov.PenTestSkipped != 1 || len(staticCov.SkippedChecks) != 1 || staticCov.SkippedChecks[0].DeclaredCapability {
		t.Fatalf("unexpected static skipped check summary: %+v", staticCov)
	}
	staticCard := types.ConformanceScorecard{
		TargetName:     "static-target",
		Language:       types.LangGo,
		PenTestResults: staticPT.Results,
		Coverage:       staticCov,
	}
	if res := policy.EvaluateSecurityPolicy(staticCard, policy.StrictSecurityPolicy()); !res.Passed {
		t.Fatalf("expected static-only coverage under StrictSecurityPolicy to pass, got %v", res.Violations)
	}

	// 2. Dynamic run: union of DAST + PenTest verified ops, sorted UnverifiedOperations, PenTest counts, and SkippedChecks.
	dastTested := []string{"GET /health", "POST /auth/login", "GET /auth/me", "GET /health"}
	dynamicPT := pentest.PenTestSuiteOutcome{
		Results: []types.PenTestCheckResult{
			{ID: "jwt-alg-none", Name: "JWT alg:none", Status: "passed", Severity: types.SeverityCritical},
			{ID: "bola-cross-user-access", Name: "BOLA", Status: "failed", Severity: types.SeverityCritical, Details: "BOLA violated"},
			{ID: "auth-refresh-token-replay", Name: "Refresh Replay", Status: "skipped", Severity: types.SeverityHigh, Details: "404 on refresh", DeclaredCapability: true},
			{ID: "graphql-introspection-batch-depth", Name: "GraphQL", Status: "skipped", Severity: types.SeverityMedium, Details: "Not configured", DeclaredCapability: false},
		},
		VerifiedOperationIDs: []string{"GET /auth/me", "GET /v1/orders"},
		BFLATestedCount:      2,
	}
	dynCov := buildCoverageSummary(inv, dastTested, dynamicPT, true)
	if !dynCov.DynamicStagesRun {
		t.Fatalf("expected DynamicStagesRun=true")
	}
	if dynCov.InventoriedOperations != 6 || dynCov.NonPublicOperations != 4 || dynCov.VerifiedOperations != 4 {
		t.Fatalf("unexpected dynamic operation counts: %+v", dynCov)
	}
	if dynCov.DASTTestedOperations != 3 || dynCov.BFLATestedOperations != 2 {
		t.Fatalf("expected DASTTestedOperations=3 and BFLATestedOperations=2, got %+v", dynCov)
	}
	wantCov := 4.0 / 6.0
	if math.Abs(dynCov.OperationCoverage-wantCov) > 1e-9 {
		t.Fatalf("OperationCoverage = %v, want %v", dynCov.OperationCoverage, wantCov)
	}
	wantUnverified := []string{"DELETE /v1/alpha/{}", "POST /v1/zeta"}
	if !slices.Equal(dynCov.UnverifiedOperations, wantUnverified) {
		t.Fatalf("UnverifiedOperations = %v, want %v", dynCov.UnverifiedOperations, wantUnverified)
	}
	if dynCov.PenTestPassed != 1 || dynCov.PenTestFailed != 1 || dynCov.PenTestSkipped != 2 {
		t.Fatalf("unexpected pen-test tally: %+v", dynCov)
	}
	if len(dynCov.SkippedChecks) != 2 || dynCov.SkippedChecks[0].ID != "auth-refresh-token-replay" || !dynCov.SkippedChecks[0].DeclaredCapability || dynCov.SkippedChecks[0].Reason != "404 on refresh" {
		t.Fatalf("unexpected SkippedChecks: %+v", dynCov.SkippedChecks)
	}
}

func TestAcquireDASTBearerToken_FailsClosedWhenAuthConfigured(t *testing.T) {
	noAuth := types.BoilerplateManifest{
		Name: "no-auth",
		Capabilities: types.ManifestCapabilities{
			Health: types.EndpointSpec{Method: "GET", Path: "/health"},
		},
	}
	var stageErrors []string
	if tok := acquireDASTBearerToken("http://127.0.0.1:1", noAuth, &stageErrors); tok != "" || len(stageErrors) != 0 {
		t.Fatalf("expected empty token and 0 stage errors when auth not configured, got tok=%q errs=%v", tok, stageErrors)
	}

	brokenAuthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer brokenAuthSrv.Close()

	withAuth := types.BoilerplateManifest{
		Name: "with-auth",
		Capabilities: types.ManifestCapabilities{
			Health: types.EndpointSpec{Method: "GET", Path: "/health"},
			Auth: &types.AuthCapabilities{
				Register: types.EndpointSpec{Method: "POST", Path: "/auth/register"},
				Login:    types.EndpointSpec{Method: "POST", Path: "/auth/login", TokenPath: "accessToken"},
				Me:       types.EndpointSpec{Method: "GET", Path: "/auth/me"},
			},
		},
	}

	stageErrors = nil
	tok := acquireDASTBearerToken(brokenAuthSrv.URL, withAuth, &stageErrors)
	if tok != "" {
		t.Fatalf("expected empty token from broken server, got %q", tok)
	}
	if len(stageErrors) != 1 || !strings.Contains(stageErrors[0], "DAST stage authentication setup error:") {
		t.Fatalf("expected fail-closed DAST auth stageError, got %v", stageErrors)
	}

	okAuthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/register":
			w.WriteHeader(http.StatusCreated)
		case "/auth/login":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"accessToken":"dast-jwt-ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer okAuthSrv.Close()

	stageErrors = nil
	tok = acquireDASTBearerToken(okAuthSrv.URL, withAuth, &stageErrors)
	if tok != "dast-jwt-ok" || len(stageErrors) != 0 {
		t.Fatalf("expected dast-jwt-ok and 0 stage errors, got tok=%q errs=%v", tok, stageErrors)
	}
}

func TestLoadAndValidateOpenAPISpec_ConfiguredMissingDASTVsStatic(t *testing.T) {
	targetDir := t.TempDir()

	// 1. DAST-enabled run with configured missing OpenAPI records a stageError and clears dastOpts.OpenAPIURL.
	srv404 := httptest.NewServer(http.NotFoundHandler())
	defer srv404.Close()

	mHTTP := types.BoilerplateManifest{
		Name:       "dast-missing-openapi",
		Language:   types.LangGo,
		OpenAPIURL: "/missing-openapi.json",
	}
	var dastStageErrs []string
	doc, src, cfgMissing, err := loadAndValidateOpenAPISpec(context.Background(), targetDir, srv404.URL, mHTTP, parseStages("dast"), &dastStageErrs)
	if len(doc) != 0 || !cfgMissing || err == nil {
		t.Fatalf("expected missing configured OpenAPI on 404 server, got len=%d src=%q cfgMissing=%v err=%v", len(doc), src, cfgMissing, err)
	}
	if len(dastStageErrs) != 1 || !strings.Contains(dastStageErrs[0], "/missing-openapi.json") {
		t.Fatalf("expected stageErrors entry for configured missing OpenAPI on dast run, got %v", dastStageErrs)
	}
	dastOpts := configureDASTOptions(srv404.URL, mHTTP, "", parseStages("dast"), runner.ModeLocal, targetDir, doc, src, cfgMissing)
	if dastOpts.OpenAPIURL != "" {
		t.Fatalf("expected dastOpts.OpenAPIURL cleared when doc==nil && configuredMissing, got %q", dastOpts.OpenAPIURL)
	}

	// 2. Static-only run with HTTP-only m.OpenAPIURL and no server running does NOT false-error.
	for _, httpRoute := range []string{"/openapi.json", "http://127.0.0.1:1/openapi.json"} {
		mStatic := types.BoilerplateManifest{
			Name:       "static-http-route",
			Language:   types.LangGo,
			OpenAPIURL: httpRoute,
		}
		var staticStageErrs []string
		_, _, _, _ = loadAndValidateOpenAPISpec(context.Background(), targetDir, "", mStatic, parseStages("supplychain,source-graph,leak-sast"), &staticStageErrs)
		if len(staticStageErrs) != 0 {
			t.Fatalf("expected no false stageErrors on static-only run with OpenAPIURL=%q, got %v", httpRoute, staticStageErrs)
		}
	}

	// 3. Containment/traversal rejection records stageErrors even on static-only runs and clears dastOpts.OpenAPIURL.
	mEscape := types.BoilerplateManifest{
		Name:       "traversal-openapi",
		Language:   types.LangGo,
		OpenAPIURL: "../outside.json",
	}
	var escapeErrs []string
	escDoc, escSrc, escMissing, escErr := loadAndValidateOpenAPISpec(context.Background(), targetDir, "", mEscape, parseStages("source-graph"), &escapeErrs)
	if len(escDoc) != 0 || !escMissing || escErr == nil {
		t.Fatalf("expected traversal rejection, got len=%d missing=%v err=%v", len(escDoc), escMissing, escErr)
	}
	if len(escapeErrs) != 1 {
		t.Fatalf("expected 1 stageError for containment rejection on static run, got %v", escapeErrs)
	}
	escDASTOpts := configureDASTOptions(srv404.URL, mEscape, "", parseStages("dast"), runner.ModeLocal, targetDir, escDoc, escSrc, escMissing)
	if escDASTOpts.OpenAPIURL != "" {
		t.Fatalf("expected dastOpts.OpenAPIURL cleared on containment rejection, got %q", escDASTOpts.OpenAPIURL)
	}
}
