package report_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/policy"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/report"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestReportBundleGeneration(t *testing.T) {
	card := types.ConformanceScorecard{
		TargetName: "elixir-boilerplate",
		Language:   types.LangElixir,
		Timestamp:  "2026-11-23T23:00:00Z",
		Findings: []types.SecurityFinding{
			{
				ID:          "semgrep-1",
				Category:    types.CategorySAST,
				Tool:        "semgrep",
				Severity:    types.SeverityHigh,
				Title:       `Unsafe Atom Conversion <script>alert("xss")</script>`,
				Description: "String.to_atom on user input",
				FilePath:    "lib/app/auth.ex",
				Line:        33,
				CWE:         "CWE-400",
			},
		},
		SourceGraph: types.DependencyGraph{
			Nodes: []types.GraphNode{
				{ID: "lib/app/auth.ex", Label: "lib/app/auth.ex", Type: "module", Sinks: []string{"auth"}},
				{ID: "lib/app/users.ex", Label: "lib/app/users.ex [evil](x)", Type: "module", Sinks: []string{"db"}},
			},
			Edges: []types.GraphEdge{
				{From: "lib/app/auth.ex", To: "lib/app/users.ex", Kind: "import"},
				{From: "lib/app/users.ex", To: "lib/app/auth.ex", Kind: "import"},
			},
			Cycles: []types.CycleFinding{
				{
					ID:              "cycle-1",
					GraphType:       "source",
					Nodes:           []string{"lib/app/auth.ex", "lib/app/users.ex", "lib/app/auth.ex"},
					IsToxic:         true,
					Severity:        types.SeverityCritical,
					Reasons:         []string{"Contains SAST high finding"},
					RelatedFindings: []string{"semgrep-1"},
				},
			},
		},
	}

	mmd := report.GenerateMermaidDependencyGraph(card)
	if !strings.Contains(mmd, "flowchart LR") || !strings.Contains(mmd, "toxicCycle") {
		t.Fatalf("unexpected mermaid output:\n%s", mmd)
	}
	if strings.Contains(mmd, "[evil](x)") {
		t.Fatalf("expected Mermaid label injection `[evil](x)` to be escaped, got:\n%s", mmd)
	}

	sarifBytes, err := report.GenerateSARIFReport(card)
	if err != nil {
		t.Fatalf("sarif error: %v", err)
	}
	var sarifDoc map[string]any
	if err := json.Unmarshal(sarifBytes, &sarifDoc); err != nil || sarifDoc["version"] != "2.1.0" {
		t.Fatalf("invalid sarif 2.1.0 doc: %v", err)
	}

	tmpDir, err := os.MkdirTemp("", "conformance-reports-*")
	if err != nil {
		t.Fatalf("mkdtemp failed: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	polRes := policy.EvaluateSecurityPolicy(card, policy.StrictSecurityPolicy())
	paths, err := report.WriteReportBundle(tmpDir, card, polRes)
	if err != nil {
		t.Fatalf("WriteReportBundle failed: %v", err)
	}

	htmlBytes, err := os.ReadFile(paths.HTMLPath)
	if err != nil {
		t.Fatalf("failed to read html dashboard: %v", err)
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "elixir-boilerplate") || !strings.Contains(htmlStr, "Toxic Cycle") {
		t.Fatalf("expected target name and Toxic Cycle badge in HTML")
	}
	if strings.Contains(htmlStr, `<script>alert("xss")</script>`) || !strings.Contains(htmlStr, "&lt;script&gt;") {
		t.Fatalf("expected HTML escaping of finding title in dashboard.html")
	}
	if !strings.Contains(htmlStr, "cytoscape") {
		t.Fatalf("expected interactive Cytoscape graph viewer in dashboard.html")
	}
	if !strings.Contains(htmlStr, "Content-Security-Policy") {
		t.Fatalf("expected Content-Security-Policy meta tag in dashboard.html")
	}
	const expectedSRI = "sha384-J7Q85oZE4GJ/e7+n2aOQsLXfDwwfnA8S2nZAL5BpFsfpCF84zQD7LroZ/dMnLgex"
	if !strings.Contains(htmlStr, expectedSRI) || !strings.Contains(htmlStr, `crossorigin="anonymous"`) {
		t.Fatalf("expected Cytoscape SRI integrity %q and crossorigin=\"anonymous\" in dashboard.html", expectedSRI)
	}

	if paths.ChecksumPath == "" {
		t.Fatalf("expected ChecksumPath to be populated")
	}
	checksumBytes, err := os.ReadFile(paths.ChecksumPath)
	if err != nil {
		t.Fatalf("failed to read scorecard.sha256: %v", err)
	}
	scorecardBytes, err := os.ReadFile(paths.ScorecardPath)
	if err != nil {
		t.Fatalf("failed to read scorecard.json: %v", err)
	}
	expectedSum := sha256.Sum256(scorecardBytes)
	expectedHex := hex.EncodeToString(expectedSum[:])
	if len(expectedHex) != 64 || !strings.Contains(string(checksumBytes), expectedHex+"  scorecard.json") {
		t.Fatalf("expected 64-hex SHA-256 digest %q in scorecard.sha256, got %q", expectedHex, string(checksumBytes))
	}

	// Empty findings SARIF must have "results": [] (not null)
	emptySarif, err := report.GenerateSARIFReport(types.ConformanceScorecard{TargetName: "clean"})
	if err != nil || strings.Contains(string(emptySarif), `"results": null`) {
		t.Fatalf("expected non-null empty results array in SARIF: %s", string(emptySarif))
	}
}

func TestReportSARIFCodeFlowsAndDashboardEnrichments(t *testing.T) {
	reachableTrue := true
	card := types.ConformanceScorecard{
		TargetName: "payments-api",
		Language:   types.LangTypeScript,
		Findings: []types.SecurityFinding{
			{
				ID:          "osv-body-parser-CVE-2021-44228",
				Category:    types.CategorySCA,
				Tool:        "osv-scanner",
				Severity:    types.SeverityCritical,
				Title:       "CVE-2021-44228 in body-parser@1.20.0",
				CVE:         "CVE-2021-44228",
				PackageName: "body-parser",
				Reachable:   &reachableTrue,
				KEV:         true,
				EPSS:        0.975,
			},
			{
				ID:       "route-sink-1",
				Category: types.CategoryArchitecture,
				Tool:     "route-flow-analyzer",
				Severity: types.SeverityHigh,
				Title:    "Unvalidated route reaches db sink",
				FilePath: "src/controllers/order.controller.ts",
				Line:     5,
				CodeFlows: [][]types.CodeFlowStep{
					{
						{FilePath: "src/controllers/order.controller.ts", Line: 5, Message: "POST /orders entry", Kind: "source"},
						{FilePath: "src/db/prisma.ts", Line: 1, Message: "Reaches db sink", Kind: "sink"},
					},
				},
			},
		},
		SourceGraph: types.DependencyGraph{
			LayerViolations: []types.LayerViolation{
				{
					ID:        "layer-violation-1",
					FromFile:  "src/controllers/order.controller.ts",
					ToFile:    "src/db/prisma.ts",
					FromLayer: "controller",
					ToLayer:   "db",
					Reason:    "No direct DB access from controller",
					Severity:  types.SeverityHigh,
				},
			},
			RouteFindings: []types.RouteGuardFinding{
				{
					ID:            "route-guard-1",
					Method:        "POST",
					Path:          "/orders",
					FilePath:      "src/controllers/order.controller.ts",
					Line:          5,
					Kind:          "unprotected-route",
					MissingGuards: []string{"auth"},
					Severity:      types.SeverityHigh,
				},
			},
		},
	}

	sarifBytes, err := report.GenerateSARIFReport(card)
	if err != nil {
		t.Fatalf("GenerateSARIFReport failed: %v", err)
	}
	if !strings.Contains(string(sarifBytes), `"codeFlows"`) || !strings.Contains(string(sarifBytes), `"threadFlows"`) {
		t.Fatalf("expected SARIF codeFlows and threadFlows, got:\n%s", string(sarifBytes))
	}

	htmlStr := report.GenerateHTMLDashboard(card, policy.EvaluateSecurityPolicy(card, policy.StrictSecurityPolicy()))
	for _, want := range []string{"KEV", "Reachable", "Layer Violations", "controller", "Route Guard", "unprotected-route", "/orders"} {
		if !strings.Contains(htmlStr, want) {
			t.Fatalf("expected dashboard HTML to contain %q", want)
		}
	}
}

func TestWriteReportBundleWithArtifacts(t *testing.T) {
	tmpDir := t.TempDir()
	card := types.ConformanceScorecard{
		TargetName: "go-api",
		Language:   types.LangGo,
		Timestamp:  "2026-12-01T00:00:00Z",
	}
	polRes := policy.EvaluateSecurityPolicy(card, policy.StrictSecurityPolicy())

	sbomData := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`)
	cnappData := []byte("apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\n")
	provData := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	sigData := []byte(`{"alg":"Ed25519","sig":"deadbeef"}`)

	paths, err := report.WriteReportBundleWithArtifacts(tmpDir, card, polRes, report.ExtraBundleArtifacts{
		SBOM:                sbomData,
		CNAPPPoliciesYAML:   cnappData,
		ProvenanceStatement: provData,
		ProvenanceSignature: sigData,
	})
	if err != nil {
		t.Fatalf("WriteReportBundleWithArtifacts failed: %v", err)
	}

	checks := []struct {
		name string
		path string
		want string
		file string
	}{
		{"SBOMPath", paths.SBOMPath, string(sbomData), "sbom.cdx.json"},
		{"CNAPPPath", paths.CNAPPPath, string(cnappData), "cnapp-runtime-policies.yaml"},
		{"ProvenancePath", paths.ProvenancePath, string(provData), "provenance.intoto.jsonl"},
		{"SignaturePath", paths.SignaturePath, string(sigData), "provenance.intoto.sig.json"},
	}
	for _, tc := range checks {
		if tc.path == "" || !strings.HasSuffix(tc.path, tc.file) {
			t.Fatalf("expected %s ending with %q, got %q", tc.name, tc.file, tc.path)
		}
		got, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("failed reading %s: %v", tc.path, err)
		}
		if string(got) != tc.want {
			t.Fatalf("%s content mismatch: got %q, want %q", tc.name, string(got), tc.want)
		}
	}

	// Empty ExtraBundleArtifacts should leave optional paths empty.
	emptyDir := t.TempDir()
	emptyPaths, err := report.WriteReportBundle(emptyDir, card, polRes)
	if err != nil {
		t.Fatalf("WriteReportBundle failed: %v", err)
	}
	if emptyPaths.SBOMPath != "" || emptyPaths.CNAPPPath != "" || emptyPaths.ProvenancePath != "" || emptyPaths.SignaturePath != "" {
		t.Fatalf("expected empty optional paths for WriteReportBundle, got %+v", emptyPaths)
	}
}

func TestReportSARIFCompliancePropertiesAndDashboardPostureMatrix(t *testing.T) {
	card := types.ConformanceScorecard{
		TargetName: "orders-api",
		Language:   types.LangGo,
		Findings: []types.SecurityFinding{
			{
				ID:         "sast-sqli-1",
				Category:   types.CategorySAST,
				Tool:       "semgrep",
				Severity:   types.SeverityHigh,
				Title:      "SQL Injection",
				FilePath:   "internal/db/orders.go",
				Line:       42,
				CWE:        "CWE-89",
				OWASP:      "A03:2021",
				Compliance: []string{"OWASP-DevSecOps:DSO-02", "OWASP-Top10-2021:A03:2021"},
			},
		},
		Compliance: &types.ComplianceSummary{
			OverallPassed: false,
			Controls: []types.ControlStatus{
				{Framework: "OWASP-DevSecOps", ControlID: "DSO-01", Title: "Secret Scanning", Status: "pass", FindingCount: 0},
				{Framework: "OWASP-DevSecOps", ControlID: "DSO-02", Title: "SAST", Status: "fail", FindingCount: 1},
				{Framework: "OWASP-DevSecOps", ControlID: "DSO-06", Title: "DAST", Status: "not-evaluated", FindingCount: 0},
			},
		},
	}

	sarifBytes, err := report.GenerateSARIFReport(card)
	if err != nil {
		t.Fatalf("GenerateSARIFReport failed: %v", err)
	}
	sarifStr := string(sarifBytes)
	for _, want := range []string{`"properties"`, `"cwe": "CWE-89"`, `"owasp": "A03:2021"`, `"compliance"`, `"OWASP-DevSecOps:DSO-02"`} {
		if !strings.Contains(sarifStr, want) {
			t.Fatalf("expected SARIF output to contain %s, got:\n%s", want, sarifStr)
		}
	}

	polRes := types.PolicyEvaluationResult{
		Passed:     false,
		Violations: []string{"high findings (1) exceed maximum allowed (0)"},
		Warnings:   []string{"waiver \"w-1\" expires in 5 days"},
	}
	htmlStr := report.GenerateHTMLDashboard(card, polRes)
	for _, want := range []string{
		"Compliance &amp; OWASP Posture Matrix",
		"OWASP-DevSecOps",
		"DSO-02",
		"not-evaluated",
		"Policy Warnings",
		"waiver &#34;w-1&#34; expires in 5 days",
	} {
		if !strings.Contains(htmlStr, want) {
			t.Fatalf("expected dashboard HTML to contain %q", want)
		}
	}
}

func TestReportSARIFCWERulesAndCoverageDashboard(t *testing.T) {
	card := types.ConformanceScorecard{
		TargetName: "api-service",
		Language:   types.LangGo,
		Findings: []types.SecurityFinding{
			{
				ID:          "sast-sqli-1",
				Category:    types.CategorySAST,
				Tool:        "semgrep",
				Severity:    types.SeverityHigh,
				Title:       "SQL Injection",
				Description: "Unsanitized query",
				FilePath:    "internal/db/repo.go",
				Line:        42,
				CWE:         "CWE-89",
			},
		},
		PenTestResults: []types.PenTestCheckResult{
			{
				ID:                 "bola-idor-check",
				Name:               "BOLA / IDOR Check",
				Status:             "failed",
				Severity:           types.SeverityCritical,
				Details:            "User B read User A resource",
				Endpoint:           "/v1/orders/123",
				CWE:                "CWE-639",
				OWASP:              "API1:2023",
				DeclaredCapability: true,
			},
			{
				ID:                 "bola-idor-check",
				Name:               "BOLA / IDOR Check",
				Status:             "failed",
				Severity:           types.SeverityCritical,
				Details:            "Duplicate rule check for deduplication",
				Endpoint:           "/v1/orders/456",
				CWE:                "CWE-639",
				OWASP:              "API1:2023",
				DeclaredCapability: true,
			},
			{
				ID:                 "auth-refresh-token-replay",
				Name:               "Refresh Replay",
				Status:             "skipped",
				Severity:           types.SeverityHigh,
				Details:            "404 on refresh",
				DeclaredCapability: true,
			},
		},
		AbuseResults: []types.PenTestCheckResult{
			{
				ID:       "abuse-oversized-body-limit",
				Name:     "Oversized Body Limit",
				Status:   "failed",
				Severity: types.SeverityHigh,
				Details:  "Accepted 50MB payload",
				Endpoint: "/v1/orders",
				CWE:      "CWE-770",
				OWASP:    "API4:2023",
			},
			{
				ID:       "abuse-header-flood",
				Name:     "Header Flood",
				Status:   "passed",
				Severity: types.SeverityMedium,
				Details:  "Rejected 431",
				Endpoint: "/v1/orders",
				CWE:      "CWE-400",
				OWASP:    "API4:2023",
			},
		},
		Coverage: &types.CoverageSummary{
			DynamicStagesRun:      true,
			InventoriedOperations: 4,
			NonPublicOperations:   3,
			VerifiedOperations:    2,
			OperationCoverage:     0.50,
			DASTTestedOperations:  2,
			BFLATestedOperations:  1,
			UnverifiedOperations:  []string{"GET /v1/unverified <img onerror=1>"},
			PenTestPassed:         0,
			PenTestFailed:         2,
			PenTestSkipped:        1,
			SkippedChecks: []types.SkippedCheckSummary{
				{
					ID:                 "auth-refresh-token-replay",
					Name:               "Refresh Replay",
					Reason:             "404 on refresh",
					DeclaredCapability: true,
				},
			},
		},
	}

	sarifBytes, err := report.GenerateSARIFReport(card)
	if err != nil {
		t.Fatalf("GenerateSARIFReport failed: %v", err)
	}

	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID               string `json:"id"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID     string         `json:"ruleId"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBytes, &doc); err != nil {
		t.Fatalf("unmarshal sarif: %v", err)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("expected 1 SARIF run, got %d", len(doc.Runs))
	}

	ruleCounts := map[string]int{}
	for _, r := range doc.Runs[0].Tool.Driver.Rules {
		ruleCounts[r.ID]++
	}
	for _, expectedID := range []string{"sast-sqli-1", "bola-idor-check", "abuse-oversized-body-limit"} {
		if ruleCounts[expectedID] != 1 {
			t.Errorf("expected driver.rules to contain %q exactly once, got count=%d (rules=%+v)", expectedID, ruleCounts[expectedID], doc.Runs[0].Tool.Driver.Rules)
		}
	}
	if ruleCounts["abuse-header-flood"] != 0 || ruleCounts["auth-refresh-token-replay"] != 0 {
		t.Errorf("expected passed/skipped checks not to be emitted as SARIF rules, got %+v", ruleCounts)
	}

	var foundBola, foundAbuse bool
	for _, res := range doc.Runs[0].Results {
		if res.RuleID == "bola-idor-check" {
			foundBola = true
			if res.Properties["cwe"] != "CWE-639" || res.Properties["owasp"] != "API1:2023" {
				t.Errorf("expected bola properties cwe=CWE-639 owasp=API1:2023, got %+v", res.Properties)
			}
		}
		if res.RuleID == "abuse-oversized-body-limit" {
			foundAbuse = true
			if res.Properties["cwe"] != "CWE-770" || res.Properties["owasp"] != "API4:2023" {
				t.Errorf("expected abuse properties cwe=CWE-770 owasp=API4:2023, got %+v", res.Properties)
			}
		}
		if res.RuleID == "abuse-header-flood" {
			t.Errorf("expected passed abuse check not to be in SARIF results")
		}
	}
	if !foundBola || !foundAbuse {
		t.Fatalf("expected both failed pentest and failed abuse results in SARIF, foundBola=%v foundAbuse=%v", foundBola, foundAbuse)
	}

	htmlStr := report.GenerateHTMLDashboard(card, policy.EvaluateSecurityPolicy(card, policy.StrictSecurityPolicy()))
	if strings.Contains(htmlStr, "<img onerror=1>") {
		t.Fatalf("expected raw <img tag to be HTML-escaped in dashboard")
	}
	for _, want := range []string{
		"Coverage &amp; Verification Completeness",
		"GET /v1/unverified &lt;img onerror=1&gt;",
		"Skipped Checks",
		"HTTP Abuse &amp; Resilience Checks",
	} {
		if !strings.Contains(htmlStr, want) {
			t.Errorf("expected dashboard HTML to contain %q", want)
		}
	}
}
