package compliance_test

import (
	"slices"
	"testing"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/compliance"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestEnrichAndSummarize_AllSixFrameworks(t *testing.T) {
	card := types.ConformanceScorecard{
		TargetName: "payments-api",
		Language:   types.LangGo,
		Findings: []types.SecurityFinding{
			{
				ID:       "sast-sqli-1",
				Category: types.CategorySAST,
				Tool:     "semgrep",
				Severity: types.SeverityHigh,
				Title:    "SQL injection in query builder",
				CWE:      "CWE-89",
			},
			{
				ID:       "sca-cve-1",
				Category: types.CategorySCA,
				Tool:     "osv-scanner",
				Severity: types.SeverityHigh,
				Title:    "Known vulnerable dependency",
				CVE:      "CVE-2026-0001",
			},
		},
	}

	// Execute sast and graph stages, leave dast/iast/pentest/infra/cnapp/provenance/ai-security unexecuted.
	enriched, summary := compliance.EnrichAndSummarize(card, []string{"sast", "graph"})

	// Findings must be enriched with OWASP and Compliance tags.
	for _, f := range enriched.Findings {
		if f.OWASP == "" {
			t.Errorf("expected finding %s to have OWASP tag populated", f.ID)
		}
		if len(f.Compliance) == 0 {
			t.Errorf("expected finding %s to have Compliance tags populated", f.ID)
		}
	}

	// Summary must be attached to enriched scorecard and OverallPassed must be false due to SAST/SCA failures.
	if enriched.Compliance == nil {
		t.Fatalf("expected enriched.Compliance to be populated")
	}
	if summary.OverallPassed {
		t.Fatalf("expected OverallPassed=false when mapped findings exist")
	}

	// Verify all 6 frameworks appear.
	frameworks := make(map[string]int)
	dsoByID := make(map[string]types.ControlStatus)
	for _, c := range summary.Controls {
		frameworks[c.Framework]++
		if c.Framework == "OWASP-DevSecOps" {
			dsoByID[c.ControlID] = c
		}
	}

	for _, fw := range []string{
		"OWASP-DevSecOps",
		"OWASP-API-2023",
		"OWASP-Top10-2021",
		"OWASP-LLM-2025",
		"OWASP-ASVS-4.0",
		"SLSA-1.0",
	} {
		if frameworks[fw] == 0 {
			t.Errorf("expected framework %q to have controls in ComplianceSummary", fw)
		}
	}

	// Assert all 13 OWASP-DevSecOps controls appear.
	if len(dsoByID) != 13 {
		t.Fatalf("expected 13 OWASP-DevSecOps controls, got %d (%v)", len(dsoByID), dsoByID)
	}

	// DSO-01 (secrets, evaluated via sast) has no secret findings -> "pass".
	if dsoByID["DSO-01"].Status != "pass" {
		t.Errorf("expected DSO-01 (clean evaluated stage) to be pass, got %+v", dsoByID["DSO-01"])
	}
	// DSO-02 (SAST) has sast-sqli-1 -> "fail".
	if dsoByID["DSO-02"].Status != "fail" || dsoByID["DSO-02"].FindingCount < 1 {
		t.Errorf("expected DSO-02 (SAST finding) to be fail, got %+v", dsoByID["DSO-02"])
	}
	// DSO-03 (SCA) has sca-cve-1 -> "fail".
	if dsoByID["DSO-03"].Status != "fail" || dsoByID["DSO-03"].FindingCount < 1 {
		t.Errorf("expected DSO-03 (SCA finding) to be fail, got %+v", dsoByID["DSO-03"])
	}
	// DSO-06 (DAST, unexecuted stage) -> "not-evaluated".
	if dsoByID["DSO-06"].Status != "not-evaluated" {
		t.Errorf("expected DSO-06 (unexecuted DAST stage) to be not-evaluated, got %+v", dsoByID["DSO-06"])
	}
	// DSO-07 (IAST, unexecuted stage) -> "not-evaluated".
	if dsoByID["DSO-07"].Status != "not-evaluated" {
		t.Errorf("expected DSO-07 (unexecuted IAST stage) to be not-evaluated, got %+v", dsoByID["DSO-07"])
	}

	// Clean scorecard with all stages should pass all controls.
	cleanCard := types.ConformanceScorecard{TargetName: "clean-api", Language: types.LangGo}
	_, cleanSummary := compliance.EnrichAndSummarize(cleanCard, []string{"all"})
	if !cleanSummary.OverallPassed {
		t.Fatalf("expected clean scorecard to have OverallPassed=true, got %+v", cleanSummary)
	}
	if slices.ContainsFunc(cleanSummary.Controls, func(c types.ControlStatus) bool { return c.Status != "pass" }) {
		t.Fatalf("expected all controls to be pass for clean scorecard with stages=all, got %+v", cleanSummary.Controls)
	}
}
