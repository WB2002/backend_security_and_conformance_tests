package compliance

import (
	"slices"
	"sort"
	"strings"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

type controlDef struct {
	Framework string
	ControlID string
	Title     string
	Stages    []string
	Match     func(card types.ConformanceScorecard) int
}

func tagKey(framework, controlID string) string {
	return framework + ":" + controlID
}

func normalizeCWE(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "CWE-") {
		return s
	}
	return "CWE-" + s
}

func findingMatchesAnyCWE(f types.SecurityFinding, cwes ...string) bool {
	cwe := normalizeCWE(f.CWE)
	if cwe == "" {
		return false
	}
	return slices.Contains(cwes, cwe)
}

func findingMatchesKeywords(f types.SecurityFinding, keywords ...string) bool {
	haystack := strings.ToLower(f.ID + " " + f.Title + " " + f.Description + " " + f.OWASP)
	for _, kw := range keywords {
		if strings.Contains(haystack, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

func checkMatchesKeywords(c types.PenTestCheckResult, keywords ...string) bool {
	haystack := strings.ToLower(c.ID + " " + c.Name + " " + c.Details)
	for _, kw := range keywords {
		if strings.Contains(haystack, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

func classifyFinding(f types.SecurityFinding) (primaryOWASP string, tags []string) {
	tagSet := make(map[string]bool)
	add := func(fw, id string) {
		tagSet[tagKey(fw, id)] = true
	}

	// Preserve any existing tags.
	for _, existing := range f.Compliance {
		if trimmed := strings.TrimSpace(existing); trimmed != "" {
			tagSet[trimmed] = true
		}
	}

	// Category-based mapping to OWASP-DevSecOps, Top10, ASVS, SLSA, LLM, API.
	switch f.Category {
	case types.CategorySecret:
		add("OWASP-DevSecOps", "DSO-01")
		add("OWASP-Top10-2021", "A02:2021")
		add("OWASP-API-2023", "API2:2023")
		add("OWASP-ASVS-4.0", "V2")
		add("OWASP-LLM-2025", "LLM02:2025")
		primaryOWASP = "A02:2021"
	case types.CategorySAST:
		add("OWASP-DevSecOps", "DSO-02")
		add("OWASP-ASVS-4.0", "V5")
		primaryOWASP = "A03:2021"
	case types.CategorySCA:
		add("OWASP-DevSecOps", "DSO-03")
		add("OWASP-Top10-2021", "A06:2021")
		add("OWASP-ASVS-4.0", "V14")
		add("SLSA-1.0", "SLSA-SOURCE-L1")
		primaryOWASP = "A06:2021"
	case types.CategoryMalware, types.CategorySupplyChain:
		add("OWASP-DevSecOps", "DSO-03")
		add("OWASP-Top10-2021", "A08:2021")
		add("OWASP-ASVS-4.0", "V14")
		add("SLSA-1.0", "SLSA-SOURCE-L1")
		primaryOWASP = "A08:2021"
	case types.CategoryLicense:
		add("OWASP-DevSecOps", "DSO-04")
		add("OWASP-Top10-2021", "A06:2021")
		primaryOWASP = "A06:2021"
	case types.CategoryIaC:
		add("OWASP-DevSecOps", "DSO-05")
		add("OWASP-Top10-2021", "A05:2021")
		add("OWASP-API-2023", "API8:2023")
		add("OWASP-ASVS-4.0", "V14")
		primaryOWASP = "A05:2021"
	case types.CategoryDAST:
		add("OWASP-DevSecOps", "DSO-06")
		add("OWASP-Top10-2021", "A05:2021")
		add("OWASP-API-2023", "API8:2023")
		primaryOWASP = "API8:2023"
	case types.CategoryIAST:
		add("OWASP-DevSecOps", "DSO-07")
		add("OWASP-Top10-2021", "A03:2021")
		add("OWASP-ASVS-4.0", "V5")
		primaryOWASP = "A03:2021"
	case types.CategoryPenTest:
		add("OWASP-DevSecOps", "DSO-08")
		primaryOWASP = "API1:2023"
	case types.CategoryCycle, types.CategoryArchitecture:
		add("OWASP-DevSecOps", "DSO-09")
		add("OWASP-API-2023", "API5:2023")
		add("OWASP-Top10-2021", "A01:2021")
		add("OWASP-ASVS-4.0", "V4")
		primaryOWASP = "API5:2023"
	case types.CategoryInfra:
		add("OWASP-DevSecOps", "DSO-10")
		add("OWASP-Top10-2021", "A05:2021")
		add("OWASP-API-2023", "API8:2023")
		add("OWASP-ASVS-4.0", "V9")
		primaryOWASP = "A05:2021"
	case types.CategoryCNAPP:
		add("OWASP-DevSecOps", "DSO-11")
		add("OWASP-Top10-2021", "A05:2021")
		primaryOWASP = "A05:2021"
	case types.CategoryProvenance:
		add("OWASP-DevSecOps", "DSO-12")
		add("OWASP-Top10-2021", "A08:2021")
		add("SLSA-1.0", "SLSA-BUILD-L2")
		primaryOWASP = "A08:2021"
	case types.CategoryAISecurity:
		add("OWASP-DevSecOps", "DSO-13")
		add("OWASP-LLM-2025", "LLM01:2025")
		if findingMatchesKeywords(f, "secret", "pii", "disclosure", "system prompt", "leak") {
			add("OWASP-LLM-2025", "LLM02:2025")
		}
		if findingMatchesKeywords(f, "agency", "tool", "exec", "function") {
			add("OWASP-LLM-2025", "LLM06:2025")
		}
		primaryOWASP = "LLM01:2025"
	case types.CategoryResourceLeak:
		add("OWASP-DevSecOps", "DSO-13")
		add("OWASP-API-2023", "API4:2023")
		primaryOWASP = "API4:2023"
	}

	// CWE-specific refinements.
	if findingMatchesAnyCWE(f, "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-917") {
		add("OWASP-Top10-2021", "A03:2021")
		add("OWASP-ASVS-4.0", "V5")
		primaryOWASP = "A03:2021"
	}
	if findingMatchesAnyCWE(f, "CWE-22", "CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863") {
		add("OWASP-Top10-2021", "A01:2021")
		add("OWASP-ASVS-4.0", "V4")
		if findingMatchesAnyCWE(f, "CWE-639", "CWE-284") {
			add("OWASP-API-2023", "API1:2023")
			primaryOWASP = "API1:2023"
		} else {
			add("OWASP-API-2023", "API5:2023")
			primaryOWASP = "API5:2023"
		}
	}
	if findingMatchesAnyCWE(f, "CWE-287", "CWE-345", "CWE-798") {
		add("OWASP-API-2023", "API2:2023")
		add("OWASP-ASVS-4.0", "V2")
		primaryOWASP = "API2:2023"
	}
	if findingMatchesAnyCWE(f, "CWE-915") {
		add("OWASP-API-2023", "API3:2023")
		primaryOWASP = "API3:2023"
	}
	if findingMatchesAnyCWE(f, "CWE-400", "CWE-770") {
		add("OWASP-API-2023", "API4:2023")
		primaryOWASP = "API4:2023"
	}
	if findingMatchesAnyCWE(f, "CWE-918") {
		add("OWASP-API-2023", "API7:2023")
		add("OWASP-Top10-2021", "A10:2021")
		primaryOWASP = "API7:2023"
	}
	if findingMatchesAnyCWE(f, "CWE-295", "CWE-319", "CWE-326", "CWE-327") {
		add("OWASP-Top10-2021", "A02:2021")
		add("OWASP-ASVS-4.0", "V9")
		primaryOWASP = "A02:2021"
	}

	if f.OWASP != "" {
		primaryOWASP = f.OWASP
	}
	if primaryOWASP == "" {
		primaryOWASP = "OWASP-DevSecOps"
	}

	tags = make([]string, 0, len(tagSet))
	for t := range tagSet {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	return primaryOWASP, tags
}

func countFindingsWithTag(card types.ConformanceScorecard, tag string) int {
	n := 0
	for _, f := range card.Findings {
		if slices.Contains(f.Compliance, tag) {
			n++
		}
	}
	return n
}

func countFailedChecks(checks []types.PenTestCheckResult, keywords ...string) int {
	n := 0
	for _, c := range checks {
		if c.Status != "failed" {
			continue
		}
		if len(keywords) == 0 || checkMatchesKeywords(c, keywords...) {
			n++
		}
	}
	return n
}

func countRouteFindings(card types.ConformanceScorecard, kinds ...string) int {
	n := 0
	for _, rf := range card.SourceGraph.RouteFindings {
		if len(kinds) == 0 || slices.Contains(kinds, rf.Kind) {
			n++
		}
	}
	return n
}

func buildControlCatalog() []controlDef {
	return []controlDef{
		// OWASP-DevSecOps (13 controls)
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-01", Title: "Pre-Commit & Secret Scanning",
			Stages: []string{"sast", "secrets"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-01") },
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-02", Title: "Static Application Security Testing (SAST)",
			Stages: []string{"sast"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-02") },
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-03", Title: "Software Composition Analysis (SCA) & Reachability",
			Stages: []string{"graph", "sca", "supply-chain"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-03") },
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-04", Title: "SBOM Generation & License Compliance",
			Stages: []string{"graph", "sbom", "provenance"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-04") },
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-05", Title: "Infrastructure as Code (IaC) & Container Hardening",
			Stages: []string{"sast", "iac"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-05") },
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-06", Title: "Dynamic Application Security Testing (DAST)",
			Stages: []string{"dast"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-06") },
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-07", Title: "Interactive Application Security Testing (IAST)",
			Stages: []string{"iast"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-07") },
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-08", Title: "API Security & Automated Penetration Testing",
			Stages: []string{"pentest"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-08") + countFailedChecks(c.PenTestResults)
			},
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-09", Title: "Architecture, Dependency Cycles & Route Guards",
			Stages: []string{"graph", "source-graph", "architecture"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-09") +
					len(c.SourceGraph.Cycles) + len(c.PackageGraph.Cycles) +
					len(c.SourceGraph.LayerViolations) + len(c.SourceGraph.RouteFindings)
			},
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-10", Title: "Infrastructure, TLS & Network Hardening",
			Stages: []string{"infra"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-10") + countFailedChecks(c.InfraResults)
			},
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-11", Title: "Cloud-Native Runtime Protection (CNAPP) & Egress Control",
			Stages: []string{"cnapp", "load", "dast", "pentest"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-DevSecOps:DSO-11") + len(c.EgressViolations)
			},
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-12", Title: "Build Integrity, Provenance & Attestation",
			Stages: []string{"provenance", "supply-chain"},
			Match: func(c types.ConformanceScorecard) int {
				n := countFindingsWithTag(c, "OWASP-DevSecOps:DSO-12")
				if c.Provenance != nil && c.Provenance.Signed && !c.Provenance.Verified {
					n++
				}
				return n
			},
		},
		{
			Framework: "OWASP-DevSecOps", ControlID: "DSO-13", Title: "AI/LLM Security & Resource Resilience",
			Stages: []string{"ai-security", "load", "leak-sast"},
			Match: func(c types.ConformanceScorecard) int {
				n := countFindingsWithTag(c, "OWASP-DevSecOps:DSO-13")
				if c.MemoryAnalysis != nil && c.MemoryAnalysis.LeakDetected {
					n++
				}
				return n
			},
		},

		// OWASP-API-2023
		{
			Framework: "OWASP-API-2023", ControlID: "API1:2023", Title: "Broken Object Level Authorization (BOLA)",
			Stages: []string{"pentest", "dast"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-API-2023:API1:2023") + countFailedChecks(c.PenTestResults, "bola", "idor")
			},
		},
		{
			Framework: "OWASP-API-2023", ControlID: "API2:2023", Title: "Broken Authentication",
			Stages: []string{"pentest", "dast", "sast"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-API-2023:API2:2023") + countFailedChecks(c.PenTestResults, "jwt", "auth", "token", "login")
			},
		},
		{
			Framework: "OWASP-API-2023", ControlID: "API3:2023", Title: "Broken Object Property Level Authorization",
			Stages: []string{"pentest", "dast"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-API-2023:API3:2023") + countFailedChecks(c.PenTestResults, "mass", "property", "assignment")
			},
		},
		{
			Framework: "OWASP-API-2023", ControlID: "API4:2023", Title: "Unrestricted Resource Consumption",
			Stages: []string{"pentest", "load", "leak-sast"},
			Match: func(c types.ConformanceScorecard) int {
				n := countFindingsWithTag(c, "OWASP-API-2023:API4:2023") + countFailedChecks(c.PenTestResults, "rate", "dos", "depth", "limit")
				if c.MemoryAnalysis != nil && c.MemoryAnalysis.LeakDetected {
					n++
				}
				return n
			},
		},
		{
			Framework: "OWASP-API-2023", ControlID: "API5:2023", Title: "Broken Function Level Authorization (BFLA)",
			Stages: []string{"pentest", "graph", "source-graph"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-API-2023:API5:2023") +
					countFailedChecks(c.PenTestResults, "bfla", "rbac", "admin") +
					countRouteFindings(c, "unprotected-route")
			},
		},
		{
			Framework: "OWASP-API-2023", ControlID: "API7:2023", Title: "Server Side Request Forgery (SSRF)",
			Stages: []string{"pentest", "sast", "dast"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-API-2023:API7:2023") + countFailedChecks(c.PenTestResults, "ssrf")
			},
		},
		{
			Framework: "OWASP-API-2023", ControlID: "API8:2023", Title: "Security Misconfiguration",
			Stages: []string{"sast", "iac", "dast", "infra"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-API-2023:API8:2023") +
					countFailedChecks(c.PenTestResults, "cors", "header", "misconfig") +
					countFailedChecks(c.InfraResults)
			},
		},
		{
			Framework: "OWASP-API-2023", ControlID: "API9:2023", Title: "Improper Inventory Management",
			Stages: []string{"graph", "source-graph", "dast"},
			Match: func(c types.ConformanceScorecard) int {
				return countRouteFindings(c, "shadow-route", "ghost-route")
			},
		},

		// OWASP-Top10-2021
		{
			Framework: "OWASP-Top10-2021", ControlID: "A01:2021", Title: "Broken Access Control",
			Stages: []string{"pentest", "graph", "source-graph", "sast"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-Top10-2021:A01:2021") +
					countFailedChecks(c.PenTestResults, "bola", "bfla", "rbac", "access") +
					countRouteFindings(c, "unprotected-route")
			},
		},
		{
			Framework: "OWASP-Top10-2021", ControlID: "A02:2021", Title: "Cryptographic Failures",
			Stages: []string{"sast", "infra", "pentest"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-Top10-2021:A02:2021") + countFailedChecks(c.InfraResults, "tls", "cipher", "cert")
			},
		},
		{
			Framework: "OWASP-Top10-2021", ControlID: "A03:2021", Title: "Injection",
			Stages: []string{"sast", "dast", "iast", "pentest"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-Top10-2021:A03:2021") + countFailedChecks(c.PenTestResults, "sql", "inject", "xss", "nosql")
			},
		},
		{
			Framework: "OWASP-Top10-2021", ControlID: "A05:2021", Title: "Security Misconfiguration",
			Stages: []string{"sast", "iac", "dast", "infra"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-Top10-2021:A05:2021") + countFailedChecks(c.InfraResults)
			},
		},
		{
			Framework: "OWASP-Top10-2021", ControlID: "A06:2021", Title: "Vulnerable and Outdated Components",
			Stages: []string{"graph", "sca"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-Top10-2021:A06:2021") },
		},
		{
			Framework: "OWASP-Top10-2021", ControlID: "A08:2021", Title: "Software and Data Integrity Failures",
			Stages: []string{"graph", "provenance", "supply-chain"},
			Match: func(c types.ConformanceScorecard) int {
				n := countFindingsWithTag(c, "OWASP-Top10-2021:A08:2021")
				if c.Provenance != nil && c.Provenance.Signed && !c.Provenance.Verified {
					n++
				}
				return n
			},
		},
		{
			Framework: "OWASP-Top10-2021", ControlID: "A10:2021", Title: "Server-Side Request Forgery (SSRF)",
			Stages: []string{"sast", "dast", "pentest"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-Top10-2021:A10:2021") + countFailedChecks(c.PenTestResults, "ssrf")
			},
		},

		// OWASP-LLM-2025
		{
			Framework: "OWASP-LLM-2025", ControlID: "LLM01:2025", Title: "Prompt Injection",
			Stages: []string{"ai-security", "pentest"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-LLM-2025:LLM01:2025") },
		},
		{
			Framework: "OWASP-LLM-2025", ControlID: "LLM02:2025", Title: "Sensitive Information Disclosure",
			Stages: []string{"ai-security", "sast"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-LLM-2025:LLM02:2025") },
		},
		{
			Framework: "OWASP-LLM-2025", ControlID: "LLM06:2025", Title: "Excessive Agency",
			Stages: []string{"ai-security"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-LLM-2025:LLM06:2025") },
		},

		// OWASP-ASVS-4.0
		{
			Framework: "OWASP-ASVS-4.0", ControlID: "V2", Title: "Authentication Verification",
			Stages: []string{"pentest", "sast"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-ASVS-4.0:V2") + countFailedChecks(c.PenTestResults, "jwt", "auth", "login")
			},
		},
		{
			Framework: "OWASP-ASVS-4.0", ControlID: "V4", Title: "Access Control Verification",
			Stages: []string{"pentest", "graph", "source-graph"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-ASVS-4.0:V4") +
					countFailedChecks(c.PenTestResults, "bola", "bfla", "rbac") +
					countRouteFindings(c, "unprotected-route")
			},
		},
		{
			Framework: "OWASP-ASVS-4.0", ControlID: "V5", Title: "Validation, Sanitization and Encoding",
			Stages: []string{"sast", "dast", "iast", "pentest"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-ASVS-4.0:V5") + countFailedChecks(c.PenTestResults, "sql", "inject", "xss")
			},
		},
		{
			Framework: "OWASP-ASVS-4.0", ControlID: "V9", Title: "Communication Verification",
			Stages: []string{"infra", "dast"},
			Match: func(c types.ConformanceScorecard) int {
				return countFindingsWithTag(c, "OWASP-ASVS-4.0:V9") + countFailedChecks(c.InfraResults, "tls", "https", "hsts")
			},
		},
		{
			Framework: "OWASP-ASVS-4.0", ControlID: "V14", Title: "Configuration Verification",
			Stages: []string{"sast", "iac", "graph"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "OWASP-ASVS-4.0:V14") },
		},

		// SLSA-1.0
		{
			Framework: "SLSA-1.0", ControlID: "SLSA-BUILD-L2", Title: "Hosted Build & Signed Provenance",
			Stages: []string{"provenance", "supply-chain"},
			Match: func(c types.ConformanceScorecard) int {
				n := countFindingsWithTag(c, "SLSA-1.0:SLSA-BUILD-L2")
				if c.Provenance != nil && c.Provenance.Signed && !c.Provenance.Verified {
					n++
				}
				return n
			},
		},
		{
			Framework: "SLSA-1.0", ControlID: "SLSA-SOURCE-L1", Title: "Source Integrity & Dependency Hygiene",
			Stages: []string{"graph", "sast", "supply-chain"},
			Match:  func(c types.ConformanceScorecard) int { return countFindingsWithTag(c, "SLSA-1.0:SLSA-SOURCE-L1") },
		},
	}
}

func isStageSetEvaluated(controlStages []string, executed map[string]bool) bool {
	if executed["all"] {
		return true
	}
	for _, st := range controlStages {
		if executed[st] {
			return true
		}
	}
	return false
}

// EnrichAndSummarize annotates OWASP and Compliance tags onto scorecard findings and builds
// a pass/fail/not-evaluated control matrix across OWASP-DevSecOps (13 controls), OWASP-API-2023,
// OWASP-Top10-2021, OWASP-LLM-2025, OWASP-ASVS-4.0, and SLSA-1.0.
func EnrichAndSummarize(card types.ConformanceScorecard, stages []string) (types.ConformanceScorecard, types.ComplianceSummary) {
	enriched := card
	enriched.Findings = make([]types.SecurityFinding, len(card.Findings))
	copy(enriched.Findings, card.Findings)

	for i := range enriched.Findings {
		owaspTag, compTags := classifyFinding(enriched.Findings[i])
		enriched.Findings[i].OWASP = owaspTag
		enriched.Findings[i].Compliance = compTags
	}

	executed := make(map[string]bool, len(stages))
	for _, s := range stages {
		if norm := strings.ToLower(strings.TrimSpace(s)); norm != "" {
			executed[norm] = true
			switch norm {
			case "supplychain":
				executed["supply-chain"] = true
			case "ai":
				executed["ai-security"] = true
			case "container":
				executed["iac"] = true
			case "continuous":
				executed["graph"] = true
				executed["sca"] = true
				executed["sbom"] = true
			}
		}
	}

	catalog := buildControlCatalog()
	controls := make([]types.ControlStatus, 0, len(catalog))
	overallPassed := true

	for _, def := range catalog {
		findingCount := def.Match(enriched)
		evaluated := isStageSetEvaluated(def.Stages, executed) || findingCount > 0

		status := "not-evaluated"
		if findingCount > 0 {
			status = "fail"
			overallPassed = false
		} else if evaluated {
			status = "pass"
		}

		controls = append(controls, types.ControlStatus{
			Framework:    def.Framework,
			ControlID:    def.ControlID,
			Title:        def.Title,
			Status:       status,
			FindingCount: findingCount,
		})
	}

	summary := types.ComplianceSummary{
		OverallPassed: overallPassed,
		Controls:      controls,
	}
	enriched.Compliance = &summary
	return enriched, summary
}
