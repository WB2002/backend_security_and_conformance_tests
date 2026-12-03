package policy

import (
	"fmt"
	"strings"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func StrictSecurityPolicy() types.SecurityPolicy {
	return types.SecurityPolicy{
		FailOnAnySourceCycle:          true,
		FailOnAnyPackageCycle:         true,
		FailOnLayerViolation:          true,
		FailOnUnprotectedRoute:        true,
		FailOnShadowRoute:             true,
		FailOnGhostRoute:              true,
		FailOnDeclaredCapabilitySkip:  true,
		MinOperationCoverage:          0.80,
		MaxAbuseFailures:              0,
		MaxCriticalFindings:           0,
		MaxHighFindings:               0,
		MaxMalwareFindings:            0,
		MaxMediumIaCFindings:          5,
		MaxPenTestFailures:            0,
		RequireLoadTestPass:           true,
		RequireMemoryOnSoak:           true,
		MaxMemoryDriftPercent:         20.0,
		MaxRetainedMemoryDriftPercent: 15.0,
		MaxMemorySlopeBytesPerReq:     1024.0,
		MaxFDGrowth:                   32,
		MaxGoroutineGrowth:            32,
		MaxEgressViolations:           0,
		DeniedLicenses:                []string{"AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0"},
		AllowUnreachableHighSCA:       false,
		RequireProvenanceIfSigned:     true,
		WaiverExpiryWarningDays:       14,
	}
}

func EvaluateSecurityPolicy(scorecard types.ConformanceScorecard, policy types.SecurityPolicy) types.PolicyEvaluationResult {
	var violations []string
	var warnings []string

	if policy.FailOnAnySourceCycle && len(scorecard.SourceGraph.Cycles) > 0 {
		violations = append(violations, fmt.Sprintf("detected %d source module dependency cycle(s)", len(scorecard.SourceGraph.Cycles)))
	}

	if policy.FailOnAnyPackageCycle && len(scorecard.PackageGraph.Cycles) > 0 {
		violations = append(violations, fmt.Sprintf("detected %d package dependency cycle(s)", len(scorecard.PackageGraph.Cycles)))
	}

	if policy.FailOnLayerViolation && len(scorecard.SourceGraph.LayerViolations) > 0 {
		violations = append(violations, fmt.Sprintf("detected %d architecture layer boundary violation(s)", len(scorecard.SourceGraph.LayerViolations)))
	}

	var unprotectedRoutes, shadowRoutes, ghostRoutes int
	for _, rf := range scorecard.SourceGraph.RouteFindings {
		switch rf.Kind {
		case "unprotected-route":
			unprotectedRoutes++
		case "shadow-route":
			shadowRoutes++
		case "ghost-route":
			ghostRoutes++
		}
	}
	if policy.FailOnUnprotectedRoute && unprotectedRoutes > 0 {
		violations = append(violations, fmt.Sprintf("detected %d unprotected route(s) missing required guards", unprotectedRoutes))
	}
	if policy.FailOnShadowRoute && shadowRoutes > 0 {
		violations = append(violations, fmt.Sprintf("detected %d undocumented shadow route(s)", shadowRoutes))
	}
	if policy.FailOnGhostRoute && ghostRoutes > 0 {
		violations = append(violations, fmt.Sprintf("detected %d ghost route(s) documented in OpenAPI but missing from source", ghostRoutes))
	}

	deniedLicSet := make(map[string]bool, len(policy.DeniedLicenses))
	for _, lic := range policy.DeniedLicenses {
		if norm := strings.ToLower(strings.TrimSpace(lic)); norm != "" {
			deniedLicSet[norm] = true
		}
	}

	var criticalCount, highCount, malwareCount, mediumIaCCount int
	for _, f := range scorecard.Findings {
		if f.Category == types.CategoryMalware {
			malwareCount++
		}
		if f.Category == types.CategoryIaC && f.Severity == types.SeverityMedium {
			mediumIaCCount++
		}
		if lic := strings.TrimSpace(f.License); lic != "" && deniedLicSet[strings.ToLower(lic)] {
			subject := f.PackageName
			if subject == "" {
				subject = f.ID
			}
			violations = append(violations, fmt.Sprintf("denied license %q detected in %s (%s)", lic, subject, f.ID))
		}
		switch f.Severity {
		case types.SeverityCritical:
			criticalCount++
		case types.SeverityHigh:
			// AllowUnreachableHighSCA exempts unreachable High SCA findings UNLESS KEV==true.
			if policy.AllowUnreachableHighSCA && f.Category == types.CategorySCA && f.Reachable != nil && !*f.Reachable && !f.KEV {
				continue
			}
			highCount++
		}
	}

	if malwareCount > policy.MaxMalwareFindings {
		violations = append(violations, fmt.Sprintf("malware findings (%d) exceed maximum allowed (%d)", malwareCount, policy.MaxMalwareFindings))
	}
	if criticalCount > policy.MaxCriticalFindings {
		violations = append(violations, fmt.Sprintf("critical findings (%d) exceed maximum allowed (%d)", criticalCount, policy.MaxCriticalFindings))
	}
	if highCount > policy.MaxHighFindings {
		violations = append(violations, fmt.Sprintf("high findings (%d) exceed maximum allowed (%d)", highCount, policy.MaxHighFindings))
	}
	if policy.MaxMediumIaCFindings >= 0 && mediumIaCCount > policy.MaxMediumIaCFindings {
		violations = append(violations, fmt.Sprintf("medium IaC findings (%d) exceed maximum allowed (%d)", mediumIaCCount, policy.MaxMediumIaCFindings))
	}

	var penTestFailures int
	for _, pt := range scorecard.PenTestResults {
		if pt.Status == "failed" {
			penTestFailures++
		}
	}
	if penTestFailures > policy.MaxPenTestFailures {
		violations = append(violations, fmt.Sprintf("pen-test failures (%d) exceed maximum allowed (%d)", penTestFailures, policy.MaxPenTestFailures))
	}

	if policy.FailOnDeclaredCapabilitySkip {
		var skipOrder []string
		skipReasons := make(map[string]string)
		recordSkip := func(id, reason string) {
			if id == "" {
				return
			}
			if _, exists := skipReasons[id]; !exists {
				skipOrder = append(skipOrder, id)
				skipReasons[id] = reason
			} else if skipReasons[id] == "" && reason != "" {
				skipReasons[id] = reason
			}
		}
		for _, pt := range scorecard.PenTestResults {
			if pt.Status == "skipped" && pt.DeclaredCapability {
				recordSkip(pt.ID, pt.Details)
			}
		}
		if scorecard.Coverage != nil {
			for _, sc := range scorecard.Coverage.SkippedChecks {
				if sc.DeclaredCapability {
					recordSkip(sc.ID, sc.Reason)
				}
			}
		}
		for _, id := range skipOrder {
			reason := skipReasons[id]
			if reason == "" {
				reason = "unspecified reason"
			}
			violations = append(violations, fmt.Sprintf("declared capability check %q was skipped (%s)", id, reason))
		}
	}

	if scorecard.Coverage != nil && scorecard.Coverage.DynamicStagesRun && scorecard.Coverage.InventoriedOperations > 0 && policy.MinOperationCoverage > 0 && scorecard.Coverage.OperationCoverage < policy.MinOperationCoverage {
		violations = append(violations, fmt.Sprintf("API operation verification coverage %.1f%% (%d/%d) is below minimum %.1f%%", scorecard.Coverage.OperationCoverage*100, scorecard.Coverage.VerifiedOperations, scorecard.Coverage.InventoriedOperations, policy.MinOperationCoverage*100))
	}

	var abuseFailures int
	for _, ar := range scorecard.AbuseResults {
		if ar.Status == "failed" {
			abuseFailures++
		}
	}
	if abuseFailures > policy.MaxAbuseFailures {
		violations = append(violations, fmt.Sprintf("abuse-suite failures (%d) exceed maximum allowed (%d)", abuseFailures, policy.MaxAbuseFailures))
	}

	if policy.RequireLoadTestPass && scorecard.LoadTest != nil && !scorecard.LoadTest.Passed {
		violations = append(violations, fmt.Sprintf("load test profile %q failed SLA thresholds", scorecard.LoadTest.Profile))
	}

	if policy.RequireMemoryOnSoak && scorecard.LoadTest != nil && scorecard.LoadTest.Profile == "soak" && scorecard.MemoryAnalysis == nil {
		violations = append(violations, "soak load test requires memory telemetry (--container or --pid) for leak analysis")
	}

	if ma := scorecard.MemoryAnalysis; ma != nil {
		if policy.MaxRetainedMemoryDriftPercent > 0 && ma.RetainedDriftPercent > policy.MaxRetainedMemoryDriftPercent {
			violations = append(violations, fmt.Sprintf("retained memory drift %.2f%% exceeds maximum allowed %.2f%%", ma.RetainedDriftPercent, policy.MaxRetainedMemoryDriftPercent))
		} else if ma.PostWarmupBaselineBytes == 0 && ma.LeakDetected && policy.MaxMemoryDriftPercent > 0 && ma.DriftPercent > policy.MaxMemoryDriftPercent {
			violations = append(violations, fmt.Sprintf("memory leak detected (drift %.2f%% exceeds %.2f%%)", ma.DriftPercent, policy.MaxMemoryDriftPercent))
		}
		if policy.MaxMemorySlopeBytesPerReq > 0 && ma.SlopeBytesPerReq > policy.MaxMemorySlopeBytesPerReq {
			violations = append(violations, fmt.Sprintf("memory slope %.2f bytes/req exceeds maximum allowed %.2f bytes/req", ma.SlopeBytesPerReq, policy.MaxMemorySlopeBytesPerReq))
		}
		if policy.MaxFDGrowth > 0 && ma.FDDelta > policy.MaxFDGrowth {
			violations = append(violations, fmt.Sprintf("file descriptor growth (%d) exceeds maximum allowed (%d)", ma.FDDelta, policy.MaxFDGrowth))
		}
		if policy.MaxGoroutineGrowth > 0 && ma.GoroutineDelta > policy.MaxGoroutineGrowth {
			violations = append(violations, fmt.Sprintf("goroutine growth (%d) exceeds maximum allowed (%d)", ma.GoroutineDelta, policy.MaxGoroutineGrowth))
		}
		const maxBeamAtomDeltaBytes = 1024 * 1024
		if ma.BeamAtomDeltaBytes > maxBeamAtomDeltaBytes {
			violations = append(violations, fmt.Sprintf("BEAM atom table growth (%d bytes) exceeds 1 MiB limit", ma.BeamAtomDeltaBytes))
		}
	}

	if len(scorecard.EgressViolations) > policy.MaxEgressViolations {
		violations = append(violations, fmt.Sprintf("unexpected runtime egress connections (%d) exceed maximum allowed (%d)", len(scorecard.EgressViolations), policy.MaxEgressViolations))
	}

	if policy.RequireProvenanceIfSigned && scorecard.Provenance != nil && scorecard.Provenance.Signed && !scorecard.Provenance.Verified {
		violations = append(violations, "signed provenance attestation failed cryptographic verification")
	}

	pacDenies, pacWarnings := EvaluatePaCRules(scorecard, policy.Rules)
	violations = append(violations, pacDenies...)
	warnings = append(warnings, pacWarnings...)

	return types.PolicyEvaluationResult{
		Passed:     len(violations) == 0,
		Violations: violations,
		Warnings:   warnings,
	}
}
