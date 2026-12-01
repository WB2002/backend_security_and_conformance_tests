package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func ruleHasPredicate(r types.PolicyRule) bool {
	return r.Category != "" ||
		r.Severity != "" ||
		strings.TrimSpace(r.CWE) != "" ||
		strings.TrimSpace(r.OWASP) != "" ||
		r.ReachableOnly ||
		r.KEVOnly ||
		r.MinEPSS > 0 ||
		strings.TrimSpace(r.License) != ""
}

func ruleMatchesFinding(r types.PolicyRule, f types.SecurityFinding) bool {
	if r.Category != "" && f.Category != r.Category {
		return false
	}
	if r.Severity != "" && !strings.EqualFold(string(f.Severity), string(r.Severity)) {
		return false
	}
	if wantCWE := strings.TrimSpace(r.CWE); wantCWE != "" {
		if !strings.EqualFold(strings.TrimSpace(f.CWE), wantCWE) {
			return false
		}
	}
	if wantOWASP := strings.TrimSpace(r.OWASP); wantOWASP != "" {
		owaspMatch := strings.EqualFold(strings.TrimSpace(f.OWASP), wantOWASP)
		if !owaspMatch {
			owaspMatch = slices.ContainsFunc(f.Compliance, func(tag string) bool {
				return strings.EqualFold(strings.TrimSpace(tag), wantOWASP) ||
					strings.HasSuffix(strings.ToLower(strings.TrimSpace(tag)), ":"+strings.ToLower(wantOWASP))
			})
		}
		if !owaspMatch {
			return false
		}
	}
	if r.ReachableOnly {
		if f.Reachable == nil || !*f.Reachable {
			return false
		}
	}
	if r.KEVOnly && !f.KEV {
		return false
	}
	if r.MinEPSS > 0 && f.EPSS < r.MinEPSS {
		return false
	}
	if wantLic := strings.TrimSpace(r.License); wantLic != "" {
		if !strings.EqualFold(strings.TrimSpace(f.License), wantLic) {
			return false
		}
	}
	return true
}

// EvaluatePaCRules evaluates declarative PolicyRule predicates against scorecard findings.
func EvaluatePaCRules(card types.ConformanceScorecard, rules []types.PolicyRule) (denies []string, warnings []string) {
	for idx, r := range rules {
		if !ruleHasPredicate(r) {
			continue
		}
		ruleID := strings.TrimSpace(r.ID)
		if ruleID == "" {
			ruleID = fmt.Sprintf("rule-%d", idx+1)
		}
		action := strings.ToLower(strings.TrimSpace(r.Action))
		if action == "" {
			action = "deny"
		}
		for _, f := range card.Findings {
			if !ruleMatchesFinding(r, f) {
				continue
			}
			msg := fmt.Sprintf("policy rule %q matched finding %s (category=%s, severity=%s)", ruleID, f.ID, f.Category, f.Severity)
			if desc := strings.TrimSpace(r.Description); desc != "" {
				msg = fmt.Sprintf("%s: %s", msg, desc)
			}
			if action == "warn" {
				warnings = append(warnings, msg)
			} else {
				denies = append(denies, msg)
			}
		}
	}
	return denies, warnings
}

type conftestResult struct {
	Filename string `json:"filename"`
	Warnings []struct {
		Msg string `json:"msg"`
	} `json:"warnings"`
	Failures []struct {
		Msg string `json:"msg"`
	} `json:"failures"`
}

// RunOptionalRegoPolicies executes optional Rego policies under <targetDir>/policy/*.rego via conftest.
// Returns no-op when no .rego files exist, and emits a non-fatal warning when conftest is unavailable.
func RunOptionalRegoPolicies(
	ctx context.Context,
	targetDir string,
	scorecardJSONPath string,
	mode runner.ExecutionMode,
	execFn runner.CommandExecutor,
) (denies []string, warnings []string, err error) {
	policyDir := filepath.Join(targetDir, "policy")
	entries, statErr := os.ReadDir(policyDir)
	if statErr != nil {
		return nil, nil, nil
	}
	hasRego := false
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".rego") {
			hasRego = true
			break
		}
	}
	if !hasRego {
		return nil, nil, nil
	}

	if execFn == nil && !runner.IsToolAvailable(mode, runner.ToolConftest) {
		return nil, []string{fmt.Sprintf("conftest unavailable; skipped optional Rego policies in %s", policyDir)}, nil
	}

	effectiveMode := runner.ResolveEffectiveMode(mode, runner.ToolConftest)
	var args []string
	var workDir string
	if effectiveMode == runner.ModeDocker {
		workDir = filepath.Dir(scorecardJSONPath)
		args = []string{
			"test",
			"--output", "json",
			"--policy", "/workspace/policy",
			"/out/" + filepath.Base(scorecardJSONPath),
		}
	} else {
		args = []string{
			"test",
			"--output", "json",
			"--policy", policyDir,
			scorecardJSONPath,
		}
	}

	res, runErr := runner.RunTool(ctx, runner.ToolInvocationOptions{
		Tool:             runner.ToolConftest,
		Args:             args,
		TargetDir:        targetDir,
		WorkDir:          workDir,
		Mode:             mode,
		AllowedExitCodes: []int{0, 1},
		NetworkDisabled:  true,
	}, execFn)
	if runErr != nil {
		return nil, nil, fmt.Errorf("run conftest rego policies: %w", runErr)
	}

	rawOut := strings.TrimSpace(res.Stdout)
	if rawOut == "" {
		if res.ExitCode != 0 {
			return nil, nil, fmt.Errorf("conftest exited with code %d and empty stdout: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
		}
		return nil, nil, nil
	}
	var parsed []conftestResult
	if err := json.Unmarshal([]byte(rawOut), &parsed); err != nil {
		return nil, nil, fmt.Errorf("parse conftest JSON output: %w", err)
	}

	for _, item := range parsed {
		for _, fail := range item.Failures {
			if msg := strings.TrimSpace(fail.Msg); msg != "" {
				denies = append(denies, fmt.Sprintf("rego policy violation: %s", msg))
			}
		}
		for _, warn := range item.Warnings {
			if msg := strings.TrimSpace(warn.Msg); msg != "" {
				warnings = append(warnings, fmt.Sprintf("rego policy warning: %s", msg))
			}
		}
	}
	return denies, warnings, nil
}
