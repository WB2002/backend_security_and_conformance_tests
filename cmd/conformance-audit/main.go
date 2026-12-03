package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/abuse"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/aisec"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/cnapp"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/compliance"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/config"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/container"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/continuous"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/dast"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/graph"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/iac"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/iast"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/infra"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/inventory"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/load"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/manifest"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/pentest"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/policy"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/provenance"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/report"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/sast"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/supplychain"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func detectRepoLanguage(targetDir string) types.BoilerplateLanguage {
	if _, err := os.Stat(filepath.Join(targetDir, "mix.exs")); err == nil {
		return types.LangElixir
	}
	if _, err := os.Stat(filepath.Join(targetDir, "go.mod")); err == nil {
		return types.LangGo
	}
	if _, err := os.Stat(filepath.Join(targetDir, "pyproject.toml")); err == nil {
		return types.LangPython
	}
	if _, err := os.Stat(filepath.Join(targetDir, "requirements.txt")); err == nil {
		return types.LangPython
	}
	if _, err := os.Stat(filepath.Join(targetDir, "tsconfig.json")); err == nil {
		return types.LangTypeScript
	}
	if _, err := os.Stat(filepath.Join(targetDir, "package.json")); err == nil {
		return types.LangTypeScript
	}
	return types.LangTypeScript
}

func parseStages(raw string) []string {
	stages := strings.Split(raw, ",")
	for i := range stages {
		stages[i] = strings.TrimSpace(strings.ToLower(stages[i]))
	}
	return stages
}

func stageEnabled(stages []string, target string) bool {
	return slices.Contains(stages, target) || slices.Contains(stages, "all")
}

func parseExtraPorts(raw string) []int {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var ports []int
	for _, part := range strings.Split(raw, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || p <= 0 || p > 65535 {
			continue
		}
		if !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	return ports
}

func buildDASTOptions(baseURL string, m types.BoilerplateManifest, bearerToken string, stages []string, execMode runner.ExecutionMode) dast.DASTOptions {
	return buildDASTOptionsFromSession(baseURL, m, pentest.AuthSession{BearerToken: bearerToken}, stages, execMode)
}

func buildDASTOptionsFromSession(baseURL string, m types.BoilerplateManifest, sess pentest.AuthSession, stages []string, execMode runner.ExecutionMode) dast.DASTOptions {
	var extraHeaders map[string]string
	if strings.TrimSpace(sess.CSRFHeaderName) != "" && strings.TrimSpace(sess.CSRFHeaderValue) != "" {
		extraHeaders = map[string]string{
			strings.TrimSpace(sess.CSRFHeaderName): strings.TrimSpace(sess.CSRFHeaderValue),
		}
	}
	return dast.DASTOptions{
		BaseURL:        baseURL,
		OpenAPIURL:     m.OpenAPIURL,
		BearerToken:    sess.BearerToken,
		CookieHeader:   sess.CookieHeader,
		ExtraHeaders:   extraHeaders,
		RequireOpenAPI: stageEnabled(stages, "dast"),
		Mode:           execMode,
	}
}

func resolvePhaseDurations(profile load.LoadProfile, warmupSet, cooldownSet bool, warmupVal, cooldownVal time.Duration) (time.Duration, time.Duration) {
	warmup := warmupVal
	cooldown := cooldownVal
	if !warmupSet {
		if profile == load.ProfileSoak {
			warmup = 20 * time.Second
		} else {
			warmup = 5 * time.Second
		}
	}
	if !cooldownSet {
		if profile == load.ProfileSoak {
			cooldown = 30 * time.Second
		} else {
			cooldown = 5 * time.Second
		}
	}
	return warmup, cooldown
}

func resolveEndpointURL(baseURL, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return trimmed
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return trimmed
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return base + trimmed
}

func resolveDiagnosticsCapability(baseURL string, diag *types.DiagnosticsCapability) *types.DiagnosticsCapability {
	if diag == nil || !diag.Enabled {
		return nil
	}
	cp := *diag
	cp.PprofBaseURL = resolveEndpointURL(baseURL, diag.PprofBaseURL)
	cp.RuntimeStatsURL = resolveEndpointURL(baseURL, diag.RuntimeStatsURL)
	cp.GCTriggerURL = resolveEndpointURL(baseURL, diag.GCTriggerURL)
	return &cp
}

func shouldMonitorEgress(stages []string, pid int, containerName string) bool {
	if pid <= 0 && strings.TrimSpace(containerName) == "" {
		return false
	}
	return stageEnabled(stages, "dast") || stageEnabled(stages, "pentest") || stageEnabled(stages, "abuse") || stageEnabled(stages, "load")
}

func collectAllowedEgressHosts(baseURL string, cfg config.ConformanceConfig) []string {
	var hosts []string
	for _, raw := range []string{baseURL, cfg.PostgresURL, cfg.RedisURL, cfg.MongoURI} {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		if h := strings.TrimSpace(u.Hostname()); h != "" && !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

func shouldIncludeGraphSourceFile(relPath string, lang types.BoilerplateLanguage) bool {
	lower := strings.ToLower(relPath)
	ext := strings.ToLower(filepath.Ext(relPath))
	switch lang {
	case types.LangTypeScript, types.LangJavaScript:
		for _, suffix := range []string{
			".d.ts", ".spec.ts", ".test.ts", ".test-d.ts",
			".spec.tsx", ".test.tsx", ".spec.js", ".test.js",
			".spec.mjs", ".test.mjs",
		} {
			if strings.HasSuffix(lower, suffix) {
				return false
			}
		}
		return ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".mjs" || ext == ".cjs"
	case types.LangGo:
		return ext == ".go" && !strings.HasSuffix(lower, "_test.go")
	case types.LangPython:
		return ext == ".py"
	case types.LangElixir:
		return ext == ".ex" || ext == ".exs"
	default:
		return false
	}
}

func collectSourceFiles(targetDir string, lang types.BoilerplateLanguage) map[string]string {
	files := make(map[string]string)
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "dist": true, "build": true,
		"vendor": true, "_build": true, "deps": true, ".venv": true, "venv": true, "__pycache__": true,
		"coverage": true, "reports": true, "test": true, "tests": true, "__tests__": true,
		"evals": true, "jest": true, "scripts": true,
	}

	_ = filepath.WalkDir(targetDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != targetDir && ((d.Name() != "." && strings.HasPrefix(d.Name(), ".")) || skipDirs[d.Name()]) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(targetDir, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !shouldIncludeGraphSourceFile(rel, lang) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		files[rel] = string(b)
		return nil
	})
	return files
}

const maxOpenAPIDocBytes = 2 * 1024 * 1024

func isSubpath(baseDir, targetPath string) bool {
	rel, err := filepath.Rel(baseDir, targetPath)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func readContainedRegularFile(targetDir, relPath string, maxBytes int64) ([]byte, bool) {
	if strings.TrimSpace(targetDir) == "" || strings.TrimSpace(relPath) == "" {
		return nil, false
	}
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return nil, false
	}
	resolvedTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		return nil, false
	}

	cleanedRel := strings.TrimLeft(strings.TrimSpace(relPath), "/\\")
	if cleanedRel == "" {
		return nil, false
	}
	absCand, err := filepath.Abs(filepath.Join(resolvedTarget, filepath.FromSlash(cleanedRel)))
	if err != nil || !isSubpath(resolvedTarget, absCand) {
		return nil, false
	}

	resolvedCand, err := filepath.EvalSymlinks(absCand)
	if err != nil || !isSubpath(resolvedTarget, resolvedCand) {
		return nil, false
	}

	info, err := os.Stat(resolvedCand)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}

	f, err := os.Open(resolvedCand)
	if err != nil {
		return nil, false
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil || len(data) == 0 {
		return nil, false
	}
	return data, true
}

func readKeyFileCapped(path string, maxBytes int64) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("key path is empty")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("key path %q is not a regular file", path)
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("key file %q exceeds %d byte cap", path, maxBytes)
	}
	return data, nil
}
func loadOpenAPIDoc(ctx context.Context, targetDir, baseURL, openAPIURL string) []byte {
	doc, _, _, err := inventory.LoadOpenAPISpec(ctx, inventory.LoadOpenAPIOptions{
		TargetDir:     targetDir,
		BaseURL:       baseURL,
		ConfiguredURL: openAPIURL,
	})
	if err != nil {
		return nil
	}
	return doc
}

func loadAndValidateOpenAPISpec(
	ctx context.Context,
	targetDir string,
	baseURL string,
	m types.BoilerplateManifest,
	stages []string,
	stageErrors *[]string,
) (doc []byte, source string, configuredMissing bool, err error) {
	if targetDir == "" && strings.TrimSpace(baseURL) == "" {
		return nil, "", false, nil
	}
	doc, source, configuredMissing, err = inventory.LoadOpenAPISpec(ctx, inventory.LoadOpenAPIOptions{
		TargetDir:        targetDir,
		BaseURL:          baseURL,
		ConfiguredURL:    m.OpenAPIURL,
		AutoDiscoverHTTP: strings.TrimSpace(baseURL) != "",
	})
	trimmedCfg := strings.TrimSpace(m.OpenAPIURL)
	if trimmedCfg != "" && (configuredMissing || err != nil) {
		localRejected := errors.Is(err, inventory.ErrOpenAPIContainment) || errors.Is(err, inventory.ErrOpenAPILocalRead)
		dynamicRun := (stageEnabled(stages, "dast") || stageEnabled(stages, "pentest")) && strings.TrimSpace(baseURL) != ""
		if localRejected || dynamicRun {
			if stageErrors != nil {
				if err != nil {
					*stageErrors = append(*stageErrors, fmt.Sprintf("Configured OpenAPI spec %q failed to load: %v", trimmedCfg, err))
				} else {
					*stageErrors = append(*stageErrors, fmt.Sprintf("Configured OpenAPI spec %q is missing", trimmedCfg))
				}
			}
		}
	}
	return doc, source, configuredMissing, err
}

func configureDASTOptions(
	baseURL string,
	m types.BoilerplateManifest,
	bearerToken string,
	stages []string,
	execMode runner.ExecutionMode,
	targetDir string,
	openAPIDoc []byte,
	openAPISource string,
	configuredMissing bool,
) dast.DASTOptions {
	dastOpts := buildDASTOptions(baseURL, m, bearerToken, stages, execMode)
	dastOpts.TargetDir = targetDir
	dastOpts.OpenAPISpecBytes = openAPIDoc
	if len(openAPIDoc) > 0 && openAPISource != "" {
		dastOpts.OpenAPIURL = openAPISource
	} else if len(openAPIDoc) == 0 && configuredMissing {
		dastOpts.OpenAPIURL = ""
	}
	return dastOpts
}

func acquireDASTBearerToken(baseURL string, m types.BoilerplateManifest, stageErrors *[]string) string {
	if m.Capabilities.Auth == nil {
		return ""
	}
	tok, err := pentest.AcquireBearerToken(baseURL, m)
	if err != nil {
		if stageErrors != nil {
			*stageErrors = append(*stageErrors, fmt.Sprintf("DAST stage authentication setup error: %v", err))
		}
		return ""
	}
	return tok
}

func normalizeCoverageOpKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	fields := strings.Fields(trimmed)
	if len(fields) >= 2 {
		return inventory.OperationKey(fields[0], fields[1])
	}
	return trimmed
}

func buildCoverageSummary(inv types.APIInventory, dastTested []string, ptOutcome pentest.PenTestSuiteOutcome, dynamicStagesRun bool) *types.CoverageSummary {
	dastSet := make(map[string]bool, len(dastTested))
	verifiedSet := make(map[string]bool, len(dastTested)+len(ptOutcome.VerifiedOperationIDs))
	verifiedPaths := make(map[string]bool, len(dastTested)+len(ptOutcome.VerifiedOperationIDs))

	recordKey := func(raw string, trackDAST bool) {
		key := normalizeCoverageOpKey(raw)
		if key == "" {
			return
		}
		if trackDAST {
			dastSet[key] = true
		}
		verifiedSet[key] = true
		if fields := strings.Fields(key); len(fields) >= 2 {
			verifiedPaths[fields[1]] = true
		}
	}

	for _, op := range dastTested {
		recordKey(op, true)
	}
	for _, op := range ptOutcome.VerifiedOperationIDs {
		recordKey(op, false)
	}

	seenInvOps := make(map[string]bool, len(inv.Operations))
	inventoried := 0
	nonPublic := 0
	verified := 0
	var unverified []string

	for _, op := range inv.Operations {
		key := inventory.OperationKey(op.Method, op.PathTemplate)
		if seenInvOps[key] {
			continue
		}
		seenInvOps[key] = true
		inventoried++
		if !op.Public {
			nonPublic++
		}
		isVerified := verifiedSet[key]
		if !isVerified && strings.EqualFold(strings.TrimSpace(op.Method), "ANY") {
			isVerified = verifiedPaths[inventory.CanonicalPathTemplate(op.PathTemplate)]
		}
		if isVerified {
			verified++
		} else {
			unverified = append(unverified, key)
		}
	}
	sort.Strings(unverified)

	var opCoverage float64
	if inventoried > 0 {
		opCoverage = float64(verified) / float64(inventoried)
	}

	var passed, failed, skipped int
	var skippedChecks []types.SkippedCheckSummary
	for _, pt := range ptOutcome.Results {
		switch pt.Status {
		case "passed":
			passed++
		case "failed":
			failed++
		case "skipped":
			skipped++
			reason := strings.TrimSpace(pt.Details)
			if reason == "" {
				reason = "Capability not configured or prerequisite unavailable"
			}
			skippedChecks = append(skippedChecks, types.SkippedCheckSummary{
				ID:                 pt.ID,
				Name:               pt.Name,
				Reason:             reason,
				DeclaredCapability: pt.DeclaredCapability,
			})
		}
	}

	return &types.CoverageSummary{
		DynamicStagesRun:      dynamicStagesRun,
		InventoriedOperations: inventoried,
		NonPublicOperations:   nonPublic,
		VerifiedOperations:    verified,
		OperationCoverage:     opCoverage,
		DASTTestedOperations:  len(dastSet),
		BFLATestedOperations:  ptOutcome.BFLATestedCount,
		UnverifiedOperations:  unverified,
		PenTestPassed:         passed,
		PenTestFailed:         failed,
		PenTestSkipped:        skipped,
		SkippedChecks:         skippedChecks,
	}
}

func runGraphAndArchitectureStage(
	ctx context.Context,
	targetDir string,
	m types.BoilerplateManifest,
	baseURL string,
	stages []string,
	execMode runner.ExecutionMode,
	onlineEnrich bool,
	card *types.ConformanceScorecard,
	stageErrors *[]string,
) {
	_ = runGraphAndArchitectureStageWithSBOM(ctx, targetDir, m, baseURL, stages, execMode, onlineEnrich, card, stageErrors)
}

func runGraphAndArchitectureStageWithSBOM(
	ctx context.Context,
	targetDir string,
	m types.BoilerplateManifest,
	baseURL string,
	stages []string,
	execMode runner.ExecutionMode,
	onlineEnrich bool,
	card *types.ConformanceScorecard,
	stageErrors *[]string,
) []byte {
	var files map[string]string
	if stageEnabled(stages, "leak-sast") && !stageEnabled(stages, "sast") {
		leakFindings, err := sast.ScanStaticResourceLeaks(targetDir, m.Language)
		if err != nil {
			*stageErrors = append(*stageErrors, fmt.Sprintf("Static leak-sast stage execution error: %v", err))
		}
		card.Findings = append(card.Findings, leakFindings...)
	}

	if !stageEnabled(stages, "graph") && !stageEnabled(stages, "source-graph") {
		return nil
	}

	srcG, err := graph.BuildSourceGraphFromDir(targetDir, m.Language)
	if err != nil {
		*stageErrors = append(*stageErrors, fmt.Sprintf("Source graph build error: %v", err))
	}
	var sbomG types.DependencyGraph
	var sbomBytes []byte
	if stageEnabled(stages, "graph") {
		var scaFindings []types.SecurityFinding
		var sbomErr error
		sbomG, scaFindings, sbomBytes, sbomErr = graph.RunSBOMAndOSVScanWithSBOM(ctx, targetDir, execMode, nil)
		if sbomErr != nil {
			*stageErrors = append(*stageErrors, fmt.Sprintf("SBOM/OSV graph stage error: %v", sbomErr))
		} else {
			card.Findings = append(card.Findings, scaFindings...)
		}
	} else {
		if synth, synthErr := graph.SynthesizeCycloneDXFromLockfiles(targetDir); synthErr == nil && len(synth) > 0 {
			sbomBytes = synth
		}
	}

	analyzedSrc, analyzedPkg := graph.AnalyzeDependencyGraphs(srcG, sbomG, card.Findings)
	linkedSrc, linkedPkg, linkedFindings := graph.LinkSourceToPackageReachability(analyzedSrc, analyzedPkg, card.Findings)
	card.Findings = graph.EnrichFindingsWithEPSS(ctx, linkedFindings, onlineEnrich)

	openAPIDoc := loadOpenAPIDoc(ctx, targetDir, baseURL, m.OpenAPIURL)
	if len(openAPIDoc) > 0 {
		var publicRoutes []string
		if m.Architecture != nil {
			publicRoutes = m.Architecture.PublicRoutes
		}
		card.Findings = append(card.Findings, graph.LintOpenAPISecurity(openAPIDoc, publicRoutes)...)
	}
	if m.Architecture != nil || len(openAPIDoc) > 0 {
		if files == nil {
			files = collectSourceFiles(targetDir, m.Language)
		}
		archSrc, archFindings := graph.AnalyzeArchitectureAndRouteFlows(targetDir, files, linkedSrc, m.Architecture, openAPIDoc)
		linkedSrc = archSrc
		card.Findings = append(card.Findings, archFindings...)
	}

	card.SourceGraph = linkedSrc
	card.PackageGraph = linkedPkg
	return sbomBytes
}

func runLoadAndMemoryStage(
	ctx context.Context,
	m types.BoilerplateManifest,
	baseURL string,
	profile load.LoadProfile,
	execMode runner.ExecutionMode,
	pid int,
	containerName string,
	warmup time.Duration,
	cooldown time.Duration,
	pol types.SecurityPolicy,
	card *types.ConformanceScorecard,
	stageErrors *[]string,
) {
	sampling := pid > 0 || strings.TrimSpace(containerName) != ""
	diag := resolveDiagnosticsCapability(baseURL, m.Capabilities.Diagnostics)

	var preDiag *types.RuntimeTelemetrySnapshot
	var memCancel context.CancelFunc
	var sampleCh <-chan []types.MemorySample

	if sampling {
		preDiag = load.PollDiagnosticsSnapshot(ctx, diag)
		var memCtx context.Context
		memCtx, memCancel = context.WithCancel(ctx)
		defer memCancel()
		sampleCh = load.StartMemorySampler(memCtx, pid, containerName, time.Second)
	}

	summary, err := load.RunK6LoadTest(ctx, m, baseURL, profile, execMode, nil)

	if sampling {
		if err == nil && cooldown > 0 {
			load.TriggerDiagnosticsGC(ctx, diag)
			timer := time.NewTimer(cooldown)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
		memCancel()
		samples := <-sampleCh
		postDiag := load.PollDiagnosticsSnapshot(ctx, diag)

		var totalReqs int64
		if summary != nil {
			totalReqs = summary.TotalRequests
		}
		if len(samples) > 0 || preDiag != nil || postDiag != nil {
			analysis := load.AnalyzeMemoryPhases(samples, preDiag, postDiag, load.MemoryAnalyzeOptions{
				WarmupDuration:          warmup,
				CooldownDuration:        cooldown,
				TotalRequests:           totalReqs,
				MaxRetainedDriftPercent: pol.MaxRetainedMemoryDriftPercent,
				MaxSlopeBytesPerReq:     pol.MaxMemorySlopeBytesPerReq,
				MaxFDGrowth:             pol.MaxFDGrowth,
				MaxGoroutineGrowth:      pol.MaxGoroutineGrowth,
			})
			card.MemoryAnalysis = &analysis
		}
	}

	if err != nil {
		*stageErrors = append(*stageErrors, fmt.Sprintf("Load-Test stage execution error: %v", err))
		card.LoadTest = &types.LoadTestSummary{
			Profile: string(profile),
			Passed:  false,
		}
		return
	}
	card.LoadTest = summary
}

type auditRunOptions struct {
	TargetDir     string
	BaseURL       string
	Manifest      types.BoilerplateManifest
	Stages        []string
	LoadProfile   load.LoadProfile
	OutputDir     string
	Mode          runner.ExecutionMode
	ImageRef      string
	Container     string
	PID           int
	OnlineEnrich  bool
	Warmup        time.Duration
	Cooldown      time.Duration
	Policy        types.SecurityPolicy
	Waivers       types.WaiverFile
	HasWaivers    bool
	Config        config.ConformanceConfig
	SBOMPath      string
	SignKeyPath   string
	VerifyPubPath string
	TLSAddr       string
	ExtraPorts    []int
}

func runAuditPipeline(ctx context.Context, opts auditRunOptions) (types.ConformanceScorecard, types.PolicyEvaluationResult, report.ReportBundlePaths, error) {
	hasStage := func(s string) bool {
		return stageEnabled(opts.Stages, s)
	}

	m := opts.Manifest
	card := types.ConformanceScorecard{
		TargetName: m.Name,
		Language:   m.Language,
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
	}

	var stageErrors []string
	var sbomBytes []byte
	var cnappYAML []byte

	if opts.TargetDir != "" && hasStage("supplychain") {
		scFindings, err := supplychain.ScanRepositoryWithOptions(ctx, opts.TargetDir, m.Language, supplychain.ScanOptions{
			OnlineEnrich: opts.OnlineEnrich,
		})
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("Supply-chain stage execution error: %v", err))
		}
		card.Findings = append(card.Findings, scFindings...)
	}

	if opts.TargetDir != "" && hasStage("sast") {
		findings, err := sast.RunSASTSuiteWithOptions(ctx, opts.TargetDir, m.Language, opts.Mode, nil)
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("SAST stage execution error: %v", err))
		}
		card.Findings = append(card.Findings, findings...)
	}

	if strings.TrimSpace(opts.ImageRef) != "" && hasStage("sast") && !hasStage("container") {
		imgFindings, err := sast.RunTrivyImageScan(ctx, opts.ImageRef, opts.Mode, nil)
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("Container image scan error: %v", err))
		}
		card.Findings = append(card.Findings, imgFindings...)
	}

	containerName := strings.TrimSpace(opts.Container)
	if containerName != "" && (hasStage("sast") || hasStage("pentest")) {
		postureFindings, err := pentest.InspectContainerPosture(ctx, containerName, nil)
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("Container posture inspection error: %v", err))
		}
		card.Findings = append(card.Findings, postureFindings...)
	}

	var sourceFiles map[string]string
	if opts.TargetDir != "" {
		sourceFiles = collectSourceFiles(opts.TargetDir, m.Language)
	}
	openAPIDoc, openAPISource, openAPIConfiguredMissing, _ := loadAndValidateOpenAPISpec(ctx, opts.TargetDir, opts.BaseURL, m, opts.Stages, &stageErrors)

	if opts.TargetDir != "" {
		sbomBytes = runGraphAndArchitectureStageWithSBOM(ctx, opts.TargetDir, m, opts.BaseURL, opts.Stages, opts.Mode, opts.OnlineEnrich, &card, &stageErrors)
	}

	inv := inventory.BuildInventory(m, openAPIDoc, openAPISource, sourceFiles)

	if opts.TargetDir != "" && hasStage("iac") {
		iacFindings, err := iac.ScanRepository(ctx, opts.TargetDir, opts.Mode, nil)
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("IaC stage execution error: %v", err))
		}
		card.Findings = append(card.Findings, iacFindings...)
	}

	if (strings.TrimSpace(opts.ImageRef) != "" || strings.TrimSpace(opts.Container) != "") && hasStage("container") {
		ctrFindings, err := container.AuditContainerAndImage(ctx, opts.ImageRef, strings.TrimSpace(opts.Container), opts.Mode, nil, nil)
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("Container stage execution error: %v", err))
		}
		card.Findings = append(card.Findings, ctrFindings...)
		if strings.TrimSpace(opts.ImageRef) != "" {
			cosignFindings, _, cosignErr := provenance.VerifyContainerCosign(ctx, opts.ImageRef, opts.VerifyPubPath, opts.Mode, nil)
			if cosignErr != nil {
				stageErrors = append(stageErrors, fmt.Sprintf("Container cosign verification error: %v", cosignErr))
			}
			card.Findings = append(card.Findings, cosignFindings...)
		}
	}

	if opts.TargetDir != "" && hasStage("ai") {
		aiFindings, err := aisec.ScanRepository(opts.TargetDir, m.Language)
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("AI security stage execution error: %v", err))
		}
		card.Findings = append(card.Findings, aiFindings...)
	}

	if hasStage("continuous") && strings.TrimSpace(opts.SBOMPath) != "" {
		rescanG, rescanFindings, rescanSBOM, err := continuous.RescanCycloneDXSBOM(ctx, opts.SBOMPath, opts.OnlineEnrich, opts.Mode, nil)
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("Continuous SBOM re-scan error: %v", err))
		} else {
			card.Findings = append(card.Findings, rescanFindings...)
			if len(card.PackageGraph.Nodes) == 0 {
				card.PackageGraph = rescanG
			}
			if len(sbomBytes) == 0 {
				sbomBytes = rescanSBOM
			}
		}
	}

	var egressCancel context.CancelFunc
	var egressCh <-chan []types.EgressViolation
	if opts.BaseURL != "" && shouldMonitorEgress(opts.Stages, opts.PID, opts.Container) {
		var egressCtx context.Context
		egressCtx, egressCancel = context.WithCancel(ctx)
		egressCh = pentest.MonitorRuntimeEgress(egressCtx, pentest.EgressMonitorOptions{
			PID:           opts.PID,
			ContainerName: strings.TrimSpace(opts.Container),
			AllowedHosts:  collectAllowedEgressHosts(opts.BaseURL, opts.Config),
		})
	}

	var iastCollector *iast.Collector
	if hasStage("iast") || (m.Capabilities.IAST != nil && m.Capabilities.IAST.Enabled) {
		listenPort := 0
		if m.Capabilities.IAST != nil && m.Capabilities.IAST.ListenPort > 0 {
			listenPort = m.Capabilities.IAST.ListenPort
		}
		c, iastErr := iast.StartCollector(listenPort)
		if iastErr != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("IAST collector startup error: %v", iastErr))
		} else {
			if opts.Config.MockUpstreamPort > 0 {
				c.SetCanaryPort(opts.Config.MockUpstreamPort)
			}
			iastCollector = c
			fmt.Fprintf(os.Stderr, "IAST collector listening at %s\n", c.Endpoint())
		}
	}

	var dastTestedOps []string
	if opts.BaseURL != "" && hasStage("dast") {
		var authSess pentest.AuthSession
		if m.Capabilities.Auth != nil {
			sess, sessErr := pentest.AcquireAuthSession(opts.BaseURL, m)
			if sessErr != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not acquire DAST auth session: %v\n", sessErr)
			} else {
				authSess = sess
			}
		}
		dastOpts := buildDASTOptionsFromSession(opts.BaseURL, m, authSess, opts.Stages, opts.Mode)
		dastOpts.TargetDir = opts.TargetDir
		dastOpts.OpenAPISpecBytes = openAPIDoc
		if len(openAPIDoc) > 0 && openAPISource != "" {
			dastOpts.OpenAPIURL = openAPISource
		} else if len(openAPIDoc) == 0 && openAPIConfiguredMissing {
			dastOpts.OpenAPIURL = ""
		}
		dOutcome, err := dast.RunDASTSuiteWithOutcome(ctx, dastOpts, nil)
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("DAST stage execution error: %v", err))
		}
		card.Findings = append(card.Findings, dOutcome.Findings...)
		dastTestedOps = dOutcome.TestedOperationIDs
	}

	var ptOutcome pentest.PenTestSuiteOutcome
	if opts.BaseURL != "" && hasStage("pentest") {
		var err error
		ptOutcome, err = pentest.RunAutomatedPenTestSuiteWithOptions(ctx, pentest.PenTestOptions{
			BaseURL:       opts.BaseURL,
			Manifest:      m,
			CanaryPort:    opts.Config.MockUpstreamPort,
			TargetDir:     opts.TargetDir,
			ContainerName: containerName,
			Inventory:     &inv,
		})
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("Pen-Test stage execution error: %v", err))
		}
		card.PenTestResults = append(card.PenTestResults, ptOutcome.Results...)
	}

	if opts.BaseURL != "" && hasStage("abuse") {
		abuseResults, err := abuse.RunAbuseSuite(ctx, abuse.AbuseOptions{
			BaseURL:  opts.BaseURL,
			Manifest: m,
		})
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("Abuse stage execution error: %v", err))
		}
		card.AbuseResults = abuseResults
	}

	if (opts.BaseURL != "" || strings.TrimSpace(opts.TLSAddr) != "") && hasStage("infra") {
		infraChecks, infraFindings := infra.ScanTargetInfra(ctx, opts.BaseURL, m.Capabilities.Infra, strings.TrimSpace(opts.TLSAddr), opts.ExtraPorts)
		card.PenTestResults = append(card.PenTestResults, infraChecks...)
		card.Findings = append(card.Findings, infraFindings...)
	}

	if opts.BaseURL != "" && hasStage("load") {
		runLoadAndMemoryStage(ctx, m, opts.BaseURL, opts.LoadProfile, opts.Mode, opts.PID, strings.TrimSpace(opts.Container), opts.Warmup, opts.Cooldown, opts.Policy, &card, &stageErrors)
	}

	if egressCancel != nil {
		egressCancel()
		violations := <-egressCh
		card.EgressViolations = violations
		card.Findings = append(card.Findings, pentest.EgressViolationsToFindings(violations)...)
	}

	if iastCollector != nil {
		card.Findings = append(card.Findings, iastCollector.Findings()...)
		_ = iastCollector.Close()
	}

	dynamicStagesRun := opts.BaseURL != "" && (hasStage("dast") || hasStage("pentest"))
	card.Coverage = buildCoverageSummary(inv, dastTestedOps, ptOutcome, dynamicStagesRun)

	if hasStage("cnapp") {
		yamlBundle, cnappFindings, err := cnapp.GenerateAndAuditRuntimePolicies(opts.TargetDir, m, collectAllowedEgressHosts(opts.BaseURL, opts.Config))
		if err != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("CNAPP runtime policy stage error: %v", err))
		} else {
			cnappYAML = yamlBundle
			card.Findings = append(card.Findings, cnappFindings...)
		}
	}

	// Deduplicate SCA findings and pre-enrich with OWASP/ASVS/SLSA/LLM tags prior to waiver evaluation.
	card.Findings = graph.DeduplicateFindings(card.Findings)
	card, _ = compliance.EnrichAndSummarize(card, opts.Stages)

	var waiverErrs []string
	var waiverWarnings []string
	if opts.HasWaivers {
		now := time.Now().UTC()
		card, waiverErrs = policy.ApplySecurityWaivers(card, opts.Waivers, now)
		waiverWarnings = policy.CheckExpiringWaivers(opts.Waivers, now, opts.Policy.WaiverExpiryWarningDays)
	}

	// Prepare non-circular provenance metadata and validate signing/verification keys before writing scorecard.json.
	immutableSubjects := make(map[string][]byte)
	if sarifBytes, sarifErr := report.GenerateSARIFReport(card); sarifErr == nil && len(sarifBytes) > 0 {
		immutableSubjects["results.sarif"] = sarifBytes
	}
	if len(sbomBytes) > 0 {
		immutableSubjects["sbom.cdx.json"] = sbomBytes
	}
	if len(cnappYAML) > 0 {
		immutableSubjects["cnapp-runtime-policies.yaml"] = cnappYAML
	}

	var privKey []byte
	if len(immutableSubjects) > 0 {
		preStmt, digests, provErr := provenance.BuildSLSAStatement(immutableSubjects, opts.TargetDir, provenance.DefaultBuilderID, opts.ImageRef)
		if provErr != nil {
			stageErrors = append(stageErrors, fmt.Sprintf("SLSA provenance build error: %v", provErr))
		} else {
			provSummary := &types.ProvenanceSummary{
				StatementPath:  "provenance.intoto.jsonl",
				SubjectDigests: digests,
				BuilderID:      provenance.DefaultBuilderID,
			}
			if len(sbomBytes) > 0 {
				provSummary.SBOMPath = "sbom.cdx.json"
			}
			if strings.TrimSpace(opts.SignKeyPath) != "" {
				loadedPriv, kErr := readKeyFileCapped(opts.SignKeyPath, maxOpenAPIDocBytes)
				if kErr != nil {
					stageErrors = append(stageErrors, fmt.Sprintf("Read signing key %s: %v", opts.SignKeyPath, kErr))
				} else {
					privKey = loadedPriv
					preSig, sErr := provenance.SignDSSE(provenance.DefaultPayloadType, preStmt, privKey)
					if sErr != nil {
						stageErrors = append(stageErrors, fmt.Sprintf("DSSE signing failed: %v", sErr))
					} else {
						provSummary.Signed = true
						provSummary.SignaturePath = "provenance.intoto.sig.json"
						if strings.TrimSpace(opts.VerifyPubPath) != "" {
							pubKey, pErr := readKeyFileCapped(opts.VerifyPubPath, maxOpenAPIDocBytes)
							if pErr != nil {
								stageErrors = append(stageErrors, fmt.Sprintf("Read verify public key %s: %v", opts.VerifyPubPath, pErr))
							} else if _, vErr := provenance.VerifyDSSE(preSig, pubKey); vErr != nil {
								stageErrors = append(stageErrors, fmt.Sprintf("DSSE verification failed: %v", vErr))
							} else {
								provSummary.Verified = true
							}
						} else {
							provSummary.Verified = true
						}
					}
				}
			}
			card.Provenance = provSummary
		}
	}

	// Re-summarize compliance posture AFTER waivers and provenance verification so waived findings
	// are not counted as failing and unverified signed provenance fails DSO-12/A08:2021/SLSA-BUILD-L2.
	card, _ = compliance.EnrichAndSummarize(card, opts.Stages)

	polRes := policy.EvaluateSecurityPolicy(card, opts.Policy)
	if len(waiverWarnings) > 0 {
		polRes.Warnings = append(polRes.Warnings, waiverWarnings...)
	}
	if len(waiverErrs) > 0 {
		polRes.Passed = false
		polRes.Violations = append(polRes.Violations, waiverErrs...)
	}
	if len(stageErrors) > 0 {
		polRes.Passed = false
		polRes.Violations = append(polRes.Violations, stageErrors...)
	}

	extra := report.ExtraBundleArtifacts{
		SBOM:              sbomBytes,
		CNAPPPoliciesYAML: cnappYAML,
	}

	targetOutDir := filepath.Join(opts.OutputDir, card.TargetName)
	paths, err := report.WriteReportBundleWithArtifacts(targetOutDir, card, polRes, extra)
	if err != nil {
		return card, polRes, paths, err
	}

	if opts.TargetDir != "" {
		regoDenies, regoWarnings, regoErr := policy.RunOptionalRegoPolicies(ctx, opts.TargetDir, paths.ScorecardPath, opts.Mode, nil)
		if regoErr != nil {
			polRes.Passed = false
			polRes.Violations = append(polRes.Violations, fmt.Sprintf("Rego policy execution error: %v", regoErr))
		}
		if len(regoWarnings) > 0 {
			polRes.Warnings = append(polRes.Warnings, regoWarnings...)
		}
		if len(regoDenies) > 0 {
			polRes.Passed = false
			polRes.Violations = append(polRes.Violations, regoDenies...)
		}
		if regoErr != nil || len(regoDenies) > 0 || len(regoWarnings) > 0 {
			paths, err = report.WriteReportBundleWithArtifacts(targetOutDir, card, polRes, extra)
			if err != nil {
				return card, polRes, paths, err
			}
		}
	}

	// Build and write SLSA v1.0 provenance (and optional Ed25519 DSSE signature) over the exact
	// final on-disk bundle bytes so scorecard.json digest matches byte-for-byte.
	finalSubjects := make(map[string][]byte)
	if scOnDisk, readErr := os.ReadFile(paths.ScorecardPath); readErr == nil && len(scOnDisk) > 0 {
		finalSubjects["scorecard.json"] = scOnDisk
	}
	if sarifOnDisk, readErr := os.ReadFile(paths.SARIFPath); readErr == nil && len(sarifOnDisk) > 0 {
		finalSubjects["results.sarif"] = sarifOnDisk
	}
	if paths.SBOMPath != "" {
		if sbomOnDisk, readErr := os.ReadFile(paths.SBOMPath); readErr == nil && len(sbomOnDisk) > 0 {
			finalSubjects["sbom.cdx.json"] = sbomOnDisk
		}
	}
	if paths.CNAPPPath != "" {
		if cnappOnDisk, readErr := os.ReadFile(paths.CNAPPPath); readErr == nil && len(cnappOnDisk) > 0 {
			finalSubjects["cnapp-runtime-policies.yaml"] = cnappOnDisk
		}
	}

	if len(finalSubjects) > 0 {
		stmtBytes, _, provErr := provenance.BuildSLSAStatement(finalSubjects, opts.TargetDir, provenance.DefaultBuilderID, opts.ImageRef)
		if provErr != nil {
			return card, polRes, paths, fmt.Errorf("build final SLSA provenance: %w", provErr)
		}
		paths.ProvenancePath = filepath.Join(targetOutDir, "provenance.intoto.jsonl")
		if err := os.WriteFile(paths.ProvenancePath, stmtBytes, 0o644); err != nil {
			return card, polRes, paths, err
		}
		if len(privKey) > 0 && card.Provenance != nil && card.Provenance.Signed {
			sigBytes, sErr := provenance.SignDSSE(provenance.DefaultPayloadType, stmtBytes, privKey)
			if sErr != nil {
				return card, polRes, paths, fmt.Errorf("sign final SLSA provenance: %w", sErr)
			}
			paths.SignaturePath = filepath.Join(targetOutDir, "provenance.intoto.sig.json")
			if err := os.WriteFile(paths.SignaturePath, sigBytes, 0o644); err != nil {
				return card, polRes, paths, err
			}
		}
	}

	return card, polRes, paths, nil
}

func main() {
	cfg := config.LoadConfig(os.Getenv)

	defaultPID, _ := strconv.Atoi(strings.TrimSpace(os.Getenv("CONFORMANCE_TARGET_PID")))
	targetFlag := flag.String("target", "", "Path to target boilerplate source repository")
	urlFlag := flag.String("url", cfg.BaseURL, "Running boilerplate Base URL")
	manifestFlag := flag.String("manifest", "", "Path to boilerplate.manifest.json")
	stagesFlag := flag.String("stages", "supplychain,sast,graph,dast,pentest,abuse,load", "Comma-separated stages to execute (supplychain,sast,leak-sast,graph,source-graph,iac,container,ai,dast,pentest,abuse,iast,infra,load,cnapp,continuous,all)")
	profileFlag := flag.String("profile", string(load.ProfileBaseline), "k6 load profile (baseline|stress|soak)")
	outputFlag := flag.String("output", "reports", "Output directory for report bundle")
	modeFlag := flag.String("mode", string(runner.ModeAuto), "Tool execution mode (auto|docker|local)")
	imageFlag := flag.String("image", "", "Optional container image reference to scan with Trivy/container/cosign")
	policyFlag := flag.String("policy", "", "Optional path to custom security policy JSON file")
	waiversFlag := flag.String("waivers", "", "Optional path to expiring security waivers JSON file")
	containerFlag := flag.String("container", os.Getenv("CONFORMANCE_TARGET_CONTAINER"), "Optional Docker container name/ID to sample for memory leak detection and container posture checks")
	pidFlag := flag.Int("pid", defaultPID, "Optional host process PID to sample for memory leak detection")
	onlineEnrichFlag := flag.Bool("online-enrich", false, "Enable online package age and EPSS CVE enrichment")
	warmupFlag := flag.Duration("warmup", 0, "Memory soak warmup window (default 5s on baseline/stress, 20s on soak)")
	cooldownFlag := flag.Duration("cooldown", 0, "Memory soak cooldown window (default 5s on baseline/stress, 30s on soak)")
	sbomFlag := flag.String("sbom", "", "Optional path to existing CycloneDX SBOM JSON file for continuous re-scan")
	signKeyFlag := flag.String("sign-key", "", "Optional path to Ed25519 private key file (hex or PEM) for signing SLSA provenance")
	verifyPubFlag := flag.String("verify-pub", "", "Optional path to Ed25519 public key file (hex or PEM) for verifying SLSA provenance")
	tlsAddrFlag := flag.String("tls-addr", "", "Optional host:port override for TLS/SSL posture checks in the infra stage")
	infraPortsFlag := flag.String("infra-ports", "", "Optional comma-separated extra TCP ports to probe in the infra stage")
	flag.Parse()

	var warmupSet, cooldownSet bool
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "warmup":
			warmupSet = true
		case "cooldown":
			cooldownSet = true
		}
	})
	loadProfile := load.LoadProfile(*profileFlag)
	warmupDur, cooldownDur := resolvePhaseDurations(loadProfile, warmupSet, cooldownSet, *warmupFlag, *cooldownFlag)

	targetDir := strings.TrimSpace(*targetFlag)
	if targetDir != "" {
		absTarget, err := filepath.Abs(targetDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid --target path %q: %v\n", targetDir, err)
			os.Exit(2)
		}
		if info, sErr := os.Stat(absTarget); sErr != nil || !info.IsDir() {
			fmt.Fprintf(os.Stderr, "Target directory %q does not exist or is not a directory\n", absTarget)
			os.Exit(2)
		}
		targetDir = absTarget
	}

	stages := parseStages(*stagesFlag)

	var m types.BoilerplateManifest
	if *manifestFlag != "" {
		loaded, err := manifest.LoadManifest(*manifestFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading manifest %s: %v\n", *manifestFlag, err)
			os.Exit(2)
		}
		m = loaded
	} else if targetDir != "" {
		candidate := filepath.Join(targetDir, "boilerplate.manifest.json")
		loaded, err := manifest.LoadManifest(candidate)
		if err == nil {
			m = loaded
		} else if errors.Is(err, os.ErrNotExist) {
			m = types.BoilerplateManifest{
				Name:     filepath.Base(targetDir),
				Language: detectRepoLanguage(targetDir),
				Capabilities: types.ManifestCapabilities{
					Health: types.EndpointSpec{Method: "GET", Path: "/health"},
				},
			}
		} else {
			fmt.Fprintf(os.Stderr, "Error loading manifest %s: %v\n", candidate, err)
			os.Exit(2)
		}
	} else {
		m = types.BoilerplateManifest{
			Name:     "target-boilerplate",
			Language: types.LangGo,
			Capabilities: types.ManifestCapabilities{
				Health: types.EndpointSpec{Method: "GET", Path: "/health"},
			},
		}
	}

	pol := policy.StrictSecurityPolicy()
	if strings.TrimSpace(*policyFlag) != "" {
		loadedPol, err := policy.LoadPolicyFile(*policyFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading policy %s: %v\n", *policyFlag, err)
			os.Exit(2)
		}
		pol = loadedPol
	}

	var waiverFile types.WaiverFile
	hasWaivers := false
	if strings.TrimSpace(*waiversFlag) != "" {
		loadedWaivers, err := policy.LoadWaiverFile(*waiversFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading waivers %s: %v\n", *waiversFlag, err)
			os.Exit(2)
		}
		waiverFile = loadedWaivers
		hasWaivers = true
	} else if targetDir != "" {
		defaultWaivers := filepath.Join(targetDir, ".conformance-waivers.json")
		if _, err := os.Stat(defaultWaivers); err == nil {
			loadedWaivers, wErr := policy.LoadWaiverFile(defaultWaivers)
			if wErr != nil {
				fmt.Fprintf(os.Stderr, "Error loading waivers %s: %v\n", defaultWaivers, wErr)
				os.Exit(2)
			}
			waiverFile = loadedWaivers
			hasWaivers = true
		}
	}

	card, polRes, paths, err := runAuditPipeline(context.Background(), auditRunOptions{
		TargetDir:     targetDir,
		BaseURL:       *urlFlag,
		Manifest:      m,
		Stages:        stages,
		LoadProfile:   loadProfile,
		OutputDir:     *outputFlag,
		Mode:          runner.ExecutionMode(*modeFlag),
		ImageRef:      *imageFlag,
		Container:     *containerFlag,
		PID:           *pidFlag,
		OnlineEnrich:  *onlineEnrichFlag,
		Warmup:        warmupDur,
		Cooldown:      cooldownDur,
		Policy:        pol,
		Waivers:       waiverFile,
		HasWaivers:    hasWaivers,
		Config:        cfg,
		SBOMPath:      *sbomFlag,
		SignKeyPath:   *signKeyFlag,
		VerifyPubPath: *verifyPubFlag,
		TLSAddr:       *tlsAddrFlag,
		ExtraPorts:    parseExtraPorts(*infraPortsFlag),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error writing report bundle: %v\n", err)
		os.Exit(2)
	}

	fmt.Printf("Report bundle generated for %s:\n", card.TargetName)
	fmt.Printf("  Scorecard:  %s\n", paths.ScorecardPath)
	fmt.Printf("  Checksum:   %s\n", paths.ChecksumPath)
	fmt.Printf("  SARIF 2.1:  %s\n", paths.SARIFPath)
	fmt.Printf("  Mermaid:    %s\n", paths.MermaidPath)
	fmt.Printf("  Dashboard:  %s\n", paths.HTMLPath)
	if paths.SBOMPath != "" {
		fmt.Printf("  SBOM:       %s\n", paths.SBOMPath)
	}
	if paths.CNAPPPath != "" {
		fmt.Printf("  CNAPP YAML: %s\n", paths.CNAPPPath)
	}
	if paths.ProvenancePath != "" {
		fmt.Printf("  Provenance: %s\n", paths.ProvenancePath)
	}
	if paths.SignaturePath != "" {
		fmt.Printf("  Signature:  %s\n", paths.SignaturePath)
	}

	if len(polRes.Warnings) > 0 {
		fmt.Fprintf(os.Stderr, "Policy evaluation warnings (%d):\n", len(polRes.Warnings))
		for _, w := range polRes.Warnings {
			fmt.Fprintf(os.Stderr, "  ! %s\n", w)
		}
	}

	if !polRes.Passed {
		fmt.Fprintf(os.Stderr, "Policy evaluation FAILED (%d violations):\n", len(polRes.Violations))
		for _, v := range polRes.Violations {
			fmt.Fprintf(os.Stderr, "  - %s\n", v)
		}
		os.Exit(1)
	}
}
