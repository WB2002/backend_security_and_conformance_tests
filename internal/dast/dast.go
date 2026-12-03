package dast

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/inventory"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

type zapDoc struct {
	Site []struct {
		Name   string `json:"@name"`
		Alerts []struct {
			PluginID  string `json:"pluginid"`
			Alert     string `json:"alert"`
			RiskCode  string `json:"riskcode"`
			Desc      string `json:"desc"`
			CWEID     string `json:"cweid"`
			Instances []struct {
				URI    string `json:"uri"`
				Method string `json:"method"`
			} `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

func mapZAPRiskCode(code string) types.Severity {
	switch strings.TrimSpace(code) {
	case "3":
		return types.SeverityHigh
	case "2":
		return types.SeverityMedium
	case "1":
		return types.SeverityLow
	default:
		return types.SeverityInfo
	}
}

func ParseZAPJSONOutput(rawJSON []byte) ([]types.SecurityFinding, error) {
	if len(strings.TrimSpace(string(rawJSON))) == 0 {
		return nil, nil
	}
	var doc zapDoc
	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		return nil, fmt.Errorf("parse zap json: %w", err)
	}
	var findings []types.SecurityFinding
	for _, s := range doc.Site {
		for i, a := range s.Alerts {
			endpoint := s.Name
			if len(a.Instances) > 0 {
				inst := a.Instances[0]
				if inst.Method != "" {
					endpoint = fmt.Sprintf("%s %s", inst.Method, inst.URI)
				} else {
					endpoint = inst.URI
				}
			}
			cwe := ""
			if a.CWEID != "" && a.CWEID != "-1" && a.CWEID != "0" {
				cwe = "CWE-" + a.CWEID
			}
			findings = append(findings, types.SecurityFinding{
				ID:          fmt.Sprintf("zap-%s-%d", a.PluginID, i+1),
				Category:    types.CategoryDAST,
				Tool:        "zap",
				Severity:    mapZAPRiskCode(a.RiskCode),
				Title:       a.Alert,
				Description: a.Desc,
				Endpoint:    endpoint,
				CWE:         cwe,
			})
		}
	}
	return findings, nil
}

type nucleiLine struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name        string `json:"name"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
	} `json:"info"`
	MatchedAt string `json:"matched-at"`
}

func mapNucleiSeverity(raw string) types.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return types.SeverityCritical
	case "high":
		return types.SeverityHigh
	case "medium":
		return types.SeverityMedium
	case "low":
		return types.SeverityLow
	default:
		return types.SeverityInfo
	}
}

func ParseNucleiJSONLOutput(rawJSONL []byte) ([]types.SecurityFinding, error) {
	scanner := bufio.NewScanner(bytes.NewReader(rawJSONL))
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	var findings []types.SecurityFinding
	idx := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var item nucleiLine
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			return nil, fmt.Errorf("parse nuclei jsonl line: %w", err)
		}
		idx++
		findings = append(findings, types.SecurityFinding{
			ID:          fmt.Sprintf("nuclei-%s-%d", item.TemplateID, idx),
			Category:    types.CategoryDAST,
			Tool:        "nuclei",
			Severity:    mapNucleiSeverity(item.Info.Severity),
			Title:       item.Info.Name,
			Description: item.Info.Description,
			Endpoint:    item.MatchedAt,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan nuclei jsonl: %w", err)
	}
	return findings, nil
}

var schemathesisHeaderRe = regexp.MustCompile(`(?m)^_\s+([A-Z]+\s+\S+)\s+_$`)

func ParseSchemathesisOutput(stdout string, exitCode int) []types.SecurityFinding {
	if exitCode == 0 && !strings.Contains(stdout, "=== FAILURES ===") {
		return nil
	}
	matches := schemathesisHeaderRe.FindAllStringSubmatch(stdout, -1)
	var findings []types.SecurityFinding
	for i, m := range matches {
		ep := strings.TrimSpace(m[1])
		findings = append(findings, types.SecurityFinding{
			ID:          fmt.Sprintf("schemathesis-%d", i+1),
			Category:    types.CategoryDAST,
			Tool:        "schemathesis",
			Severity:    types.SeverityHigh,
			Title:       fmt.Sprintf("OpenAPI fuzzing failure on %s", ep),
			Description: "Schemathesis property-based API fuzzing triggered a 5xx or schema conformance error",
			Endpoint:    ep,
		})
	}
	if len(findings) == 0 && exitCode != 0 {
		findings = append(findings, types.SecurityFinding{
			ID:          "schemathesis-1",
			Category:    types.CategoryDAST,
			Tool:        "schemathesis",
			Severity:    types.SeverityHigh,
			Title:       "OpenAPI Schemathesis fuzzing failure",
			Description: strings.TrimSpace(stdout),
		})
	}
	return findings
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Text    string `xml:",chardata"`
}

type junitTestCase struct {
	Name      string         `xml:"name,attr"`
	Classname string         `xml:"classname,attr"`
	Failures  []junitFailure `xml:"failure"`
	Errors    []junitFailure `xml:"error"`
	Skipped   []struct{}     `xml:"skipped"`
}

type junitTestSuite struct {
	Name       string           `xml:"name,attr"`
	TestCases  []junitTestCase  `xml:"testcase"`
	TestSuites []junitTestSuite `xml:"testsuite"`
}

type junitDocument struct {
	XMLName    xml.Name
	TestSuites []junitTestSuite `xml:"testsuite"`
	TestCases  []junitTestCase  `xml:"testcase"`
}

var junitOperationRe = regexp.MustCompile(`(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\s+([^\s\]]+)`)

func collectJUnitTestCases(doc junitDocument) []junitTestCase {
	var cases []junitTestCase
	cases = append(cases, doc.TestCases...)
	var walk func(suites []junitTestSuite)
	walk = func(suites []junitTestSuite) {
		for _, s := range suites {
			cases = append(cases, s.TestCases...)
			if len(s.TestSuites) > 0 {
				walk(s.TestSuites)
			}
		}
	}
	walk(doc.TestSuites)
	return cases
}

func extractJUnitOperationKey(name string) string {
	m := junitOperationRe.FindStringSubmatch(strings.TrimSpace(name))
	if len(m) != 3 {
		return ""
	}
	rawPath := m[2]
	if isHTTPURL(rawPath) {
		if u, err := url.Parse(rawPath); err == nil && u.Path != "" {
			rawPath = u.Path
		}
	}
	return inventory.OperationKey(m[1], rawPath)
}

func formatJUnitFailureDescription(failures, errors []junitFailure) string {
	var parts []string
	seen := make(map[string]struct{})
	addPart := func(s string) {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return
		}
		if _, ok := seen[trimmed]; ok {
			return
		}
		seen[trimmed] = struct{}{}
		parts = append(parts, trimmed)
	}
	for _, f := range failures {
		addPart(f.Message)
		addPart(f.Text)
	}
	for _, e := range errors {
		addPart(e.Message)
		addPart(e.Text)
	}
	if len(parts) == 0 {
		return "Schemathesis property-based API fuzzing triggered a 5xx or schema conformance error"
	}
	return strings.Join(parts, ": ")
}

// ParseSchemathesisJUnitXML parses Schemathesis JUnit XML (<testsuites> or <testsuite> root),
// returning high-severity findings for failed/errored testcases and sorted canonical operation keys.
func ParseSchemathesisJUnitXML(rawXML []byte) ([]types.SecurityFinding, []string, error) {
	if len(bytes.TrimSpace(rawXML)) == 0 {
		return nil, nil, nil
	}
	var doc junitDocument
	if err := xml.Unmarshal(rawXML, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse schemathesis junit xml: %w", err)
	}
	if doc.XMLName.Local != "testsuites" && doc.XMLName.Local != "testsuite" {
		return nil, nil, fmt.Errorf("parse schemathesis junit xml: unexpected root element %q", doc.XMLName.Local)
	}

	var findings []types.SecurityFinding
	opSet := make(map[string]struct{})
	for _, tc := range collectJUnitTestCases(doc) {
		opKey := extractJUnitOperationKey(tc.Name)
		if opKey != "" && len(tc.Skipped) == 0 {
			opSet[opKey] = struct{}{}
		}
		if len(tc.Failures) == 0 && len(tc.Errors) == 0 {
			continue
		}
		endpoint := opKey
		if endpoint == "" {
			endpoint = strings.TrimSpace(tc.Name)
		}
		findings = append(findings, types.SecurityFinding{
			ID:          fmt.Sprintf("schemathesis-%d", len(findings)+1),
			Category:    types.CategoryDAST,
			Tool:        "schemathesis",
			Severity:    types.SeverityHigh,
			Title:       fmt.Sprintf("OpenAPI fuzzing failure on %s", endpoint),
			Description: formatJUnitFailureDescription(tc.Failures, tc.Errors),
			Endpoint:    endpoint,
			CWE:         "CWE-755",
		})
	}

	testedOps := make([]string, 0, len(opSet))
	for op := range opSet {
		testedOps = append(testedOps, op)
	}
	sort.Strings(testedOps)
	return findings, testedOps, nil
}

type DASTOptions struct {
	BaseURL          string
	OpenAPIURL       string
	TargetDir        string
	OpenAPISpecBytes []byte
	BearerToken      string
	CookieHeader     string
	ExtraHeaders     map[string]string
	RequireOpenAPI   bool
	Mode             runner.ExecutionMode
}

type DASTSuiteOutcome struct {
	Findings              []types.SecurityFinding
	TestedOperationIDs    []string
	ResolvedOpenAPISource string
}

type headerPair struct {
	Name  string
	Value string
}

func collectSessionHeaders(opts DASTOptions) []headerPair {
	var headers []headerPair
	if strings.TrimSpace(opts.BearerToken) != "" {
		headers = append(headers, headerPair{Name: "Authorization", Value: "Bearer " + opts.BearerToken})
	}
	if strings.TrimSpace(opts.CookieHeader) != "" {
		headers = append(headers, headerPair{Name: "Cookie", Value: opts.CookieHeader})
	}
	if len(opts.ExtraHeaders) > 0 {
		keys := make([]string, 0, len(opts.ExtraHeaders))
		for k := range opts.ExtraHeaders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := strings.TrimSpace(opts.ExtraHeaders[k])
			if strings.TrimSpace(k) == "" || v == "" {
				continue
			}
			headers = append(headers, headerPair{Name: strings.TrimSpace(k), Value: v})
		}
	}
	return headers
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildZAPReplacerConfig(opts DASTOptions) string {
	var extra []headerPair
	if strings.TrimSpace(opts.CookieHeader) != "" {
		extra = append(extra, headerPair{Name: "Cookie", Value: opts.CookieHeader})
	}
	if len(opts.ExtraHeaders) > 0 {
		keys := make([]string, 0, len(opts.ExtraHeaders))
		for k := range opts.ExtraHeaders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := strings.TrimSpace(opts.ExtraHeaders[k])
			if strings.TrimSpace(k) == "" || v == "" {
				continue
			}
			extra = append(extra, headerPair{Name: strings.TrimSpace(k), Value: v})
		}
	}
	if len(extra) == 0 {
		return ""
	}
	var parts []string
	for idx, h := range extra {
		parts = append(parts,
			fmt.Sprintf("-config replacer.full_list(%d).description=auth-header-%d", idx, idx),
			fmt.Sprintf("-config replacer.full_list(%d).enabled=true", idx),
			fmt.Sprintf("-config replacer.full_list(%d).matchtype=REQ_HEADER", idx),
			fmt.Sprintf("-config %s", shellSingleQuote(fmt.Sprintf("replacer.full_list(%d).matchstr=%s", idx, h.Name))),
			fmt.Sprintf("-config replacer.full_list(%d).regex=false", idx),
			fmt.Sprintf("-config %s", shellSingleQuote(fmt.Sprintf("replacer.full_list(%d).replacement=%s", idx, h.Value))),
		)
	}
	return strings.Join(parts, " ")
}

var openAPICandidatePaths = []string{
	"/openapi.json",
	"/api/openapi.json",
	"/swagger/doc.json",
	"/api-json",
	"/docs/openapi.json",
}

func DiscoverOpenAPIURL(baseURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return ""
	}
	client := &http.Client{Timeout: 3 * time.Second}
	for _, path := range openAPICandidatePaths {
		resp, err := client.Get(trimmed + path)
		if err != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		body := string(raw)
		if strings.Contains(body, `"openapi"`) || strings.Contains(body, `"swagger"`) ||
			strings.Contains(body, "openapi:") || strings.Contains(body, "swagger:") {
			return path
		}
	}
	return ""
}

func isHTTPURL(raw string) bool {
	return strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://")
}

func resolveHTTPURL(baseURL, raw string) string {
	full := raw
	if !isHTTPURL(full) {
		if !strings.HasPrefix(full, "/") {
			full = "/" + full
		}
		full = strings.TrimRight(baseURL, "/") + full
	}
	return full
}

func writeStagedSpec(outDir string, specBytes []byte) (string, error) {
	specPath := filepath.Join(outDir, "openapi-spec")
	if err := os.WriteFile(specPath, specBytes, 0o644); err != nil {
		return "", fmt.Errorf("stage openapi spec: %w", err)
	}
	return specPath, nil
}

func RunDASTSuite(ctx context.Context, baseURL string, openapiURL string, mode runner.ExecutionMode, execFn runner.CommandExecutor) ([]types.SecurityFinding, error) {
	return RunDASTSuiteWithOptions(ctx, DASTOptions{
		BaseURL:    baseURL,
		OpenAPIURL: openapiURL,
		Mode:       mode,
	}, execFn)
}

func RunDASTSuiteWithOptions(ctx context.Context, opts DASTOptions, execFn runner.CommandExecutor) ([]types.SecurityFinding, error) {
	outcome, err := RunDASTSuiteWithOutcome(ctx, opts, execFn)
	return outcome.Findings, err
}

func RunDASTSuiteWithOutcome(ctx context.Context, opts DASTOptions, execFn runner.CommandExecutor) (DASTSuiteOutcome, error) {
	var outcome DASTSuiteOutcome
	var all []types.SecurityFinding

	targetURLFor := func(tool runner.ToolName, raw string) string {
		u := strings.TrimRight(raw, "/")
		if runner.ResolveEffectiveMode(opts.Mode, tool) == runner.ModeDocker {
			return runner.RewriteURLForDocker(u)
		}
		return u
	}

	resolvedOpenAPI := strings.TrimSpace(opts.OpenAPIURL)
	if resolvedOpenAPI == "" {
		resolvedOpenAPI = DiscoverOpenAPIURL(opts.BaseURL)
	}

	specBytes := opts.OpenAPISpecBytes
	if len(specBytes) == 0 && strings.TrimSpace(opts.TargetDir) != "" &&
		(resolvedOpenAPI == "" || (!isHTTPURL(resolvedOpenAPI) && !strings.HasPrefix(resolvedOpenAPI, "/"))) {
		if doc, src, _, loadErr := inventory.LoadOpenAPISpec(ctx, inventory.LoadOpenAPIOptions{
			TargetDir:     opts.TargetDir,
			ConfiguredURL: resolvedOpenAPI,
		}); loadErr == nil && len(bytes.TrimSpace(doc)) > 0 {
			specBytes = doc
			if resolvedOpenAPI == "" {
				resolvedOpenAPI = src
			}
		}
	}

	hasHTTPPath := isHTTPURL(resolvedOpenAPI) || strings.HasPrefix(resolvedOpenAPI, "/")
	useStagedSpec := !hasHTTPPath && len(specBytes) > 0
	hasOpenAPI := useStagedSpec || resolvedOpenAPI != ""

	if useStagedSpec {
		if resolvedOpenAPI != "" {
			outcome.ResolvedOpenAPISource = resolvedOpenAPI
		} else {
			outcome.ResolvedOpenAPISource = "local-openapi-spec"
		}
	} else if resolvedOpenAPI != "" {
		outcome.ResolvedOpenAPISource = resolveHTTPURL(opts.BaseURL, resolvedOpenAPI)
	}

	openAPIFor := func(tool runner.ToolName) string {
		if resolvedOpenAPI == "" {
			return ""
		}
		return targetURLFor(tool, resolveHTTPURL(opts.BaseURL, resolvedOpenAPI))
	}

	sessionHeaders := collectSessionHeaders(opts)

	nucleiArgs := []string{"-u", targetURLFor(runner.ToolNuclei, opts.BaseURL), "-tags", "cve,misconfig,exposure,token,api,jwt", "-jsonl", "-silent"}
	for _, h := range sessionHeaders {
		nucleiArgs = append(nucleiArgs, "-H", fmt.Sprintf("%s: %s", h.Name, h.Value))
	}

	nucleiRes, err := runner.RunTool(ctx, runner.ToolInvocationOptions{
		Tool:             runner.ToolNuclei,
		Args:             nucleiArgs,
		Mode:             opts.Mode,
		AllowedExitCodes: []int{0, 1},
	}, execFn)
	if err != nil {
		return DASTSuiteOutcome{}, fmt.Errorf("nuclei execution failed: %w", err)
	}
	if strings.TrimSpace(nucleiRes.Stdout) != "" {
		f, pErr := ParseNucleiJSONLOutput([]byte(nucleiRes.Stdout))
		if pErr != nil {
			return DASTSuiteOutcome{}, pErr
		}
		all = append(all, f...)
	}

	if hasOpenAPI {
		parentDir, outDir, tErr := runner.CreateIsolatedWorkDir("zap-conformance-")
		if tErr != nil {
			return DASTSuiteOutcome{}, tErr
		}
		defer os.RemoveAll(parentDir)

		zapReportFile := filepath.Join(outDir, "zap-report.json")
		zapReportArg := zapReportFile
		zapTarget := openAPIFor(runner.ToolZAP)
		zapDocker := runner.ResolveEffectiveMode(opts.Mode, runner.ToolZAP) == runner.ModeDocker
		if zapDocker {
			zapReportArg = "zap-report.json" // written inside /zap/wrk
		}
		if useStagedSpec {
			stagedZAPPath, sErr := writeStagedSpec(outDir, specBytes)
			if sErr != nil {
				return DASTSuiteOutcome{}, sErr
			}
			if zapDocker {
				zapTarget = "/zap/wrk/openapi-spec"
			} else {
				zapTarget = stagedZAPPath
			}
		}

		var zapEnv []string
		if strings.TrimSpace(opts.BearerToken) != "" {
			zapEnv = []string{
				"ZAP_AUTH_HEADER=Authorization",
				"ZAP_AUTH_HEADER_VALUE=Bearer " + opts.BearerToken,
			}
		} else if strings.TrimSpace(opts.CookieHeader) != "" {
			zapEnv = []string{
				"ZAP_AUTH_HEADER=Cookie",
				"ZAP_AUTH_HEADER_VALUE=" + opts.CookieHeader,
			}
		}

		zapArgs := []string{"zap-api-scan.py", "-t", zapTarget, "-f", "openapi", "-J", zapReportArg}
		if replacerCfg := buildZAPReplacerConfig(opts); replacerCfg != "" {
			zapArgs = append(zapArgs, "-z", replacerCfg)
		}

		zapRes, zErr := runner.RunTool(ctx, runner.ToolInvocationOptions{
			Tool:             runner.ToolZAP,
			Args:             zapArgs,
			WorkDir:          outDir,
			Mode:             opts.Mode,
			Env:              zapEnv,
			AllowedExitCodes: []int{0, 1, 2},
		}, execFn)
		if zErr != nil {
			return DASTSuiteOutcome{}, fmt.Errorf("zap execution failed: %w", zErr)
		}
		rawZAP, readErr := os.ReadFile(zapReportFile)
		if readErr != nil || len(rawZAP) == 0 {
			rawZAP = []byte(zapRes.Stdout)
		}
		if len(strings.TrimSpace(string(rawZAP))) > 0 {
			f, pErr := ParseZAPJSONOutput(rawZAP)
			if pErr != nil {
				return DASTSuiteOutcome{}, pErr
			}
			all = append(all, f...)
		}

		schemaParentDir, schemaOutDir, sWorkErr := runner.CreateIsolatedWorkDir("schemathesis-conformance-")
		if sWorkErr != nil {
			return DASTSuiteOutcome{}, sWorkErr
		}
		defer os.RemoveAll(schemaParentDir)

		schemaReportFile := filepath.Join(schemaOutDir, "schemathesis-junit.xml")
		schemaReportArg := schemaReportFile
		schemaDocker := runner.ResolveEffectiveMode(opts.Mode, runner.ToolSchemathesis) == runner.ModeDocker
		if schemaDocker {
			schemaReportArg = "/out/schemathesis-junit.xml"
		}

		var schemaArgs []string
		if useStagedSpec {
			stagedSchemaPath, sErr := writeStagedSpec(schemaOutDir, specBytes)
			if sErr != nil {
				return DASTSuiteOutcome{}, sErr
			}
			schemaTarget := stagedSchemaPath
			if schemaDocker {
				schemaTarget = "/out/openapi-spec"
			}
			schemaArgs = []string{
				"run", schemaTarget,
				"--base-url", targetURLFor(runner.ToolSchemathesis, opts.BaseURL),
				"--checks", "all",
				"--stateful=links",
				"--junit-xml=" + schemaReportArg,
			}
		} else {
			schemaArgs = []string{
				"run", openAPIFor(runner.ToolSchemathesis),
				"--checks", "all",
				"--stateful=links",
				"--junit-xml=" + schemaReportArg,
			}
		}
		for _, h := range sessionHeaders {
			schemaArgs = append(schemaArgs, "-H", fmt.Sprintf("%s: %s", h.Name, h.Value))
		}

		schemaRes, sErr := runner.RunTool(ctx, runner.ToolInvocationOptions{
			Tool:             runner.ToolSchemathesis,
			Args:             schemaArgs,
			WorkDir:          schemaOutDir,
			Mode:             opts.Mode,
			AllowedExitCodes: []int{0, 1},
		}, execFn)
		if sErr != nil {
			return DASTSuiteOutcome{}, fmt.Errorf("schemathesis execution failed: %w", sErr)
		}
		rawJUnit, junitReadErr := os.ReadFile(schemaReportFile)
		if junitReadErr == nil && len(bytes.TrimSpace(rawJUnit)) > 0 {
			junitFindings, testedOps, pErr := ParseSchemathesisJUnitXML(rawJUnit)
			if pErr != nil {
				return DASTSuiteOutcome{}, pErr
			}
			all = append(all, junitFindings...)
			outcome.TestedOperationIDs = testedOps
			if len(junitFindings) == 0 && schemaRes.ExitCode != 0 {
				all = append(all, ParseSchemathesisOutput(schemaRes.Stdout, schemaRes.ExitCode)...)
			}
		} else {
			all = append(all, ParseSchemathesisOutput(schemaRes.Stdout, schemaRes.ExitCode)...)
		}
	} else if opts.RequireOpenAPI {
		all = append(all, types.SecurityFinding{
			ID:       "dast-openapi-missing",
			Category: types.CategoryDAST,
			Tool:     "conformance-dast",
			Severity: types.SeverityHigh,
			Title:    "OpenAPI schema unavailable for ZAP and Schemathesis fuzzing",
			Endpoint: opts.BaseURL,
		})
	}

	outcome.Findings = all
	return outcome, nil
}
