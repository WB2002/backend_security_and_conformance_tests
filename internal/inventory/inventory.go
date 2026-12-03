package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

const maxOpenAPIDocBytes = 2 * 1024 * 1024

var (
	// ErrOpenAPIContainment indicates a configured OpenAPI path escaped target containment or is not a regular file.
	ErrOpenAPIContainment = errors.New("openapi path escapes containment")
	// ErrOpenAPILocalRead indicates an existing contained local OpenAPI file is empty or unreadable.
	ErrOpenAPILocalRead = errors.New("openapi local file unreadable or empty")
	// ErrOpenAPINotFound indicates a configured OpenAPI spec could not be located.
	ErrOpenAPINotFound = errors.New("configured openapi spec not found")
)

// LoadOpenAPIOptions configures how LoadOpenAPISpec discovers and loads an OpenAPI/Swagger specification.
type LoadOpenAPIOptions struct {
	TargetDir        string
	BaseURL          string
	ConfiguredURL    string
	AutoDiscoverHTTP bool
}

// SourceRoute represents an HTTP route handler statically extracted from source code.
type SourceRoute struct {
	Method   string
	Path     string
	FilePath string
	Line     int
}

var (
	pathParamBraceRe = regexp.MustCompile(`\{([^/}]*)\}`)
	pathParamColonRe = regexp.MustCompile(`^:([A-Za-z0-9_]+)`)
	pathParamAngleRe = regexp.MustCompile(`<([^/>]+)>`)

	nestControllerRe = regexp.MustCompile(`@Controller\s*\(\s*(?:\{\s*[^}]*\bpath\s*:\s*)?['"]([^'"]*)['"]\s*[^)]*\)`)
	nestMethodRe     = regexp.MustCompile(`@(Get|Post|Put|Patch|Delete|All)\s*\(\s*(?:['"]([^'"]*)['"])?\s*\)`)
	jsRouteRe        = regexp.MustCompile(`\b(?:app|router|[a-z][A-Za-z0-9_]*Router|fastify|server)\.(get|post|put|patch|delete|all)\s*\(\s*['"]([^'"]+)['"]`)
	goHandleFuncRe   = regexp.MustCompile(`\.(?:HandleFunc|Handle)\s*\(\s*"([^"]+)"`)
	goMethodRouteRe  = regexp.MustCompile(`\.(Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE)\s*\(\s*"(/[^"]*)"`)
	pyDecoratorRe    = regexp.MustCompile(`@(?:app|router|bp|blueprint)\.(get|post|put|patch|delete)\s*\(\s*['"]([^'"]+)['"]`)
	pyRouteDecRe     = regexp.MustCompile(`@(?:app|router|bp|blueprint)\.(?:route|api_route)\s*\(\s*['"]([^'"]+)['"](?:[^)]*methods\s*=\s*\[([^\]]+)\])?`)
	pyDjangoPathRe   = regexp.MustCompile(`(?:^|[^.\w])path\s*\(\s*['"]([^'"]+)['"]`)
	exScopeRe        = regexp.MustCompile(`^\s*scope\s+"([^"]+)"`)
	exRouteRe        = regexp.MustCompile(`^\s*(get|post|put|patch|delete)\s+"([^"]+)"`)
)

var localOpenAPICandidates = []string{
	"openapi.json",
	"openapi.yaml",
	"openapi.yml",
	"swagger.json",
	"swagger.yaml",
	"swagger.yml",
	"docs/openapi.json",
	"docs/openapi.yaml",
	"docs/openapi.yml",
}

var httpOpenAPICandidates = []string{
	"/openapi.json",
	"/api/openapi.json",
	"/swagger/doc.json",
	"/api-json",
	"/docs/openapi.json",
	"/openapi.yaml",
	"/openapi.yml",
}

func defaultStr(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return strings.TrimSpace(val)
}

func normalizeRoutePath(raw string) string {
	s := strings.TrimSpace(raw)
	if q := strings.IndexAny(s, "?#"); q >= 0 {
		s = s[:q]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "/"
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if len(s) > 1 {
		s = strings.TrimRight(s, "/")
	}
	return s
}

// CanonicalPathTemplate normalizes a route or OpenAPI path and replaces path parameters
// ({id}, :orderId, <int:id>) with `{}` so equivalent paths match across frameworks.
func CanonicalPathTemplate(rawPath string) string {
	s := normalizeRoutePath(rawPath)
	s = pathParamBraceRe.ReplaceAllString(s, "{}")
	segs := strings.Split(s, "/")
	for i, seg := range segs {
		if strings.HasPrefix(seg, ":") {
			segs[i] = pathParamColonRe.ReplaceAllString(seg, "{}")
		}
	}
	s = strings.Join(segs, "/")
	s = pathParamAngleRe.ReplaceAllString(s, "{}")
	return s
}

// OperationKey returns the canonical uppercase method + canonical path key for an API operation.
func OperationKey(method, rawPath string) string {
	return strings.ToUpper(strings.TrimSpace(method)) + " " + CanonicalPathTemplate(rawPath)
}

// MaterializeConcretePath replaces path parameters with concrete probe values using paramTypes
// (`1` for integer/number types, `00000000-0000-0000-0000-000000000001` otherwise).
func MaterializeConcretePath(rawPath string, paramTypes map[string]string) string {
	s := normalizeRoutePath(rawPath)

	lookupType := func(name, inlineType string) string {
		if len(paramTypes) > 0 {
			if t, ok := paramTypes[name]; ok && strings.TrimSpace(t) != "" {
				return strings.ToLower(strings.TrimSpace(t))
			}
			for k, v := range paramTypes {
				if strings.EqualFold(k, name) && strings.TrimSpace(v) != "" {
					return strings.ToLower(strings.TrimSpace(v))
				}
			}
		}
		return strings.ToLower(strings.TrimSpace(inlineType))
	}

	concreteValue := func(name, inlineType string) string {
		switch lookupType(name, inlineType) {
		case "integer", "number", "int", "int32", "int64", "float":
			return "1"
		default:
			return "00000000-0000-0000-0000-000000000001"
		}
	}

	s = pathParamBraceRe.ReplaceAllStringFunc(s, func(match string) string {
		inner := strings.TrimSuffix(strings.TrimPrefix(match, "{"), "}")
		name := inner
		if idx := strings.IndexByte(inner, ':'); idx >= 0 {
			name = inner[:idx]
		}
		return concreteValue(strings.TrimSpace(name), "")
	})
	segs := strings.Split(s, "/")
	for i, seg := range segs {
		if strings.HasPrefix(seg, ":") {
			segs[i] = pathParamColonRe.ReplaceAllStringFunc(seg, func(match string) string {
				name := strings.TrimPrefix(match, ":")
				return concreteValue(name, "")
			})
		}
	}
	s = strings.Join(segs, "/")
	s = pathParamAngleRe.ReplaceAllStringFunc(s, func(match string) string {
		inner := strings.TrimSuffix(strings.TrimPrefix(match, "<"), ">")
		name := inner
		inlineType := ""
		if idx := strings.IndexByte(inner, ':'); idx >= 0 {
			inlineType = inner[:idx]
			name = inner[idx+1:]
		}
		return concreteValue(strings.TrimSpace(name), inlineType)
	})
	return s
}

// IsAdminOperation reports whether rawPath denotes an administrative endpoint based on
// path segments or manifest RBAC configuration.
func IsAdminOperation(rawPath string, m types.BoilerplateManifest) bool {
	canon := CanonicalPathTemplate(rawPath)
	if slices.Contains(strings.Split(strings.ToLower(canon), "/"), "admin") {
		return true
	}
	if m.Capabilities.RBAC != nil && strings.TrimSpace(m.Capabilities.RBAC.AdminPath) != "" {
		return strings.EqualFold(canon, CanonicalPathTemplate(m.Capabilities.RBAC.AdminPath))
	}
	return false
}

// IsPublicOperation reports whether an HTTP operation is expected to be accessible without authentication.
func IsPublicOperation(method, rawPath string, m types.BoilerplateManifest) bool {
	norm := normalizeRoutePath(rawPath)
	canon := CanonicalPathTemplate(rawPath)
	upperMethod := strings.ToUpper(strings.TrimSpace(method))

	methodMatches := func(expected string) bool {
		if upperMethod == "" || upperMethod == "ANY" {
			return true
		}
		exp := strings.ToUpper(strings.TrimSpace(expected))
		return exp == "" || exp == "ANY" || upperMethod == exp
	}

	if strings.TrimSpace(m.Capabilities.Health.Path) != "" && canon == CanonicalPathTemplate(m.Capabilities.Health.Path) {
		if methodMatches(defaultStr(m.Capabilities.Health.Method, http.MethodGet)) {
			return true
		}
	}

	if auth := m.Capabilities.Auth; auth != nil {
		if strings.TrimSpace(auth.Me.Path) != "" && canon == CanonicalPathTemplate(auth.Me.Path) {
			if methodMatches(defaultStr(auth.Me.Method, http.MethodGet)) {
				return false
			}
		}
		if strings.TrimSpace(auth.Register.Path) != "" && canon == CanonicalPathTemplate(auth.Register.Path) {
			if methodMatches(defaultStr(auth.Register.Method, http.MethodPost)) {
				return true
			}
		}
		if strings.TrimSpace(auth.Login.Path) != "" && canon == CanonicalPathTemplate(auth.Login.Path) {
			if methodMatches(defaultStr(auth.Login.Method, http.MethodPost)) {
				return true
			}
		}
		if auth.Refresh != nil && strings.TrimSpace(auth.Refresh.Path) != "" && canon == CanonicalPathTemplate(auth.Refresh.Path) {
			if methodMatches(defaultStr(auth.Refresh.Method, http.MethodPost)) {
				return true
			}
		}
	}

	if m.Architecture != nil && len(m.Architecture.PublicRoutes) > 0 {
		for _, pub := range m.Architecture.PublicRoutes {
			if strings.HasSuffix(pub, "*") {
				p := normalizeRoutePath(strings.TrimSuffix(pub, "*"))
				if strings.HasPrefix(norm, p) {
					return true
				}
			} else if canon == CanonicalPathTemplate(pub) {
				return true
			}
		}
		return false
	}

	switch canon {
	case "/health", "/healthz", "/ready", "/readyz", "/live", "/livez", "/health/live", "/health/ready", "/metrics":
		return upperMethod == "" || upperMethod == "ANY" || upperMethod == http.MethodGet || upperMethod == http.MethodHead
	case "/login", "/register", "/signup", "/refresh", "/forgot-password", "/reset-password",
		"/auth/login", "/auth/register", "/auth/signup", "/auth/refresh",
		"/api/auth/login", "/api/auth/register", "/api/auth/refresh",
		"/api/v1/auth/login", "/api/v1/auth/register", "/api/v1/auth/refresh",
		"/account/login", "/account/register", "/account/refresh":
		return upperMethod == "" || upperMethod == "ANY" || upperMethod == http.MethodPost
	}
	return false
}

func isHTTPURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func isSubpath(baseDir, targetPath string) bool {
	rel, err := filepath.Rel(baseDir, targetPath)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func hasTraversalSegment(rawPath string) bool {
	slashed := filepath.ToSlash(strings.TrimSpace(rawPath))
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func readContainedRegularFile(targetDir, relPath string, maxBytes int64) (data []byte, resolvedRel string, contained bool, notFound bool, err error) {
	if strings.TrimSpace(targetDir) == "" || strings.TrimSpace(relPath) == "" {
		return nil, "", false, false, fmt.Errorf("empty target directory or relative path")
	}
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return nil, "", false, false, err
	}
	resolvedTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		return nil, "", false, false, err
	}

	cleanedRel := strings.TrimLeft(strings.TrimSpace(relPath), "/\\")
	if cleanedRel == "" || hasTraversalSegment(cleanedRel) {
		return nil, "", false, false, fmt.Errorf("%w: path %q escapes target directory", ErrOpenAPIContainment, relPath)
	}
	absCand, err := filepath.Abs(filepath.Join(resolvedTarget, filepath.FromSlash(cleanedRel)))
	if err != nil || !isSubpath(resolvedTarget, absCand) {
		return nil, "", false, false, fmt.Errorf("%w: path %q escapes target directory", ErrOpenAPIContainment, relPath)
	}

	if _, lErr := os.Lstat(absCand); lErr != nil {
		if os.IsNotExist(lErr) {
			return nil, "", true, true, lErr
		}
		return nil, "", false, false, fmt.Errorf("%w: %v", ErrOpenAPILocalRead, lErr)
	}

	resolvedCand, err := filepath.EvalSymlinks(absCand)
	if err != nil || !isSubpath(resolvedTarget, resolvedCand) {
		return nil, "", false, false, fmt.Errorf("%w: path %q resolves outside target directory", ErrOpenAPIContainment, relPath)
	}

	info, err := os.Stat(resolvedCand)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "", true, true, err
		}
		return nil, "", false, false, fmt.Errorf("%w: %v", ErrOpenAPILocalRead, err)
	}
	if !info.Mode().IsRegular() {
		return nil, "", false, false, fmt.Errorf("%w: path %q is not a regular file", ErrOpenAPIContainment, relPath)
	}

	f, err := os.Open(resolvedCand)
	if err != nil {
		return nil, "", true, false, fmt.Errorf("%w: %v", ErrOpenAPILocalRead, err)
	}
	defer f.Close()

	data, err = io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, "", true, false, fmt.Errorf("%w: %v", ErrOpenAPILocalRead, err)
	}
	if len(data) == 0 {
		return nil, "", true, false, fmt.Errorf("%w: empty OpenAPI spec file %q", ErrOpenAPILocalRead, relPath)
	}
	relOut, relErr := filepath.Rel(resolvedTarget, resolvedCand)
	if relErr != nil {
		relOut = cleanedRel
	}
	return data, filepath.ToSlash(relOut), true, false, nil
}

func fetchOpenAPIHTTP(ctx context.Context, targetURL string) ([]byte, int, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxOpenAPIDocBytes))
	if readErr != nil {
		return nil, resp.StatusCode, readErr
	}
	return data, resp.StatusCode, nil
}

func looksLikeOpenAPI(raw []byte) bool {
	body := string(raw)
	return strings.Contains(body, `"openapi"`) ||
		strings.Contains(body, `"swagger"`) ||
		strings.Contains(body, "openapi:") ||
		strings.Contains(body, "swagger:")
}

func fetchConfiguredOpenAPI(ctx context.Context, targetURL, configuredURL string) ([]byte, string, bool, error) {
	data, status, fetchErr := fetchOpenAPIHTTP(ctx, targetURL)
	if fetchErr != nil {
		return nil, "", true, fetchErr
	}
	if status != http.StatusOK {
		return nil, "", true, fmt.Errorf("configured OpenAPI URL %q returned HTTP %d", configuredURL, status)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, "", true, fmt.Errorf("configured OpenAPI URL %q returned empty body", configuredURL)
	}
	return data, configuredURL, false, nil
}

// LoadOpenAPISpec loads an OpenAPI/Swagger specification from contained local files in TargetDir
// or over HTTP (with a 3s timeout), reporting configuredMissing=true when an explicit ConfiguredURL fails.
func LoadOpenAPISpec(ctx context.Context, opts LoadOpenAPIOptions) (doc []byte, source string, configuredMissing bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}

	trimmedCfg := strings.TrimSpace(opts.ConfiguredURL)
	trimmedBase := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	trimmedTarget := strings.TrimSpace(opts.TargetDir)

	if trimmedCfg != "" {
		if isHTTPURL(trimmedCfg) {
			return fetchConfiguredOpenAPI(ctx, trimmedCfg, trimmedCfg)
		}

		if hasTraversalSegment(trimmedCfg) {
			return nil, "", true, fmt.Errorf("%w: configured OpenAPI path %q escapes containment", ErrOpenAPIContainment, trimmedCfg)
		}

		if trimmedTarget != "" {
			data, relSrc, contained, notFound, readErr := readContainedRegularFile(trimmedTarget, trimmedCfg, maxOpenAPIDocBytes)
			if !contained {
				return nil, "", true, readErr
			}
			if readErr == nil && len(data) > 0 {
				return data, relSrc, false, nil
			}
			if !notFound && readErr != nil {
				return nil, "", true, readErr
			}
		}

		if trimmedBase != "" {
			p := trimmedCfg
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			return fetchConfiguredOpenAPI(ctx, trimmedBase+p, trimmedCfg)
		}

		return nil, "", true, fmt.Errorf("%w: %q", ErrOpenAPINotFound, trimmedCfg)
	}

	if trimmedTarget != "" {
		for _, rel := range localOpenAPICandidates {
			data, relSrc, contained, notFound, readErr := readContainedRegularFile(trimmedTarget, rel, maxOpenAPIDocBytes)
			if contained && !notFound && readErr == nil && len(bytes.TrimSpace(data)) > 0 {
				return data, relSrc, false, nil
			}
		}
	}

	if opts.AutoDiscoverHTTP && trimmedBase != "" {
		for _, cand := range httpOpenAPICandidates {
			data, status, fetchErr := fetchOpenAPIHTTP(ctx, trimmedBase+cand)
			if fetchErr == nil && status == http.StatusOK && looksLikeOpenAPI(data) {
				return data, cand, false, nil
			}
		}
	}

	return nil, "", false, nil
}

type openAPIParamSpec struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Schema struct {
		Type string `json:"type"`
	} `json:"schema"`
}

func extractJSONParamTypes(raw json.RawMessage) map[string]string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var params []openAPIParamSpec
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil
	}
	out := make(map[string]string, len(params))
	for _, p := range params {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			continue
		}
		typ := strings.TrimSpace(p.Schema.Type)
		if typ == "" {
			typ = strings.TrimSpace(p.Type)
		}
		if typ != "" {
			out[name] = strings.ToLower(typ)
		}
	}
	return out
}

func mergeParamTypes(base, override map[string]string) map[string]string {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(override))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range override {
		out[k] = v
	}
	return out
}

func isSupportedOpenAPIMethod(lower string) (string, bool) {
	switch lower {
	case "get":
		return http.MethodGet, true
	case "post":
		return http.MethodPost, true
	case "put":
		return http.MethodPut, true
	case "patch":
		return http.MethodPatch, true
	case "delete":
		return http.MethodDelete, true
	default:
		return "", false
	}
}

func sortAndDedupOperations(ops []types.APIOperation) []types.APIOperation {
	if len(ops) == 0 {
		return nil
	}
	seen := make(map[string]types.APIOperation, len(ops))
	for _, op := range ops {
		key := OperationKey(op.Method, op.PathTemplate)
		if _, exists := seen[key]; !exists {
			seen[key] = op
		}
	}
	out := make([]types.APIOperation, 0, len(seen))
	for _, op := range seen {
		out = append(out, op)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PathTemplate != out[j].PathTemplate {
			return out[i].PathTemplate < out[j].PathTemplate
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func stripYAMLInlineComment(s string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if ch == '#' && !inSingle && !inDouble {
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return strings.TrimSpace(s)
}

func unquoteYAMLKey(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func splitYAMLKeyValue(cleanLine string) (key, val string, ok bool) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(cleanLine); i++ {
		ch := cleanLine[i]
		if ch == '\\' && inDouble && i+1 < len(cleanLine) {
			i++
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if ch == ':' && !inSingle && !inDouble {
			if i == len(cleanLine)-1 || cleanLine[i+1] == ' ' || cleanLine[i+1] == '\t' {
				if i == 0 {
					return "", "", false
				}
				return unquoteYAMLKey(cleanLine[:i]), strings.TrimSpace(cleanLine[i+1:]), true
			}
		}
	}
	return "", "", false
}

// ParseOpenAPIOperations extracts API operations from JSON or YAML OpenAPI 3.x / Swagger 2.0 specs.
func ParseOpenAPIOperations(doc []byte, m types.BoilerplateManifest) ([]types.APIOperation, error) {
	trimmed := bytes.TrimSpace(doc)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return parseOpenAPIJSON(trimmed, m)
	}
	return parseOpenAPIYAML(trimmed, m), nil
}

func parseOpenAPIJSON(trimmed []byte, m types.BoilerplateManifest) ([]types.APIOperation, error) {
	var parsed struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return nil, fmt.Errorf("parse OpenAPI JSON: %w", err)
	}
	if len(parsed.Paths) == 0 {
		return nil, nil
	}
	var ops []types.APIOperation
	for rawPath, pathItem := range parsed.Paths {
		var pathParams map[string]string
		for k, v := range pathItem {
			if strings.EqualFold(k, "parameters") {
				pathParams = extractJSONParamTypes(v)
				break
			}
		}
		for k, rawOp := range pathItem {
			method, ok := isSupportedOpenAPIMethod(strings.ToLower(strings.TrimSpace(k)))
			if !ok {
				continue
			}
			opTrimmed := bytes.TrimSpace(rawOp)
			if len(opTrimmed) == 0 || string(opTrimmed) == "null" {
				continue
			}
			var opMeta struct {
				Parameters json.RawMessage `json:"parameters"`
			}
			_ = json.Unmarshal(opTrimmed, &opMeta)
			mergedParams := mergeParamTypes(pathParams, extractJSONParamTypes(opMeta.Parameters))

			ops = append(ops, types.APIOperation{
				Method:       method,
				PathTemplate: CanonicalPathTemplate(rawPath),
				ConcretePath: MaterializeConcretePath(rawPath, mergedParams),
				Sources:      []string{"openapi"},
				Public:       IsPublicOperation(method, rawPath, m),
				Admin:        IsAdminOperation(rawPath, m),
			})
		}
	}
	return sortAndDedupOperations(ops), nil
}

func parseOpenAPIYAML(trimmed []byte, m types.BoilerplateManifest) []types.APIOperation {
	type yamlOpRecord struct {
		method      string
		rawPath     string
		paramTypes  map[string]string
		activeParam string
		inParams    bool
		paramsInd   int
		childIndent int
	}

	var ops []types.APIOperation
	var pendingOps []yamlOpRecord
	inPaths := false
	pathIndent := -1
	methodIndent := -1
	currentPath := ""
	var currentPathParams map[string]string
	currentOpIdx := -1
	inPathParameters := false
	pathParamsIndent := -1
	activePathParam := ""

	setActiveParam := func(name string) {
		if name == "" {
			return
		}
		if inPathParameters {
			activePathParam = name
		} else if currentOpIdx >= 0 && pendingOps[currentOpIdx].inParams {
			pendingOps[currentOpIdx].activeParam = name
		}
	}
	setParamType := func(typ string) {
		if typ == "" {
			return
		}
		if inPathParameters && activePathParam != "" {
			if currentPathParams == nil {
				currentPathParams = make(map[string]string)
			}
			currentPathParams[activePathParam] = typ
		} else if currentOpIdx >= 0 && pendingOps[currentOpIdx].inParams && pendingOps[currentOpIdx].activeParam != "" {
			if pendingOps[currentOpIdx].paramTypes == nil {
				pendingOps[currentOpIdx].paramTypes = make(map[string]string)
			}
			pendingOps[currentOpIdx].paramTypes[pendingOps[currentOpIdx].activeParam] = typ
		}
	}

	flushPathOps := func() {
		for _, rec := range pendingOps {
			merged := mergeParamTypes(currentPathParams, rec.paramTypes)
			ops = append(ops, types.APIOperation{
				Method:       rec.method,
				PathTemplate: CanonicalPathTemplate(rec.rawPath),
				ConcretePath: MaterializeConcretePath(rec.rawPath, merged),
				Sources:      []string{"openapi"},
				Public:       IsPublicOperation(rec.method, rec.rawPath, m),
				Admin:        IsAdminOperation(rec.rawPath, m),
			})
		}
		pendingOps = nil
		currentOpIdx = -1
		currentPathParams = nil
		inPathParameters = false
		pathParamsIndent = -1
		activePathParam = ""
	}

	normalizedText := strings.ReplaceAll(string(trimmed), "\r\n", "\n")
	for _, rawLine := range strings.Split(normalizedText, "\n") {
		cleanLine := stripYAMLInlineComment(rawLine)
		if cleanLine == "" {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))

		if indent == 0 {
			flushPathOps()
			currentPath = ""
			pathIndent = -1
			methodIndent = -1
			inPaths = cleanLine == "paths:" || strings.HasPrefix(cleanLine, "paths:")
			continue
		}
		if !inPaths {
			continue
		}

		key, val, ok := splitYAMLKeyValue(cleanLine)
		if !ok {
			continue
		}

		if pathIndent == -1 && strings.HasPrefix(key, "/") {
			pathIndent = indent
		}
		if indent == pathIndent {
			flushPathOps()
			methodIndent = -1
			if strings.HasPrefix(key, "/") {
				currentPath = key
			} else {
				currentPath = ""
			}
			continue
		}
		if currentPath == "" || indent < pathIndent {
			continue
		}

		if methodIndent == -1 {
			methodIndent = indent
		}
		isPathParamItemAtMethodIndent := inPathParameters && indent == pathParamsIndent && strings.HasPrefix(cleanLine, "- ")
		if indent == methodIndent && !isPathParamItemAtMethodIndent {
			inPathParameters = false
			pathParamsIndent = -1
			activePathParam = ""
			currentOpIdx = -1
			if key == "parameters" {
				inPathParameters = true
				pathParamsIndent = indent
				continue
			}
			if method, ok := isSupportedOpenAPIMethod(strings.ToLower(key)); ok {
				pendingOps = append(pendingOps, yamlOpRecord{
					method:      method,
					rawPath:     currentPath,
					childIndent: -1,
				})
				currentOpIdx = len(pendingOps) - 1
			}
			continue
		}

		if indent <= methodIndent && !isPathParamItemAtMethodIndent {
			continue
		}
		if currentOpIdx >= 0 {
			opRec := &pendingOps[currentOpIdx]
			if opRec.childIndent == -1 && !strings.HasPrefix(cleanLine, "- ") {
				opRec.childIndent = indent
			}
			if opRec.inParams && (indent < opRec.paramsInd || (indent == opRec.paramsInd && !strings.HasPrefix(cleanLine, "- "))) {
				opRec.inParams = false
				opRec.activeParam = ""
			}
			if key == "parameters" && indent == opRec.childIndent {
				opRec.inParams = true
				opRec.paramsInd = indent
				opRec.activeParam = ""
				continue
			}
		}
		if inPathParameters && (indent < pathParamsIndent || (indent == pathParamsIndent && !strings.HasPrefix(cleanLine, "- "))) {
			inPathParameters = false
			activePathParam = ""
		}

		if strings.HasPrefix(cleanLine, "- ") {
			itemLine := strings.TrimSpace(strings.TrimPrefix(cleanLine, "- "))
			if ik, iv, ok := splitYAMLKeyValue(itemLine); ok {
				if ik == "name" {
					setActiveParam(unquoteYAMLKey(iv))
				} else if ik == "type" && iv != "" {
					setParamType(strings.ToLower(unquoteYAMLKey(iv)))
				}
			}
			continue
		}
		if key == "name" && val != "" {
			setActiveParam(unquoteYAMLKey(val))
		} else if key == "type" && val != "" {
			setParamType(strings.ToLower(unquoteYAMLKey(val)))
		}
	}
	flushPathOps()

	return sortAndDedupOperations(ops)
}

func isHTTPVerb(s string) bool {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// ExtractRoutesFromFile extracts HTTP route declarations from a single source file across
// TypeScript/JavaScript (NestJS, Express, Fastify), Go (net/http, chi, gin, echo),
// Python (FastAPI, Flask, Django), and Elixir (Phoenix.Router).
func ExtractRoutesFromFile(filePath, content string) []SourceRoute {
	ext := strings.ToLower(path.Ext(filePath))
	normalizedContent := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalizedContent, "\n")
	var routes []SourceRoute

	switch ext {
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
		controllerPrefix := ""
		if m := nestControllerRe.FindStringSubmatch(normalizedContent); len(m) > 1 {
			controllerPrefix = m[1]
		}
		for idx, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
				continue
			}
			lineNo := idx + 1
			if m := nestMethodRe.FindStringSubmatch(line); len(m) > 1 {
				method := strings.ToUpper(m[1])
				if method == "ALL" {
					method = "ANY"
				}
				sub := ""
				if len(m) > 2 {
					sub = m[2]
				}
				fullPath := normalizeRoutePath(path.Join("/", controllerPrefix, sub))
				routes = append(routes, SourceRoute{
					Method:   method,
					Path:     fullPath,
					FilePath: filePath,
					Line:     lineNo,
				})
			}
			for _, m := range jsRouteRe.FindAllStringSubmatch(line, -1) {
				method := strings.ToUpper(m[1])
				if method == "ALL" {
					method = "ANY"
				}
				routes = append(routes, SourceRoute{
					Method:   method,
					Path:     normalizeRoutePath(m[2]),
					FilePath: filePath,
					Line:     lineNo,
				})
			}
		}
	case ".go":
		for idx, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") {
				continue
			}
			lineNo := idx + 1
			for _, m := range goHandleFuncRe.FindAllStringSubmatch(line, -1) {
				spec := strings.TrimSpace(m[1])
				method := "ANY"
				routePath := spec
				if parts := strings.Fields(spec); len(parts) == 2 && isHTTPVerb(parts[0]) {
					method = strings.ToUpper(parts[0])
					routePath = parts[1]
				}
				routes = append(routes, SourceRoute{
					Method:   method,
					Path:     normalizeRoutePath(routePath),
					FilePath: filePath,
					Line:     lineNo,
				})
			}
			for _, m := range goMethodRouteRe.FindAllStringSubmatch(line, -1) {
				routes = append(routes, SourceRoute{
					Method:   strings.ToUpper(m[1]),
					Path:     normalizeRoutePath(m[2]),
					FilePath: filePath,
					Line:     lineNo,
				})
			}
		}
	case ".py":
		for idx, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			lineNo := idx + 1
			for _, m := range pyDecoratorRe.FindAllStringSubmatch(line, -1) {
				routes = append(routes, SourceRoute{
					Method:   strings.ToUpper(m[1]),
					Path:     normalizeRoutePath(m[2]),
					FilePath: filePath,
					Line:     lineNo,
				})
			}
			for _, m := range pyRouteDecRe.FindAllStringSubmatch(line, -1) {
				routePath := normalizeRoutePath(m[1])
				methodsRaw := ""
				if len(m) > 2 {
					methodsRaw = m[2]
				}
				if strings.TrimSpace(methodsRaw) == "" {
					routes = append(routes, SourceRoute{
						Method:   http.MethodGet,
						Path:     routePath,
						FilePath: filePath,
						Line:     lineNo,
					})
					continue
				}
				for _, part := range strings.Split(methodsRaw, ",") {
					verb := strings.ToUpper(strings.Trim(strings.TrimSpace(part), `'"`))
					if isHTTPVerb(verb) {
						routes = append(routes, SourceRoute{
							Method:   verb,
							Path:     routePath,
							FilePath: filePath,
							Line:     lineNo,
						})
					}
				}
			}
			for _, m := range pyDjangoPathRe.FindAllStringSubmatch(line, -1) {
				routes = append(routes, SourceRoute{
					Method:   "ANY",
					Path:     normalizeRoutePath(m[1]),
					FilePath: filePath,
					Line:     lineNo,
				})
			}
		}
	case ".ex":
		if strings.HasSuffix(strings.ToLower(filePath), "router.ex") || strings.Contains(normalizedContent, "Phoenix.Router") {
			type scopeEntry struct {
				indent int
				prefix string
			}
			var scopeStack []scopeEntry
			currentScope := func() string {
				if len(scopeStack) == 0 {
					return "/"
				}
				parts := make([]string, 0, len(scopeStack)+1)
				parts = append(parts, "/")
				for _, s := range scopeStack {
					parts = append(parts, s.prefix)
				}
				return path.Join(parts...)
			}
			for idx, line := range lines {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					continue
				}
				lineNo := idx + 1
				indent := len(line) - len(strings.TrimLeft(line, " \t"))
				if (trimmed == "end" || strings.HasPrefix(trimmed, "end ")) && len(scopeStack) > 0 {
					top := scopeStack[len(scopeStack)-1]
					if indent <= top.indent {
						scopeStack = scopeStack[:len(scopeStack)-1]
						continue
					}
				}
				if m := exScopeRe.FindStringSubmatch(line); len(m) > 1 {
					if !strings.Contains(trimmed, "do:") {
						scopeStack = append(scopeStack, scopeEntry{indent: indent, prefix: m[1]})
					}
					continue
				}
				if m := exRouteRe.FindStringSubmatch(line); len(m) > 2 {
					fullPath := normalizeRoutePath(path.Join(currentScope(), m[2]))
					routes = append(routes, SourceRoute{
						Method:   strings.ToUpper(m[1]),
						Path:     fullPath,
						FilePath: filePath,
						Line:     lineNo,
					})
				}
			}
		}
	}

	return routes
}

// ExtractSourceRoutes extracts all HTTP routes across files in deterministic normalized file order.
func ExtractSourceRoutes(files map[string]string) []SourceRoute {
	if len(files) == 0 {
		return nil
	}
	normFiles := make(map[string]string, len(files))
	sortedPaths := make([]string, 0, len(files))
	for k, v := range files {
		clean := path.Clean(strings.TrimPrefix(filepath.ToSlash(k), "./"))
		normFiles[clean] = v
		sortedPaths = append(sortedPaths, clean)
	}
	sort.Strings(sortedPaths)

	var all []SourceRoute
	for _, p := range sortedPaths {
		all = append(all, ExtractRoutesFromFile(p, normFiles[p])...)
	}
	return all
}

// ExtractSourceOperations converts statically extracted polyglot source routes into canonical APIOperations.
func ExtractSourceOperations(files map[string]string, m types.BoilerplateManifest) []types.APIOperation {
	routes := ExtractSourceRoutes(files)
	if len(routes) == 0 {
		return nil
	}
	ops := make([]types.APIOperation, 0, len(routes))
	for _, r := range routes {
		ops = append(ops, types.APIOperation{
			Method:       strings.ToUpper(strings.TrimSpace(r.Method)),
			PathTemplate: CanonicalPathTemplate(r.Path),
			ConcretePath: MaterializeConcretePath(r.Path, nil),
			Sources:      []string{"source"},
			Public:       IsPublicOperation(r.Method, r.Path, m),
			Admin:        IsAdminOperation(r.Path, m),
			FilePath:     r.FilePath,
			Line:         r.Line,
		})
	}
	return sortAndDedupOperations(ops)
}

// ExtractManifestOperations enumerates API operations implied by a BoilerplateManifest's capabilities.
func ExtractManifestOperations(m types.BoilerplateManifest) []types.APIOperation {
	var ops []types.APIOperation
	addOp := func(method, rawPath string) {
		p := strings.TrimSpace(rawPath)
		if p == "" {
			return
		}
		upper := strings.ToUpper(strings.TrimSpace(method))
		if upper == "" {
			upper = http.MethodGet
		}
		ops = append(ops, types.APIOperation{
			Method:       upper,
			PathTemplate: CanonicalPathTemplate(p),
			ConcretePath: MaterializeConcretePath(p, nil),
			Sources:      []string{"manifest"},
			Public:       IsPublicOperation(upper, p, m),
			Admin:        IsAdminOperation(p, m),
		})
	}

	if strings.TrimSpace(m.Capabilities.Health.Path) != "" {
		addOp(defaultStr(m.Capabilities.Health.Method, http.MethodGet), m.Capabilities.Health.Path)
	}
	if auth := m.Capabilities.Auth; auth != nil {
		addOp(defaultStr(auth.Register.Method, http.MethodPost), auth.Register.Path)
		addOp(defaultStr(auth.Login.Method, http.MethodPost), auth.Login.Path)
		addOp(defaultStr(auth.Me.Method, http.MethodGet), auth.Me.Path)
		if auth.Refresh != nil {
			addOp(defaultStr(auth.Refresh.Method, http.MethodPost), auth.Refresh.Path)
		}
	}
	if crud := m.Capabilities.CRUD; crud != nil {
		if strings.TrimSpace(crud.CollectionPath) != "" {
			addOp(http.MethodPost, crud.CollectionPath)
			addOp(http.MethodGet, crud.CollectionPath)
		}
		if strings.TrimSpace(crud.ItemPath) != "" {
			for _, verb := range []string{http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodDelete} {
				addOp(verb, crud.ItemPath)
			}
		}
	}
	if rbac := m.Capabilities.RBAC; rbac != nil && strings.TrimSpace(rbac.AdminPath) != "" {
		addOp(defaultStr(rbac.AdminMethod, http.MethodGet), rbac.AdminPath)
	}
	if ssrf := m.Capabilities.SSRFTest; ssrf != nil && ssrf.Enabled && strings.TrimSpace(ssrf.Path) != "" {
		addOp(defaultStr(ssrf.Method, http.MethodPost), ssrf.Path)
	}
	if gql := m.Capabilities.GraphQL; gql != nil && gql.Enabled {
		addOp(http.MethodPost, defaultStr(gql.Path, "/graphql"))
	}
	if up := m.Capabilities.Upload; up != nil && up.Enabled && strings.TrimSpace(up.Path) != "" {
		addOp(http.MethodPost, up.Path)
	}

	return sortAndDedupOperations(ops)
}

// BuildInventory merges manifest, OpenAPI, and statically extracted source operations into a single
// canonical APIInventory. Wildcard source `ANY` operations match all OpenAPI/manifest methods on the
// same canonical path, or fall back to `GET` when no specific methods exist on that path.
func BuildInventory(
	m types.BoilerplateManifest,
	openAPIDoc []byte,
	openAPISource string,
	sourceFiles map[string]string,
) types.APIInventory {
	inv := types.APIInventory{
		OpenAPISource: openAPISource,
	}

	var openAPIOps []types.APIOperation
	if len(bytes.TrimSpace(openAPIDoc)) > 0 {
		parsedOps, err := ParseOpenAPIOperations(openAPIDoc, m)
		if err == nil {
			inv.OpenAPILoaded = true
			openAPIOps = parsedOps
		}
	}
	manifestOps := ExtractManifestOperations(m)
	sourceOps := ExtractSourceOperations(sourceFiles, m)

	merged := make(map[string]types.APIOperation)
	mergeOp := func(op types.APIOperation) {
		op.Method = strings.ToUpper(strings.TrimSpace(op.Method))
		op.PathTemplate = CanonicalPathTemplate(op.PathTemplate)
		key := OperationKey(op.Method, op.PathTemplate)
		if cur, exists := merged[key]; exists {
			for _, src := range op.Sources {
				if !slices.Contains(cur.Sources, src) {
					cur.Sources = append(cur.Sources, src)
				}
			}
			cur.Public = cur.Public || op.Public
			cur.Admin = cur.Admin || op.Admin
			if cur.ConcretePath == "" {
				cur.ConcretePath = op.ConcretePath
			}
			if cur.FilePath == "" && op.FilePath != "" {
				cur.FilePath = op.FilePath
				cur.Line = op.Line
			}
			merged[key] = cur
			return
		}
		copied := op
		copied.Sources = slices.Clone(op.Sources)
		merged[key] = copied
	}

	for _, op := range openAPIOps {
		mergeOp(op)
	}
	for _, op := range manifestOps {
		mergeOp(op)
	}

	knownKeysByPath := make(map[string][]string)
	for key, op := range merged {
		knownKeysByPath[op.PathTemplate] = append(knownKeysByPath[op.PathTemplate], key)
	}

	for _, op := range sourceOps {
		if op.Method != "ANY" {
			mergeOp(op)
			continue
		}
		targets := knownKeysByPath[op.PathTemplate]
		if len(targets) > 0 {
			for _, targetKey := range targets {
				cur := merged[targetKey]
				if !slices.Contains(cur.Sources, "source") {
					cur.Sources = append(cur.Sources, "source")
				}
				if cur.FilePath == "" && op.FilePath != "" {
					cur.FilePath = op.FilePath
					cur.Line = op.Line
				}
				merged[targetKey] = cur
			}
			continue
		}
		fallback := op
		fallback.Method = http.MethodGet
		fallback.Public = IsPublicOperation(http.MethodGet, fallback.PathTemplate, m)
		mergeOp(fallback)
	}

	out := make([]types.APIOperation, 0, len(merged))
	for _, op := range merged {
		sort.Strings(op.Sources)
		if op.ConcretePath == "" {
			op.ConcretePath = MaterializeConcretePath(op.PathTemplate, nil)
		}
		out = append(out, op)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PathTemplate != out[j].PathTemplate {
			return out[i].PathTemplate < out[j].PathTemplate
		}
		return out[i].Method < out[j].Method
	})
	inv.Operations = out
	return inv
}
