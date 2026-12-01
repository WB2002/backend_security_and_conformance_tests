package graph

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

var paginationParamNames = map[string]bool{
	"limit":     true,
	"pagesize":  true,
	"page_size": true,
	"perpage":   true,
	"per_page":  true,
	"size":      true,
	"count":     true,
	"max":       true,
	"top":       true,
}

var httpOperationMethods = map[string]bool{
	"get":     true,
	"post":    true,
	"put":     true,
	"patch":   true,
	"delete":  true,
	"head":    true,
	"options": true,
}

type openAPIOperation struct {
	Method        string
	Path          string
	CanonicalPath string
}

func isPublicRoutePath(routePath string, publicRoutes []string) bool {
	norm := normalizeRoutePath(routePath)
	if len(publicRoutes) > 0 {
		for _, pub := range publicRoutes {
			p := normalizeRoutePath(strings.TrimSuffix(pub, "*"))
			if strings.HasSuffix(pub, "*") {
				if strings.HasPrefix(norm, p) {
					return true
				}
			} else if norm == p {
				return true
			}
		}
		return false
	}
	switch norm {
	case "/health", "/healthz", "/ready", "/metrics", "/login", "/register", "/auth/login", "/auth/register":
		return true
	}
	return false
}

func parseOpenAPIOperations(doc []byte) []openAPIOperation {
	trimmed := bytes.TrimSpace(doc)
	if len(trimmed) == 0 {
		return nil
	}
	var parsed struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(trimmed, &parsed); err != nil || len(parsed.Paths) == 0 {
		return nil
	}

	var pathKeys []string
	for p := range parsed.Paths {
		pathKeys = append(pathKeys, p)
	}
	sort.Strings(pathKeys)

	var ops []openAPIOperation
	for _, p := range pathKeys {
		item := parsed.Paths[p]
		var methods []string
		for k := range item {
			lower := strings.ToLower(strings.TrimSpace(k))
			if httpOperationMethods[lower] {
				methods = append(methods, strings.ToUpper(lower))
			}
		}
		sort.Strings(methods)
		for _, m := range methods {
			ops = append(ops, openAPIOperation{
				Method:        m,
				Path:          p,
				CanonicalPath: canonicalRouteTemplate(p),
			})
		}
	}
	return ops
}

func hasNonEmptySecurity(raw any) (present bool, nonEmpty bool) {
	if raw == nil {
		return false, false
	}
	arr, ok := raw.([]any)
	if !ok {
		return true, false
	}
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok && len(m) > 0 {
			return true, true
		}
	}
	return true, false
}

func hasRootSecuritySchemes(doc map[string]any) bool {
	if comps, ok := doc["components"].(map[string]any); ok {
		if schemes, ok := comps["securitySchemes"].(map[string]any); ok && len(schemes) > 0 {
			return true
		}
	}
	if defs, ok := doc["securityDefinitions"].(map[string]any); ok && len(defs) > 0 {
		return true
	}
	return false
}

func inspectOpenAPISchema(
	schema map[string]any,
	endpoint string,
	inRequest bool,
	unbounded *[]string,
	permissiveAddl *[]string,
	location string,
) {
	if schema == nil {
		return
	}
	typeName, _ := schema["type"].(string)
	if strings.EqualFold(typeName, "array") {
		if _, hasMax := schema["maxItems"]; !hasMax {
			*unbounded = append(*unbounded, fmt.Sprintf("%s array schema lacks maxItems", location))
		}
		if items, ok := schema["items"].(map[string]any); ok {
			inspectOpenAPISchema(items, endpoint, inRequest, unbounded, permissiveAddl, location+"[]")
		}
	}
	if inRequest {
		if addl, ok := schema["additionalProperties"].(bool); ok && addl {
			*permissiveAddl = append(*permissiveAddl, fmt.Sprintf("%s sets additionalProperties: true", location))
		}
	}
	if props, ok := schema["properties"].(map[string]any); ok {
		var keys []string
		for k := range props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if sub, ok := props[k].(map[string]any); ok {
				inspectOpenAPISchema(sub, endpoint, inRequest, unbounded, permissiveAddl, location+"."+k)
			}
		}
	}
	for _, comb := range []string{"allOf", "anyOf", "oneOf"} {
		if list, ok := schema[comb].([]any); ok {
			for i, item := range list {
				if sub, ok := item.(map[string]any); ok {
					inspectOpenAPISchema(sub, endpoint, inRequest, unbounded, permissiveAddl, fmt.Sprintf("%s.%s[%d]", location, comb, i))
				}
			}
		}
	}
}

// LintOpenAPISecurity performs static security linting on OpenAPI 3.x and Swagger 2.0 JSON documents.
// It detects missing auth schemes on non-public operations, unbounded pagination parameters or array
// schemas lacking maxItems, and permissive additionalProperties: true on request schemas.
func LintOpenAPISecurity(openAPIDoc []byte, publicRoutes []string) []types.SecurityFinding {
	trimmed := bytes.TrimSpace(openAPIDoc)
	if len(trimmed) == 0 {
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil
	}
	pathsRaw, ok := doc["paths"].(map[string]any)
	if !ok || len(pathsRaw) == 0 {
		return nil
	}

	_, rootHasSecurity := hasNonEmptySecurity(doc["security"])
	hasSchemes := hasRootSecuritySchemes(doc)

	var pathKeys []string
	for p := range pathsRaw {
		pathKeys = append(pathKeys, p)
	}
	sort.Strings(pathKeys)

	var findings []types.SecurityFinding
	authIdx := 0
	unboundedIdx := 0
	addlIdx := 0

	for _, p := range pathKeys {
		pathItem, ok := pathsRaw[p].(map[string]any)
		if !ok {
			continue
		}
		var pathParams []any
		if pp, ok := pathItem["parameters"].([]any); ok {
			pathParams = pp
		}

		var methods []string
		for k := range pathItem {
			lower := strings.ToLower(strings.TrimSpace(k))
			if httpOperationMethods[lower] {
				methods = append(methods, lower)
			}
		}
		sort.Strings(methods)

		for _, m := range methods {
			op, ok := pathItem[m].(map[string]any)
			if !ok {
				continue
			}
			methodUpper := strings.ToUpper(m)
			endpoint := methodUpper + " " + p

			// 1. openapi-missing-auth-scheme
			if !isPublicRoutePath(p, publicRoutes) {
				opSecPresent, opHasSec := hasNonEmptySecurity(op["security"])
				effectiveSec := rootHasSecurity
				if opSecPresent {
					effectiveSec = opHasSec
				}
				if !effectiveSec || !hasSchemes {
					authIdx++
					findings = append(findings, types.SecurityFinding{
						ID:          fmt.Sprintf("openapi-missing-auth-scheme-%d", authIdx),
						Category:    types.CategoryArchitecture,
						Tool:        "openapi-security-linter",
						Severity:    types.SeverityHigh,
						Title:       fmt.Sprintf("OpenAPI operation %s lacks authentication scheme", endpoint),
						Description: fmt.Sprintf("Non-public OpenAPI operation %s has no effective security requirement or securitySchemes definition.", endpoint),
						Endpoint:    endpoint,
						OWASP:       "API2:2023",
						CWE:         "CWE-306",
					})
				}
			}

			var unboundedReasons []string
			var permissiveAddlReasons []string

			// 2. Check parameters (query pagination bounds & Swagger 2.0 body schema)
			var allParams []any
			allParams = append(allParams, pathParams...)
			if opParams, ok := op["parameters"].([]any); ok {
				allParams = append(allParams, opParams...)
			}
			for _, rawParam := range allParams {
				param, ok := rawParam.(map[string]any)
				if !ok {
					continue
				}
				name, _ := param["name"].(string)
				inLoc, _ := param["in"].(string)
				lowerName := strings.ToLower(strings.TrimSpace(name))
				if strings.EqualFold(inLoc, "query") && paginationParamNames[lowerName] {
					hasMax := false
					if _, ok := param["maximum"]; ok {
						hasMax = true
					}
					if sch, ok := param["schema"].(map[string]any); ok {
						if _, ok := sch["maximum"]; ok {
							hasMax = true
						}
					}
					if !hasMax {
						unboundedReasons = append(unboundedReasons, fmt.Sprintf("query parameter %q lacks maximum bound", name))
					}
				}
				if strings.EqualFold(inLoc, "body") {
					if sch, ok := param["schema"].(map[string]any); ok {
						inspectOpenAPISchema(sch, endpoint, true, &unboundedReasons, &permissiveAddlReasons, "body")
					}
				}
			}

			// 3. Check OpenAPI 3.x requestBody schemas
			if reqBody, ok := op["requestBody"].(map[string]any); ok {
				if content, ok := reqBody["content"].(map[string]any); ok {
					var mediaKeys []string
					for mk := range content {
						mediaKeys = append(mediaKeys, mk)
					}
					sort.Strings(mediaKeys)
					for _, mk := range mediaKeys {
						if media, ok := content[mk].(map[string]any); ok {
							if sch, ok := media["schema"].(map[string]any); ok {
								inspectOpenAPISchema(sch, endpoint, true, &unboundedReasons, &permissiveAddlReasons, "requestBody["+mk+"]")
							}
						}
					}
				}
			}

			// 4. Check response schemas for unbounded arrays
			if responses, ok := op["responses"].(map[string]any); ok {
				var statusKeys []string
				for sk := range responses {
					statusKeys = append(statusKeys, sk)
				}
				sort.Strings(statusKeys)
				for _, sk := range statusKeys {
					respObj, ok := responses[sk].(map[string]any)
					if !ok {
						continue
					}
					// Swagger 2.0 response schema
					if sch, ok := respObj["schema"].(map[string]any); ok {
						inspectOpenAPISchema(sch, endpoint, false, &unboundedReasons, &permissiveAddlReasons, "response["+sk+"]")
					}
					// OpenAPI 3.x response content
					if content, ok := respObj["content"].(map[string]any); ok {
						var mediaKeys []string
						for mk := range content {
							mediaKeys = append(mediaKeys, mk)
						}
						sort.Strings(mediaKeys)
						for _, mk := range mediaKeys {
							if media, ok := content[mk].(map[string]any); ok {
								if sch, ok := media["schema"].(map[string]any); ok {
									inspectOpenAPISchema(sch, endpoint, false, &unboundedReasons, &permissiveAddlReasons, "response["+sk+"]["+mk+"]")
								}
							}
						}
					}
				}
			}

			if len(unboundedReasons) > 0 {
				unboundedIdx++
				findings = append(findings, types.SecurityFinding{
					ID:          fmt.Sprintf("openapi-unbounded-pagination-or-array-%d", unboundedIdx),
					Category:    types.CategoryArchitecture,
					Tool:        "openapi-security-linter",
					Severity:    types.SeverityMedium,
					Title:       fmt.Sprintf("OpenAPI operation %s has unbounded pagination or array schema", endpoint),
					Description: strings.Join(unboundedReasons, "; "),
					Endpoint:    endpoint,
					OWASP:       "API4:2023",
					CWE:         "CWE-770",
				})
			}
			if len(permissiveAddlReasons) > 0 {
				addlIdx++
				findings = append(findings, types.SecurityFinding{
					ID:          fmt.Sprintf("openapi-permissive-additional-properties-%d", addlIdx),
					Category:    types.CategoryArchitecture,
					Tool:        "openapi-security-linter",
					Severity:    types.SeverityMedium,
					Title:       fmt.Sprintf("OpenAPI operation %s allows permissive additionalProperties", endpoint),
					Description: strings.Join(permissiveAddlReasons, "; "),
					Endpoint:    endpoint,
					OWASP:       "API3:2023",
					CWE:         "CWE-915",
				})
			}
		}
	}

	return findings
}
