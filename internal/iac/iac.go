package iac

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/sast"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

const maxIaCFileBytes int64 = 2 << 20 // 2 MiB

var skipIaCDirs = map[string]bool{
	".git":                true,
	"node_modules":        true,
	"vendor":              true,
	"dist":                true,
	"build":               true,
	".next":               true,
	"coverage":            true,
	".conformance-runner": true,
	".worktrees":          true,
	".tsd-emit":           true,
	"__pycache__":         true,
	".venv":               true,
	"venv":                true,
}

var (
	secretKeyNameRe = regexp.MustCompile(`(?i)(?:^|_)(?:SECRET|PASSWORD|PASSWD|PWD|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY|CLIENT_SECRET|SIGNING_?KEY|ENCRYPTION_?KEY|CREDENTIAL|JWT_SECRET|DB_PASS(?:WORD)?)(?:$|_)`)
	helmValuesRe    = regexp.MustCompile(`\{\{-?\s*\.Values\.([A-Za-z0-9_.-]+)(?:\s*\|\s*default\s+([^}|]+))?(?:\s*\|[^}]*)?\s*-?\}\}`)
	tfUnencryptedRe = regexp.MustCompile(`(?i)\b(?:storage_)?encrypted\s*=\s*false\b`)
	tfPublicACLRe   = regexp.MustCompile(`(?i)\bacl\s*=\s*"public-read(?:-write)?"|\bblock_public_acls\s*=\s*false\b`)
	tfFromPortRe    = regexp.MustCompile(`(?i)\bfrom_port\s*=\s*(\d+)`)
	tfToPortRe      = regexp.MustCompile(`(?i)\bto_port\s*=\s*(\d+)`)
	tfSinglePortRe  = regexp.MustCompile(`(?i)\bport\s*=\s*(\d+)`)
	tfPortsListRe   = regexp.MustCompile(`(?i)\bports\s*=\s*\[([^\]]*)\]`)
	tfDestPortRe    = regexp.MustCompile(`(?i)\bdestination_port_range\s*=\s*"([^"]+)"`)
	tfProtocolAllRe = regexp.MustCompile(`(?i)\b(?:ip_)?protocol\s*=\s*"(?:-1|all)"`)
	tfOpenCIDRRe    = regexp.MustCompile(`"0\.0\.0\.0/0"|"::/0"`)
	tfTypeIngressRe = regexp.MustCompile(`(?i)\btype\s*=\s*"ingress"`)
	tfDirEgressRe   = regexp.MustCompile(`(?i)\bdirection\s*=\s*"egress"`)
	tfDirInboundRe  = regexp.MustCompile(`(?i)\bdirection\s*=\s*"inbound"`)
)

var sensitiveAdminDBPorts = []int{22, 3389, 5432, 3306, 6379, 27017}

var k8sWorkloadKinds = map[string]bool{
	"pod":                   true,
	"deployment":            true,
	"statefulset":           true,
	"daemonset":             true,
	"replicaset":            true,
	"replicationcontroller": true,
	"job":                   true,
	"cronjob":               true,
}

// ScanRepository runs pure-Go IaC static checks (Dockerfiles, Kubernetes/Helm manifests,
// and Terraform files) and merges deduplicated findings from trivy config when available.
func ScanRepository(ctx context.Context, targetDir string, mode runner.ExecutionMode, execFn runner.CommandExecutor) ([]types.SecurityFinding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(targetDir) == "" {
		return nil, nil
	}

	absRoot, err := filepath.Abs(targetDir)
	if err != nil {
		return nil, fmt.Errorf("resolve targetDir: %w", err)
	}
	rootReal, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("eval symlinks for targetDir: %w", err)
	}

	var staticFindings []types.SecurityFinding

	walkErr := filepath.WalkDir(rootReal, func(path string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != rootReal && skipIaCDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		rel, relErr := filepath.Rel(rootReal, path)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		lowerBase := strings.ToLower(filepath.Base(relSlash))

		switch {
		case isDockerfileName(lowerBase):
			data, ok, rErr := readContainedFileCapped(rootReal, path, maxIaCFileBytes)
			if rErr != nil || !ok {
				return nil
			}
			staticFindings = append(staticFindings, scanDockerfile(relSlash, string(data))...)

		case strings.HasSuffix(lowerBase, ".yaml") || strings.HasSuffix(lowerBase, ".yml"):
			data, ok, rErr := readContainedFileCapped(rootReal, path, maxIaCFileBytes)
			if rErr != nil || !ok {
				return nil
			}
			content := string(data)
			if isHelmTemplatePath(relSlash) {
				if vals := loadHelmValues(rootReal, path); len(vals) > 0 {
					content = resolveHelmValues(content, vals)
				}
			}
			staticFindings = append(staticFindings, scanK8sYAML(relSlash, content)...)

		case strings.HasSuffix(lowerBase, ".tf"):
			data, ok, rErr := readContainedFileCapped(rootReal, path, maxIaCFileBytes)
			if rErr != nil || !ok {
				return nil
			}
			staticFindings = append(staticFindings, scanTerraform(relSlash, string(data))...)
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	trivyFindings, err := runOptionalTrivyConfig(ctx, targetDir, mode, execFn)
	if err != nil {
		return nil, err
	}

	return mergeAndDeduplicateFindings(staticFindings, trivyFindings, targetDir), nil
}

func isPathWithinRoot(rootReal, candidate string) (string, bool) {
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(rootReal, resolved)
	if err != nil {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return resolved, true
}

func readContainedFileCapped(rootReal, path string, maxBytes int64) ([]byte, bool, error) {
	resolved, ok := isPathWithinRoot(rootReal, path)
	if !ok {
		return nil, false, nil
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false, nil
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func isDockerfileName(lowerBase string) bool {
	return strings.HasPrefix(lowerBase, "dockerfile") || strings.HasSuffix(lowerBase, ".dockerfile")
}

// --- Dockerfile scanner ---

type dockerInstruction struct {
	keyword   string
	rest      string
	startLine int
}

func parseDockerfileInstructions(content string) []dockerInstruction {
	rawLines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []dockerInstruction
	var buf strings.Builder
	startLine := 0

	flush := func() {
		full := strings.TrimSpace(buf.String())
		buf.Reset()
		if full == "" || strings.HasPrefix(full, "#") {
			startLine = 0
			return
		}
		fields := strings.Fields(full)
		if len(fields) == 0 {
			startLine = 0
			return
		}
		kw := strings.ToUpper(fields[0])
		rest := strings.TrimSpace(full[len(fields[0]):])
		out = append(out, dockerInstruction{
			keyword:   kw,
			rest:      rest,
			startLine: startLine,
		})
		startLine = 0
	}

	for idx, raw := range rawLines {
		trimmed := strings.TrimSpace(raw)
		if buf.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			startLine = idx + 1
		} else if strings.HasPrefix(trimmed, "#") {
			// Comment inside a line continuation is ignored by Dockerfiles.
			continue
		}

		if strings.HasSuffix(trimmed, `\`) {
			buf.WriteString(strings.TrimSuffix(trimmed, `\`))
			buf.WriteByte(' ')
			continue
		}
		buf.WriteString(trimmed)
		flush()
	}
	flush()
	return out
}

func scanDockerfile(relPath, content string) []types.SecurityFinding {
	instructions := parseDockerfileInstructions(content)
	if len(instructions) == 0 {
		return nil
	}

	var findings []types.SecurityFinding
	stages := map[string]bool{}
	hasFrom := false
	finalFromLine := 0
	stageHasUser := false
	stageLastUser := ""
	stageLastUserLine := 0

	for _, inst := range instructions {
		switch inst.keyword {
		case "FROM":
			hasFrom = true
			finalFromLine = inst.startLine
			stageHasUser = false
			stageLastUser = ""
			stageLastUserLine = 0

			tokens := strings.Fields(inst.rest)
			image := ""
			for i := 0; i < len(tokens); i++ {
				tok := tokens[i]
				if strings.HasPrefix(tok, "--") {
					continue
				}
				if image == "" {
					image = tok
					continue
				}
				if strings.EqualFold(tok, "AS") && i+1 < len(tokens) {
					stages[strings.ToLower(tokens[i+1])] = true
					break
				}
			}
			if isUnpinnedBaseImage(image, stages) {
				findings = append(findings, types.SecurityFinding{
					ID:          "iac-dockerfile-unpinned-base",
					Category:    types.CategoryIaC,
					Tool:        "iac-static",
					Severity:    types.SeverityMedium,
					Title:       "Dockerfile uses unpinned or :latest base image",
					Description: fmt.Sprintf("Base image %q should be pinned to an immutable version tag or digest.", image),
					FilePath:    relPath,
					Line:        inst.startLine,
					CWE:         "CWE-1104",
				})
			}

		case "USER":
			fields := strings.Fields(inst.rest)
			if len(fields) > 0 {
				stageHasUser = true
				stageLastUser = fields[0]
				stageLastUserLine = inst.startLine
			}

		case "ADD":
			for _, tok := range strings.Fields(inst.rest) {
				if strings.HasPrefix(tok, "--") {
					continue
				}
				lower := strings.ToLower(strings.Trim(tok, `"'`))
				if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
					findings = append(findings, types.SecurityFinding{
						ID:          "iac-dockerfile-remote-add",
						Category:    types.CategoryIaC,
						Tool:        "iac-static",
						Severity:    types.SeverityHigh,
						Title:       "Dockerfile uses ADD with remote URL",
						Description: "Use curl/wget with checksum verification instead of ADD with remote URLs.",
						FilePath:    relPath,
						Line:        inst.startLine,
						CWE:         "CWE-829",
					})
					break
				}
			}

		case "ENV", "ARG":
			for _, kv := range parseDockerEnvOrArg(inst.keyword, inst.rest) {
				if secretKeyNameRe.MatchString(kv.key) && isHardcodedSecretValue(kv.val) {
					findings = append(findings, types.SecurityFinding{
						ID:          "iac-dockerfile-secret-env",
						Category:    types.CategoryIaC,
						Tool:        "iac-static",
						Severity:    types.SeverityHigh,
						Title:       fmt.Sprintf("Hardcoded secret in Dockerfile %s (%s)", inst.keyword, kv.key),
						Description: fmt.Sprintf("Dockerfile %s sets sensitive key %q to a hardcoded value, baking secrets into image layers.", inst.keyword, kv.key),
						FilePath:    relPath,
						Line:        inst.startLine,
						CWE:         "CWE-798",
					})
				}
			}

		case "EXPOSE":
			for _, tok := range strings.Fields(inst.rest) {
				portPart := strings.SplitN(tok, "/", 2)[0]
				if portPart == "22" {
					findings = append(findings, types.SecurityFinding{
						ID:          "iac-dockerfile-ssh-exposed",
						Category:    types.CategoryIaC,
						Tool:        "iac-static",
						Severity:    types.SeverityMedium,
						Title:       "Dockerfile exposes SSH port 22",
						Description: "Containers should not expose SSH port 22; use orchestrator exec or ephemeral debug containers instead.",
						FilePath:    relPath,
						Line:        inst.startLine,
						CWE:         "CWE-284",
					})
					break
				}
			}
		}
	}

	if hasFrom && (!stageHasUser || isRootUser(stageLastUser)) {
		line := finalFromLine
		desc := "Final Dockerfile stage does not specify a non-root USER instruction."
		if stageHasUser {
			line = stageLastUserLine
			desc = fmt.Sprintf("Final Dockerfile stage runs as root user (%s).", stageLastUser)
		}
		findings = append(findings, types.SecurityFinding{
			ID:          "iac-dockerfile-root-user",
			Category:    types.CategoryIaC,
			Tool:        "iac-static",
			Severity:    types.SeverityHigh,
			Title:       "Dockerfile runs container as root",
			Description: desc,
			FilePath:    relPath,
			Line:        line,
			CWE:         "CWE-250",
		})
	}

	return findings
}

func isUnpinnedBaseImage(image string, stages map[string]bool) bool {
	img := strings.TrimSpace(image)
	if img == "" {
		return false
	}
	lower := strings.ToLower(img)
	if lower == "scratch" || stages[lower] {
		return false
	}
	if strings.Contains(img, "@") {
		return false
	}
	// Pure build-arg variable without explicit tag (e.g. $BASE_IMAGE)
	if strings.HasPrefix(img, "$") && !strings.Contains(img, ":") {
		return false
	}
	lastSegment := img
	if idx := strings.LastIndex(img, "/"); idx >= 0 {
		lastSegment = img[idx+1:]
	}
	colonIdx := strings.Index(lastSegment, ":")
	if colonIdx < 0 {
		return true
	}
	tag := strings.ToLower(lastSegment[colonIdx+1:])
	return tag == "" || tag == "latest"
}

func isRootUser(userSpec string) bool {
	u := strings.TrimSpace(strings.ToLower(userSpec))
	if u == "" {
		return true
	}
	userPart := strings.SplitN(u, ":", 2)[0]
	return userPart == "" || userPart == "root" || userPart == "0"
}

type envKV struct {
	key string
	val string
}

func parseDockerEnvOrArg(keyword, rest string) []envKV {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return nil
	}
	if strings.Contains(rest, "=") {
		var out []envKV
		tokens := splitRespectingQuotes(rest)
		for _, tok := range tokens {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			out = append(out, envKV{
				key: strings.TrimSpace(k),
				val: strings.Trim(strings.TrimSpace(v), `"'`),
			})
		}
		return out
	}
	if keyword == "ENV" {
		parts := strings.Fields(rest)
		if len(parts) >= 2 {
			val := strings.TrimSpace(rest[len(parts[0]):])
			return []envKV{{key: parts[0], val: strings.Trim(val, `"'`)}}
		}
	}
	return nil
}

func splitRespectingQuotes(s string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == ' ' || ch == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func isHardcodedSecretValue(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return false
	}
	// Pure variable reference like $SECRET or ${SECRET}
	if strings.HasPrefix(v, "$") && !strings.ContainsAny(v, " \t") {
		return false
	}
	return true
}

// --- Kubernetes & Helm scanner ---

func isHelmTemplatePath(relSlash string) bool {
	return strings.Contains(relSlash, "/templates/") || strings.HasPrefix(relSlash, "templates/")
}

func loadHelmValues(rootReal, templatePath string) map[string]string {
	chartDir := filepath.Dir(filepath.Dir(templatePath))
	for _, name := range []string{"values.yaml", "values.yml"} {
		candidate := filepath.Join(chartDir, name)
		data, ok, err := readContainedFileCapped(rootReal, candidate, maxIaCFileBytes)
		if err == nil && ok {
			return parseSimpleYAMLMap(string(data))
		}
	}
	return nil
}

type indentKey struct {
	indent int
	key    string
}

func parseSimpleYAMLMap(content string) map[string]string {
	result := make(map[string]string)
	var stack []indentKey

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for _, raw := range lines {
		noComment := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(noComment)
		if trimmed == "" || strings.HasPrefix(trimmed, "-") || trimmed == "---" || trimmed == "..." {
			continue
		}
		colonIdx := strings.Index(trimmed, ":")
		if colonIdx <= 0 {
			continue
		}
		indent := countLeadingSpaces(noComment)
		key := strings.TrimSpace(trimmed[:colonIdx])
		val := strings.TrimSpace(trimmed[colonIdx+1:])

		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		stack = append(stack, indentKey{indent: indent, key: key})

		if val != "" {
			val = strings.Trim(val, `"'`)
			parts := make([]string, len(stack))
			for i, sk := range stack {
				parts[i] = sk.key
			}
			result[strings.Join(parts, ".")] = val
		}
	}
	return result
}

func resolveHelmValues(content string, values map[string]string) string {
	return helmValuesRe.ReplaceAllStringFunc(content, func(match string) string {
		sub := helmValuesRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		if v, ok := values[sub[1]]; ok {
			return v
		}
		if len(sub) >= 3 && strings.TrimSpace(sub[2]) != "" {
			return strings.Trim(strings.TrimSpace(sub[2]), `"'`)
		}
		return match
	})
}

type yamlDoc struct {
	lines     []string
	startLine int
}

func splitYAMLDocuments(content string) []yamlDoc {
	rawLines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var docs []yamlDoc
	curStart := 1
	var cur []string

	for i, line := range rawLines {
		if strings.TrimSpace(line) == "---" {
			if len(cur) > 0 {
				docs = append(docs, yamlDoc{lines: cur, startLine: curStart})
				cur = nil
			}
			curStart = i + 2
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		docs = append(docs, yamlDoc{lines: cur, startLine: curStart})
	}
	return docs
}

func scanK8sYAML(relPath, content string) []types.SecurityFinding {
	docs := splitYAMLDocuments(content)
	var findings []types.SecurityFinding

	for _, doc := range docs {
		hasAPIVersion := false
		kind := ""
		kindLine := doc.startLine

		for idx, raw := range doc.lines {
			trimmed := strings.TrimSpace(stripYAMLComment(raw))
			if strings.HasPrefix(trimmed, "apiVersion:") {
				hasAPIVersion = true
			} else if strings.HasPrefix(trimmed, "kind:") && kind == "" {
				kind = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "kind:")), `"'`)
				kindLine = doc.startLine + idx
			}
		}
		if !hasAPIVersion || kind == "" {
			continue
		}

		isWorkload := k8sWorkloadKinds[strings.ToLower(kind)]
		hasContainers := false
		hasRunAsNonRootTrue := false
		hasRunAsNonRootFalse := false
		runAsNonRootFalseLine := kindLine
		hasReadOnlyRootFSTrue := false
		hasReadOnlyRootFSFalse := false
		readOnlyFalseLine := kindLine
		hasResourceLimits := false
		hasHostNS := false

		for idx, raw := range doc.lines {
			lineNum := doc.startLine + idx
			noComment := stripYAMLComment(raw)
			trimmed := strings.TrimSpace(noComment)
			if trimmed == "" {
				continue
			}

			// Normalize list item prefix "- key: val"
			norm := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))

			if strings.HasPrefix(norm, "containers:") || strings.HasPrefix(norm, "initContainers:") {
				hasContainers = true
			}

			k, v, hasKV := parseYAMLKV(norm)
			if !hasKV {
				continue
			}
			lowerK := strings.ToLower(k)
			lowerV := strings.ToLower(strings.Trim(v, `"'`))

			switch lowerK {
			case "privileged":
				if lowerV == "true" {
					findings = append(findings, types.SecurityFinding{
						ID:          "iac-k8s-privileged-container",
						Category:    types.CategoryIaC,
						Tool:        "iac-static",
						Severity:    types.SeverityCritical,
						Title:       "Kubernetes container runs in privileged mode",
						Description: fmt.Sprintf("%s sets securityContext.privileged: true.", kind),
						FilePath:    relPath,
						Line:        lineNum,
						CWE:         "CWE-250",
					})
				}
			case "hostnetwork", "hostpid":
				if lowerV == "true" && !hasHostNS {
					hasHostNS = true
					findings = append(findings, types.SecurityFinding{
						ID:          "iac-k8s-host-namespace",
						Category:    types.CategoryIaC,
						Tool:        "iac-static",
						Severity:    types.SeverityHigh,
						Title:       fmt.Sprintf("Kubernetes workload enables %s", k),
						Description: fmt.Sprintf("%s enables %s: true, sharing the host namespace.", kind, k),
						FilePath:    relPath,
						Line:        lineNum,
						CWE:         "CWE-250",
					})
				}
			case "runasnonroot":
				if lowerV == "true" {
					hasRunAsNonRootTrue = true
				} else if lowerV == "false" {
					hasRunAsNonRootFalse = true
					runAsNonRootFalseLine = lineNum
				}
			case "readonlyrootfilesystem":
				if lowerV == "true" {
					hasReadOnlyRootFSTrue = true
				} else if lowerV == "false" {
					hasReadOnlyRootFSFalse = true
					readOnlyFalseLine = lineNum
				}
			case "limits":
				if lowerV != "" && lowerV != "{}" && lowerV != "null" {
					hasResourceLimits = true
				} else if hasNestedYAMLKeys(doc.lines, idx, countLeadingSpaces(noComment)) {
					hasResourceLimits = true
				}
			}
		}

		if isWorkload && hasContainers {
			if !hasRunAsNonRootTrue || hasRunAsNonRootFalse {
				findings = append(findings, types.SecurityFinding{
					ID:          "iac-k8s-missing-nonroot",
					Category:    types.CategoryIaC,
					Tool:        "iac-static",
					Severity:    types.SeverityMedium,
					Title:       "Kubernetes workload missing runAsNonRoot: true",
					Description: fmt.Sprintf("%s does not enforce securityContext.runAsNonRoot: true.", kind),
					FilePath:    relPath,
					Line:        runAsNonRootFalseLine,
					CWE:         "CWE-250",
				})
			}
			if !hasReadOnlyRootFSTrue || hasReadOnlyRootFSFalse {
				findings = append(findings, types.SecurityFinding{
					ID:          "iac-k8s-writable-rootfs",
					Category:    types.CategoryIaC,
					Tool:        "iac-static",
					Severity:    types.SeverityMedium,
					Title:       "Kubernetes workload missing readOnlyRootFilesystem: true",
					Description: fmt.Sprintf("%s does not enforce securityContext.readOnlyRootFilesystem: true.", kind),
					FilePath:    relPath,
					Line:        readOnlyFalseLine,
					CWE:         "CWE-732",
				})
			}
			if !hasResourceLimits {
				findings = append(findings, types.SecurityFinding{
					ID:          "iac-k8s-missing-limits",
					Category:    types.CategoryIaC,
					Tool:        "iac-static",
					Severity:    types.SeverityMedium,
					Title:       "Kubernetes workload missing resources.limits",
					Description: fmt.Sprintf("%s does not configure CPU/memory resources.limits.", kind),
					FilePath:    relPath,
					Line:        kindLine,
					CWE:         "CWE-770",
				})
			}
		}
	}

	return findings
}

func parseYAMLKV(line string) (string, string, bool) {
	colonIdx := strings.Index(line, ":")
	if colonIdx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:colonIdx])
	if strings.ContainsAny(key, " \t") {
		return "", "", false
	}
	val := strings.TrimSpace(line[colonIdx+1:])
	return key, val, true
}

func hasNestedYAMLKeys(lines []string, parentIdx, parentIndent int) bool {
	for i := parentIdx + 1; i < len(lines); i++ {
		noComment := stripYAMLComment(lines[i])
		trimmed := strings.TrimSpace(noComment)
		if trimmed == "" {
			continue
		}
		indent := countLeadingSpaces(noComment)
		if indent <= parentIndent {
			return false
		}
		if strings.Contains(trimmed, ":") {
			return true
		}
	}
	return false
}

func stripYAMLComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func countLeadingSpaces(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' {
			n++
		} else if line[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

// --- Terraform scanner ---

type tfBlock struct {
	header    string
	body      string
	startLine int
}

func stripHCLCommentsPreserveLines(src string) string {
	var out strings.Builder
	out.Grow(len(src))
	inString := false
	inBlockComment := false
	inLineComment := false

	for i := 0; i < len(src); i++ {
		ch := src[i]
		if inLineComment {
			if ch == '\n' {
				inLineComment = false
				out.WriteByte('\n')
			}
			continue
		}
		if inBlockComment {
			if ch == '\n' {
				out.WriteByte('\n')
			} else if ch == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inString {
			out.WriteByte(ch)
			if ch == '\\' && i+1 < len(src) {
				i++
				out.WriteByte(src[i])
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			out.WriteByte(ch)
			continue
		}
		if ch == '#' {
			inLineComment = true
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '/' {
			inLineComment = true
			i++
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '*' {
			inBlockComment = true
			i++
			continue
		}
		out.WriteByte(ch)
	}
	return out.String()
}

func extractTerraformBlocks(cleaned string) []tfBlock {
	type openFrame struct {
		header    string
		startIdx  int
		startLine int
	}
	var stack []openFrame
	var blocks []tfBlock
	inString := false
	line := 1
	lineStart := 0

	for i := 0; i < len(cleaned); i++ {
		ch := cleaned[i]
		if ch == '\n' {
			line++
			lineStart = i + 1
			continue
		}
		if inString {
			if ch == '\\' && i+1 < len(cleaned) {
				i++
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			continue
		}
		if ch == '{' {
			header := strings.TrimSpace(cleaned[lineStart:i])
			stack = append(stack, openFrame{
				header:    header,
				startIdx:  i + 1,
				startLine: line,
			})
		} else if ch == '}' && len(stack) > 0 {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			blocks = append(blocks, tfBlock{
				header:    top.header,
				body:      cleaned[top.startIdx:i],
				startLine: top.startLine,
			})
		}
	}
	return blocks
}

func scanTerraform(relPath, content string) []types.SecurityFinding {
	cleaned := stripHCLCommentsPreserveLines(strings.ReplaceAll(content, "\r\n", "\n"))
	var findings []types.SecurityFinding

	// Block-level ingress checks
	blocks := extractTerraformBlocks(cleaned)
	seenIngressLines := map[int]bool{}
	for _, b := range blocks {
		if !isTerraformIngressBlock(b) {
			continue
		}
		if !tfOpenCIDRRe.MatchString(b.body) {
			continue
		}
		if exposesSensitiveAdminDBPort(b.body) && !seenIngressLines[b.startLine] {
			seenIngressLines[b.startLine] = true
			findings = append(findings, types.SecurityFinding{
				ID:          "iac-tf-open-admin-db-ingress",
				Category:    types.CategoryIaC,
				Tool:        "iac-static",
				Severity:    types.SeverityCritical,
				Title:       "Terraform ingress opens sensitive admin/DB port to the internet",
				Description: "Security group or firewall ingress rule allows 0.0.0.0/0 or ::/0 on a sensitive administrative or database port (22, 3389, 5432, 3306, 6379, 27017).",
				FilePath:    relPath,
				Line:        b.startLine,
				CWE:         "CWE-284",
			})
		}
	}

	// Line-level encryption and public storage checks
	lines := strings.Split(cleaned, "\n")
	for idx, line := range lines {
		lineNum := idx + 1
		if tfUnencryptedRe.MatchString(line) {
			findings = append(findings, types.SecurityFinding{
				ID:          "iac-tf-unencrypted-storage",
				Category:    types.CategoryIaC,
				Tool:        "iac-static",
				Severity:    types.SeverityHigh,
				Title:       "Terraform storage resource disables encryption",
				Description: "Storage resource explicitly sets encrypted = false or storage_encrypted = false.",
				FilePath:    relPath,
				Line:        lineNum,
				CWE:         "CWE-311",
			})
		}
		if tfPublicACLRe.MatchString(line) {
			findings = append(findings, types.SecurityFinding{
				ID:          "iac-tf-public-storage",
				Category:    types.CategoryIaC,
				Tool:        "iac-static",
				Severity:    types.SeverityHigh,
				Title:       "Terraform storage resource allows public access",
				Description: "Storage resource sets public-read ACL or disables block_public_acls.",
				FilePath:    relPath,
				Line:        lineNum,
				CWE:         "CWE-284",
			})
		}
	}

	return findings
}

func isTerraformIngressBlock(b tfBlock) bool {
	h := strings.ToLower(strings.TrimSpace(b.header))
	if strings.HasPrefix(h, "egress") {
		return false
	}
	if h == "ingress" || strings.HasPrefix(h, "ingress ") {
		return true
	}
	if strings.Contains(h, `"aws_vpc_security_group_ingress_rule"`) {
		return true
	}
	if strings.Contains(h, `"aws_security_group_rule"`) {
		return tfTypeIngressRe.MatchString(b.body)
	}
	if strings.Contains(h, `"google_compute_firewall"`) {
		return !tfDirEgressRe.MatchString(b.body)
	}
	if strings.Contains(h, `"azurerm_network_security_rule"`) || strings.HasPrefix(h, "security_rule") {
		return tfDirInboundRe.MatchString(b.body)
	}
	return false
}

func exposesSensitiveAdminDBPort(body string) bool {
	if fromM := tfFromPortRe.FindStringSubmatch(body); len(fromM) == 2 {
		fromPort, err1 := strconv.Atoi(fromM[1])
		toPort := fromPort
		if toM := tfToPortRe.FindStringSubmatch(body); len(toM) == 2 {
			if parsed, err2 := strconv.Atoi(toM[1]); err2 == nil {
				toPort = parsed
			}
		}
		if err1 == nil {
			if fromPort == 0 && toPort == 0 && tfProtocolAllRe.MatchString(body) {
				return true
			}
			for _, p := range sensitiveAdminDBPorts {
				if p >= fromPort && p <= toPort {
					return true
				}
			}
		}
	}

	if m := tfSinglePortRe.FindStringSubmatch(body); len(m) == 2 {
		if port, err := strconv.Atoi(m[1]); err == nil && isSensitivePort(port) {
			return true
		}
	}

	if m := tfPortsListRe.FindStringSubmatch(body); len(m) == 2 {
		for _, tok := range strings.Split(m[1], ",") {
			cleaned := strings.Trim(strings.TrimSpace(tok), `"'`)
			if portSpecMatchesSensitive(cleaned) {
				return true
			}
		}
	}

	if m := tfDestPortRe.FindStringSubmatch(body); len(m) == 2 {
		if portSpecMatchesSensitive(strings.TrimSpace(m[1])) {
			return true
		}
	}

	return false
}

func isSensitivePort(port int) bool {
	for _, p := range sensitiveAdminDBPorts {
		if p == port {
			return true
		}
	}
	return false
}

func portSpecMatchesSensitive(spec string) bool {
	if spec == "*" {
		return true
	}
	if a, b, ok := strings.Cut(spec, "-"); ok {
		lo, err1 := strconv.Atoi(strings.TrimSpace(a))
		hi, err2 := strconv.Atoi(strings.TrimSpace(b))
		if err1 == nil && err2 == nil {
			for _, p := range sensitiveAdminDBPorts {
				if p >= lo && p <= hi {
					return true
				}
			}
		}
		return false
	}
	if port, err := strconv.Atoi(spec); err == nil {
		return isSensitivePort(port)
	}
	return false
}

// --- Trivy config optional integration & deduplication ---

func runOptionalTrivyConfig(ctx context.Context, targetDir string, mode runner.ExecutionMode, execFn runner.CommandExecutor) ([]types.SecurityFinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if execFn == nil && !runner.IsToolAvailable(mode, runner.ToolTrivy) {
		return nil, nil
	}

	scanPath := targetDir
	if runner.ResolveEffectiveMode(mode, runner.ToolTrivy) == runner.ModeDocker {
		scanPath = "/workspace"
	}

	res, err := runner.RunTool(ctx, runner.ToolInvocationOptions{
		Tool:             runner.ToolTrivy,
		Args:             []string{"config", "--format", "json", "--quiet", scanPath},
		TargetDir:        targetDir,
		Mode:             mode,
		AllowedExitCodes: []int{0, 1},
	}, execFn)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Degrade cleanly when optional trivy binary/container is unavailable.
		return nil, nil
	}
	if strings.TrimSpace(res.Stdout) == "" {
		return nil, nil
	}
	parsed, err := sast.ParseTrivyFSOutput([]byte(res.Stdout), targetDir)
	if err != nil {
		return nil, nil
	}
	return parsed, nil
}

func mapTrivyMisconfigToSemanticID(f types.SecurityFinding) string {
	upper := strings.ToUpper(f.ID + " " + f.Title)
	switch {
	case strings.Contains(upper, "DS001") || strings.Contains(upper, "AVD-DS-0001"):
		return "iac-dockerfile-unpinned-base"
	case strings.Contains(upper, "DS002") || strings.Contains(upper, "AVD-DS-0002"):
		return "iac-dockerfile-root-user"
	case strings.Contains(upper, "DS005") || strings.Contains(upper, "AVD-DS-0005"):
		return "iac-dockerfile-remote-add"
	case strings.Contains(upper, "KSV001") || strings.Contains(upper, "AVD-KSV-0001"):
		return "iac-k8s-privileged-container"
	case strings.Contains(upper, "KSV009") || strings.Contains(upper, "KSV010") ||
		strings.Contains(upper, "AVD-KSV-0009") || strings.Contains(upper, "AVD-KSV-0010"):
		return "iac-k8s-host-namespace"
	case strings.Contains(upper, "KSV012") || strings.Contains(upper, "AVD-KSV-0012"):
		return "iac-k8s-missing-nonroot"
	case strings.Contains(upper, "KSV014") || strings.Contains(upper, "AVD-KSV-0014"):
		return "iac-k8s-writable-rootfs"
	case strings.Contains(upper, "KSV011") || strings.Contains(upper, "KSV018") ||
		strings.Contains(upper, "AVD-KSV-0011") || strings.Contains(upper, "AVD-KSV-0018"):
		return "iac-k8s-missing-limits"
	case strings.Contains(upper, "AWS-0107") || strings.Contains(upper, "AVD-AWS-0107"):
		return "iac-tf-open-admin-db-ingress"
	case strings.Contains(upper, "AWS-0080") || strings.Contains(upper, "AWS-0131") ||
		strings.Contains(upper, "AVD-AWS-0080") || strings.Contains(upper, "AVD-AWS-0131"):
		return "iac-tf-unencrypted-storage"
	case strings.Contains(upper, "AWS-0086") || strings.Contains(upper, "AWS-0094") ||
		strings.Contains(upper, "AVD-AWS-0086") || strings.Contains(upper, "AVD-AWS-0094"):
		return "iac-tf-public-storage"
	default:
		return ""
	}
}

func mergeAndDeduplicateFindings(staticFindings, trivyFindings []types.SecurityFinding, targetDir string) []types.SecurityFinding {
	out := make([]types.SecurityFinding, 0, len(staticFindings)+len(trivyFindings))
	seenByFileLine := make(map[string]struct{}, len(staticFindings))
	seenByFileRule := make(map[string]struct{}, len(staticFindings))

	for _, f := range staticFindings {
		normPath := sast.NormalizeRelativePath(f.FilePath, targetDir)
		f.FilePath = normPath
		out = append(out, f)
		if f.Line > 0 {
			seenByFileLine[fmt.Sprintf("%s:%d", normPath, f.Line)] = struct{}{}
		}
		seenByFileRule[normPath+"::"+f.ID] = struct{}{}
	}

	for _, tf := range trivyFindings {
		normPath := sast.NormalizeRelativePath(tf.FilePath, targetDir)
		tf.FilePath = normPath

		if sem := mapTrivyMisconfigToSemanticID(tf); sem != "" {
			if _, dup := seenByFileRule[normPath+"::"+sem]; dup {
				continue
			}
			seenByFileRule[normPath+"::"+sem] = struct{}{}
		}
		if tf.Line > 0 {
			key := fmt.Sprintf("%s:%d", normPath, tf.Line)
			if _, dup := seenByFileLine[key]; dup {
				continue
			}
			seenByFileLine[key] = struct{}{}
		}
		out = append(out, tf)
	}

	return out
}
